package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

type capacityPolicyRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Mode string `json:"mode"`
}
type capacityConfiguration struct {
	ID       string                  `json:"id"`
	Options  managedSignatureOptions `json:"options"`
	Policies []capacityPolicyRef     `json:"policies"`
}
type capacityReport struct {
	MemoryBudget   int64                   `json:"memory_budget"`
	EstimatedBytes int64                   `json:"estimated_bytes"`
	Distinct       int                     `json:"distinct"`
	Engines        int64                   `json:"engines"`
	Evictions      int64                   `json:"evictions"`
	Recompiles     int64                   `json:"recompiles"`
	Configurations []capacityConfiguration `json:"configurations"`
}
type capacityCheckResult struct {
	MemoryBudget    int64    `json:"memory_budget"`
	EstimatedBytes  int64    `json:"estimated_bytes"`
	CandidateBytes  int64    `json:"candidate_bytes"`
	Distinct        int      `json:"distinct"`
	DistinctAfter   int      `json:"distinct_after"`
	WouldCreateNew  bool     `json:"would_create_new"`
	Blocked         bool     `json:"blocked"`
	NearestPolicyID int64    `json:"nearest_policy_id"`
	NearestPolicy   string   `json:"nearest_policy"`
	DifferingFields []string `json:"differing_fields"`
}

func capacityFixture(t *testing.T) (testAPI, string, int64, *App) {
	t.Helper()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	return capacityFixtureWithConfig(t, cfg)
}

func capacityFixtureWithConfig(t *testing.T, cfg Config) (testAPI, string, int64, *App) {
	t.Helper()
	if cfg.SnapshotCacheFile == "" {
		cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	}
	a := newTestReplica(t, cfg)
	management := httptest.NewServer(a.Management())
	t.Cleanup(management.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "capacity fixture password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	mustDecode(t, api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "capacity fixture password"}, 200), &login)
	api.csrf = login["csrf"]
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	api.call("POST", "/api/signature-sets", map[string]string{"id": set.ID}, 200)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	t.Cleanup(upstream.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Capacity app", "hostnames": []string{"capacity.test"}, "upstream": upstream.URL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	return api, set.ID, site, a
}

// capacityPolicy builds a capacity test policy whose assignment covers every
// client of the site.
func capacityPolicy(name string, setID string, site int64, threshold int) policyInput {
	return capacityPolicyWithAssignment(name, setID, threshold, policyAssignment{SiteID: site, SourceCIDRs: []string{}, Priority: 10000})
}

// capacityScopedPolicy builds a capacity test policy assigned only to the
// single address derived from threshold, so it occupies its own scope.
func capacityScopedPolicy(name string, setID string, site int64, threshold int) policyInput {
	return capacityPolicyWithAssignment(name, setID, threshold, policyAssignment{SiteID: site, SourceCIDRs: []string{fmt.Sprintf("198.51.100.%d/32", threshold)}, Priority: threshold})
}

func capacityPolicyWithAssignment(name string, setID string, threshold int, assignment policyAssignment) policyInput {
	return policyInput{Spec: policySpecInput{Name: name, Mode: "observe", FloodEnabled: true, RequestsPerSecond: 100000, Burst: 100000, SiteRequestsPerSecond: 100000, SiteBurst: 100000, Groups: []policyGroupInput{}, ManagedSignatures: managedSignatureOptions{SetID: setID, Mode: "observe", Threshold: threshold}}, Applications: []policyAssignment{assignment}}
}

// The engine surface reports the shared-engine world (issue #236): policies
// that differ only in per-transaction tuning share one configuration, a
// compile-relevant difference forks it, and the report carries the memory
// budget and live pool counters instead of a configuration limit.
func TestPolicyCapacityReport(t *testing.T) {
	t.Parallel()
	api, setID, site, a := capacityFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	unit := engineEstimate(&set)
	shared := capacityPolicy("Shared posture A", setID, site, 5)
	mustID(t, api.call("POST", "/api/policies", shared, 200))
	// A threshold difference is per-transaction tuning now: the second
	// policy reuses the first's engine.
	shared.Spec.Name = "Shared posture B"
	shared.Spec.ManagedSignatures.Threshold = 8
	shared.Applications = []policyAssignment{{SiteID: site, SourceCIDRs: []string{"198.51.100.9/32"}, Priority: 9}}
	mustID(t, api.call("POST", "/api/policies", shared, 200))
	// A compile-relevant difference mints a second engine.
	distinct := capacityScopedPolicy("Distinct posture", setID, site, 6)
	distinct.Spec.ManagedSignatures.Paranoia = 2
	mustID(t, api.call("POST", "/api/policies", distinct, 200))
	var report capacityReport
	mustDecode(t, api.call("GET", "/api/policy-capacity", nil, 200), &report)
	if report.Distinct != 2 {
		t.Fatalf("wrong usage report: %+v", report)
	}
	if report.MemoryBudget != defaultManagedEngineMemory {
		t.Fatalf("unset memory budget must report the default: %+v", report)
	}
	if report.EstimatedBytes != unit*2 {
		t.Fatalf("estimated bytes = %d, want %d (two engines of %d)", report.EstimatedBytes, unit*2, unit)
	}
	if report.Engines != 0 || report.Evictions != 0 || report.Recompiles != 0 {
		t.Fatalf("untouched pool must report zero counters: %+v", report)
	}
	sharedCount := 0
	for _, configuration := range report.Configurations {
		if len(configuration.Policies) == 2 {
			sharedCount++
			names := map[string]bool{}
			for _, policy := range configuration.Policies {
				names[policy.Name] = true
			}
			if !names["Shared posture A"] || !names["Shared posture B"] {
				t.Fatalf("shared engine policies mislabeled: %+v", configuration.Policies)
			}
		}
		if configuration.Options.Paranoia == 2 && len(configuration.Policies) != 1 {
			t.Fatalf("distinct posture should stand alone: %+v", configuration)
		}
	}
	if sharedCount != 1 {
		t.Fatal("identical postures did not share one engine:", report.Configurations)
	}
	// The active set mirrors save-time semantics: only enabled sites count.
	if _, e := a.db.Exec(context.Background(), "UPDATE sites SET enabled=false WHERE id=$1", site); e != nil {
		t.Fatal(e)
	}
	mustDecode(t, api.call("GET", "/api/policy-capacity", nil, 200), &report)
	if report.Distinct != 0 {
		t.Fatal("disabled site still counted:", report)
	}
}

// A preflight check flags a shape that would mint a new engine and names the
// nearest reusable posture. Over-budget is guidance now, not a save gate.
func TestPolicyCapacityPreflight(t *testing.T) {
	t.Parallel()
	api, setID, site, _ := capacityFixture(t)
	var first int64
	for n := 0; n < 8; n++ {
		name := fmt.Sprintf("Posture %d", n)
		input := capacityScopedPolicy(name, setID, site, 5+n)
		if n == 0 {
			input = capacityPolicy(name, setID, site, 5+n)
		}
		id := mustID(t, api.call("POST", "/api/policies", input, 200))
		if n == 0 {
			first = id
		}
	}
	// Threshold differences never mint engines after the rework, so the
	// ninth save succeeds: the configuration-count gate is gone.
	ninth := capacityScopedPolicy("Posture nine", setID, site, 99)
	api.call("POST", "/api/policies", ninth, 200)
	check := func(policyID int64, options managedSignatureOptions) capacityCheckResult {
		t.Helper()
		var result capacityCheckResult
		mustDecode(t, api.call("POST", "/api/policy-capacity/check", map[string]any{"policy_id": policyID, "mode": "observe", "options": options}, 200), &result)
		return result
	}
	// A new compile-relevant shape is flagged; the default budget dwarfs a
	// handful of engines, so the candidate is not over-budget guidance.
	options := managedSignatureOptions{SetID: setID, Mode: "observe", Paranoia: 2}
	result := check(0, options)
	if !result.WouldCreateNew || result.Blocked || result.Distinct != 1 || result.DistinctAfter != 2 {
		t.Fatalf("new shape not flagged: %+v", result)
	}
	if result.NearestPolicy == "" || len(result.DifferingFields) == 0 {
		t.Fatalf("nearest reusable posture missing: %+v", result)
	}
	foundParanoia := false
	for _, field := range result.DifferingFields {
		if field == "paranoia_level" {
			foundParanoia = true
		}
	}
	if !foundParanoia {
		t.Fatal("differing fields miss the paranoia level:", result.DifferingFields)
	}
	// Reusing an existing shape needs no warning.
	reuse := managedSignatureOptions{SetID: setID, Mode: "observe", Threshold: 8}
	if result = check(0, reuse); result.WouldCreateNew || result.Blocked {
		t.Fatalf("reuse flagged as new: %+v", result)
	}
	// Editing an existing policy swaps its slot: a new shape on the first
	// policy replaces its old engine.
	if result = check(first, options); !result.WouldCreateNew || result.Blocked || result.DistinctAfter != 2 {
		t.Fatalf("slot swap mispredicted: %+v", result)
	}
	// Signatures off never mint an engine.
	off := managedSignatureOptions{SetID: setID, Mode: "off", Paranoia: 2}
	if result = check(0, off); result.WouldCreateNew || result.Blocked {
		t.Fatalf("disabled signatures flagged: %+v", result)
	}
	// An unassigned policy mints no engine: the preflight must model the
	// policy's actual assignments, not a hypothetical one, so an edit that
	// would save fine is not flagged.
	unassignedInput := capacityScopedPolicy("Posture unassigned", setID, site, 77)
	unassignedInput.Applications = nil
	unassigned := mustID(t, api.call("POST", "/api/policies", unassignedInput, 200))
	if result = check(unassigned, options); result.WouldCreateNew || result.DistinctAfter != 1 {
		t.Fatalf("unassigned policy modeled as engine-occupying: %+v", result)
	}
	// Invalid candidate options surface before the save attempt.
	api.call("POST", "/api/policy-capacity/check", map[string]any{"policy_id": 0, "mode": "observe", "options": managedSignatureOptions{SetID: setID, Mode: "observe", Exclusions: []int{999999}}}, 400)
}

// Over-budget is guidance, not a save gate: on a replica whose memory budget
// cannot hold the active engine set, saves still succeed and the preflight
// reports the over-budget state for the operator to act on.
func TestPolicyCapacityOverBudgetIsGuidance(t *testing.T) {
	cfg := testDB(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	unit := engineEstimate(&set)
	if unit*2 <= minManagedEngineMemory {
		t.Fatalf("bundled engine estimate %d too small to exceed the minimum budget", unit)
	}
	cfg.ManagedEngineMemory = minManagedEngineMemory
	api, setID, site, _ := capacityFixtureWithConfig(t, cfg)
	for n := 1; n <= 3; n++ {
		name := fmt.Sprintf("Posture %d", n)
		input := capacityScopedPolicy(name, setID, site, 20+n)
		if n == 1 {
			input = capacityPolicy(name, setID, site, 20+n)
		}
		input.Spec.ManagedSignatures.Paranoia = n
		api.call("POST", "/api/policies", input, 200)
	}
	// Three compile-relevant shapes over a budget that fits one engine:
	// every save succeeded, and the report surfaces the over-budget state.
	var report capacityReport
	if e := json.Unmarshal(api.call("GET", "/api/policy-capacity", nil, 200), &report); e != nil {
		t.Fatal(e)
	}
	if report.Distinct != 3 || report.EstimatedBytes <= report.MemoryBudget {
		t.Fatalf("over-budget state not reported: %+v", report)
	}
	var result capacityCheckResult
	if e := json.Unmarshal(api.call("POST", "/api/policy-capacity/check", map[string]any{"policy_id": 0, "mode": "observe", "options": managedSignatureOptions{SetID: setID, Mode: "observe", Paranoia: 4}}, 200), &result); e != nil {
		t.Fatal(e)
	}
	if !result.Blocked {
		t.Fatalf("over-budget candidate must be flagged as blocked guidance: %+v", result)
	}
	// The save that would mint it still succeeds: the memory budget orders
	// runtime eviction, it does not reject policies.
	fourth := capacityScopedPolicy("Posture four", setID, site, 99)
	fourth.Spec.ManagedSignatures.Paranoia = 4
	api.call("POST", "/api/policies", fourth, 200)
}

// The capacity report is documented for agents; the MCP operation allowlist
// must carry the read pattern so an agent can discover engine usage.
func TestPolicyCapacityAgentAllowlist(t *testing.T) {
	found := false
	for _, op := range agentOperations() {
		if op.Pattern == "GET /api/policy-capacity" {
			found = true
			if op.Scope != "read" {
				t.Fatalf("policy-capacity read has scope %s", op.Scope)
			}
		}
	}
	if !found {
		t.Fatal("GET /api/policy-capacity missing from the agent operation allowlist")
	}
}
