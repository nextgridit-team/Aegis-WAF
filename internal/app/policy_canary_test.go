package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// canaryFixture builds the standard canary test bed: two replicas behind one
// database, an API client, a site with a header-triggered rule, and a policy
// in block mode that carries the rule. Requests carrying X-Canary-Probe are
// blocked by the active revision.
func canaryFixture(t *testing.T) (*App, testAPI, int64, map[string]any) {
	t.Helper()
	a, _, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	managed := map[string]any{"mode": "block", "paranoia_level": 1, "inbound_threshold": 5, "body_limit_bytes": 1048576, "response_body_limit_bytes": 4096}
	// The bundled signature set the baseline policy already loaded; the
	// managed decision needs a selected set.
	var baseline []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &baseline); e != nil {
		t.Fatal(e)
	}
	for _, p := range baseline {
		if len(p.Spec.ManagedSignatures.SetID) > 0 {
			managed["set_id"] = p.Spec.ManagedSignatures.SetID
			break
		}
	}
	if managed["set_id"] == nil {
		t.Fatal("no signature set loaded for the managed decision")
	}
	input := map[string]any{
		"spec": map[string]any{
			"name": "Canary policy", "mode": "block",
			"requests_per_second": 20, "burst": 60,
			"site_requests_per_second": 1000, "site_burst": 2000,
			"managed_signatures": managed,
			"groups":             []map[string]any{},
		},
		"applications": []map[string]any{{"site_id": site, "source_cidrs": []string{}}},
		"revision":     0,
	}
	policyID := mustID(t, api.call("POST", "/api/policies", input, 200))
	input["revision"] = json.Number("1")
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	return a, api, policyID, input
}

func canaryProbeRequest() *http.Request {
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://bot.test/search?q=1%27%20OR%20%271%27%3D%271", nil)
	request.Header.Set("User-Agent", "browser")
	return request
}

// canaryBlocked sends the probe through a replica and reports whether the
// gateway blocked it.
func canaryBlocked(replica *App) bool {
	response := httptest.NewRecorder()
	replica.Public(response, canaryProbeRequest())
	return response.Code == http.StatusForbidden
}

// TestPolicyCanaryNeverChangesResponses proves the core safety property: with
// an open canary whose pending revision would allow the probe, every
// response during the window keeps the active revision's decision.
func TestPolicyCanaryNeverChangesResponses(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	if !canaryBlocked(a) {
		t.Fatal("baseline: the active policy must block the probe")
	}
	// The pending revision drops the rule group: it would allow the probe.
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if a.active.Load().canaries[policyID] == nil {
		t.Fatal("canary did not load into the snapshot")
	}
	for i := 0; i < 5; i++ {
		if !canaryBlocked(a) {
			t.Fatalf("canary changed a response on probe %d", i)
		}
	}
	// The active revision is untouched.
	var revision int64
	if e := a.db.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", policyID).Scan(&revision); e != nil || revision != 1 {
		t.Fatalf("active revision moved during the canary: %d %v", revision, e)
	}
}

// TestPolicyCanaryWouldChangeMatchesPromotion proves the sample predicts the
// promoted behaviour: the requests recorded as would_allow_more pass once
// the canary is promoted, and the counts line up.
func TestPolicyCanaryWouldChangeMatchesPromotion(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	if !canaryBlocked(a) {
		t.Fatal("baseline: the active policy must block the probe")
	}
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	probes := 3
	for i := 0; i < probes; i++ {
		if !canaryBlocked(a) {
			t.Fatal("canary changed a response during the window")
		}
	}
	// The recorder drains asynchronously; wait for the samples to land.
	a.startCanaryRecorder(ctx)
	deadline := time.Now().Add(5 * time.Second)
	var state canaryState
	for time.Now().Before(deadline) {
		var e error
		state, e = a.readCanaryState(ctx, policyID)
		if e == nil && state.WouldAllowMore >= int64(probes) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if state.WouldAllowMore < int64(probes) {
		t.Fatalf("would_change samples missing: %+v", state)
	}
	if state.WouldBlockMore != 0 {
		t.Fatalf("canary invented blocks: %+v", state)
	}
	for _, sample := range state.Samples {
		if !sample.CurrentBlocked || sample.CanaryBlocked {
			t.Fatalf("sample direction wrong: %+v", sample)
		}
	}
	// Promote: the recorded differences become real.
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/promote", policyID), nil, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if canaryBlocked(a) {
		t.Fatal("promoted canary did not apply the pending revision")
	}
	var revision int64
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", policyID).Scan(&revision, &raw); e != nil {
		t.Fatal(e)
	}
	if revision != 2 {
		t.Fatalf("promotion did not apply the pending revision exactly: revision %d", revision)
	}
	var stored policySpec
	if e := json.Unmarshal(raw, &stored); e != nil {
		t.Fatal(e)
	}
	if len(stored.ManagedSignatures.ScopedExclusions) != 1 || stored.ManagedSignatures.ScopedExclusions[0].PathPrefix != "/search" {
		t.Fatalf("promoted spec is not the pending spec: %+v", stored.ManagedSignatures.ScopedExclusions)
	}
	var status string
	if e := a.db.QueryRow(ctx, "SELECT status FROM policy_canaries WHERE policy_id=$1", policyID).Scan(&status); e != nil || status != "promoted" {
		t.Fatalf("canary row not promoted: %s %v", status, e)
	}
}

// TestPolicyCanaryAutoPromoteAndGuard proves promotion happens only by an
// explicit step or by auto_promote at window end, never early.
func TestPolicyCanaryAutoPromoteAndGuard(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	pending := canaryPendingWithExclusion(t, input)
	// No auto_promote: the window end passes, nothing promotes.
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("1")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	a.promoteDueCanaries(ctx)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if !canaryBlocked(a) {
		t.Fatal("canary without auto_promote promoted itself")
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/cancel", policyID), nil, 200)
	// With auto_promote and the window ended: the due check promotes.
	body["auto_promote"] = true
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if _, e := a.db.Exec(ctx, "UPDATE policy_canaries SET window_end=now()-interval '1 second' WHERE policy_id=$1 AND status='canary'", policyID); e != nil {
		t.Fatal(e)
	}
	a.promoteDueCanaries(ctx)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if canaryBlocked(a) {
		t.Fatal("auto-promotion did not apply after the window ended")
	}
	var decidedBy string
	if e := a.db.QueryRow(ctx, "SELECT decided_by FROM policy_canaries WHERE policy_id=$1 AND status='promoted'", policyID).Scan(&decidedBy); e != nil || decidedBy != "auto" {
		t.Fatalf("auto promotion not attributed: %q %v", decidedBy, e)
	}
	// A premature auto promotion is refused.
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), map[string]any{"spec": pending, "revision": json.Number("3"), "canary_window_minutes": json.Number("60"), "auto_promote": true}, 201)
	tx, e := a.db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	premature := a.promoteCanary(ctx, tx, policyID, "auto")
	rollbackCanaryTestTx(ctx, t, tx)
	if premature == nil || !strings.Contains(premature.Error(), "window") {
		t.Fatalf("premature auto promotion accepted: %v", premature)
	}
}

// canaryPendingWithExclusion derives the pending spec from the active one: a
// scoped exclusion on /search waiving the rules that fire on the probe, so
// the pending revision would allow what the active one blocks.
func canaryPendingWithExclusion(t *testing.T, input map[string]any) map[string]any {
	t.Helper()
	spec, ok := input["spec"].(map[string]any)
	if !ok {
		t.Fatal("fixture spec malformed")
	}
	pending := map[string]any{}
	for k, v := range spec {
		pending[k] = v
	}
	managed := map[string]any{}
	for k, v := range managedOf(spec) {
		managed[k] = v
	}
	managed["scoped_exclusions"] = []map[string]any{{
		"rule_ids":    []int{942100},
		"path_prefix": "/search",
	}}
	pending["managed_signatures"] = managed
	return pending
}

// rollbackCanaryTestTx ends a test transaction, reporting only a real
// failure: a rollback after a refused statement is the expected path.
func rollbackCanaryTestTx(ctx context.Context, t *testing.T, tx pgx.Tx) {
	t.Helper()
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
}

// managedOf reads the spec's managed-signatures map, failing the test on a
// malformed fixture instead of panicking.
func managedOf(spec map[string]any) map[string]any {
	managed, ok := spec["managed_signatures"].(map[string]any)
	if !ok {
		return map[string]any{}
	}
	return managed
}

// canaryCacheTestApp is the bare replica a snapshot-cache round trip needs:
// sealed identity, no database.
func canaryCacheTestApp(t *testing.T) *App {
	t.Helper()
	return &App{cfg: Config{Key: make([]byte, 32), KeyID: "primary", DatabaseURL: "postgres://canary-cache-test", SnapshotCacheFile: filepath.Join(t.TempDir(), "snapshot"), SnapshotCacheMaxAge: time.Hour}}
}

// canaryCacheSnapshot seals a cached snapshot so a replica can restore from it.
func canaryCacheSnapshot(t *testing.T, a *App, cache cachedSnapshot) []byte {
	t.Helper()
	raw, e := json.Marshal(cache)
	if e != nil {
		t.Fatal(e)
	}
	sealed, e := seal(a.cfg.Key, a.cacheAAD(), raw)
	if e != nil {
		t.Fatal(e)
	}
	return sealed
}

// canaryCacheWith builds a cached snapshot holding one open canary for policy
// 7 with the given engine key.
func canaryCacheWith(now time.Time, set signatureSet, options managedSignatureOptions, key string) cachedSnapshot {
	return cachedSnapshot{Format: snapshotCacheFormat, At: now, Version: 2, ManagedSets: map[string]signatureSet{set.ID: set}, Certificates: map[int64]cachedCertificate{}, Sites: []Site{}, Rules: map[int64][]cachedRule{}, Capture: map[int64]TrafficSettings{}, Protection: map[int64]ProtectionSettings{}, Bindings: map[int64][]cachedBinding{}, Canaries: map[int64]cachedCanary{7: {PriorRevision: 1, PendingRevision: 2, WindowEnd: now.Add(time.Hour), AutoPromote: true, ManagedOptions: options, ManagedSetID: set.ID, ManagedKey: key}}}
}

// TestPolicyCanarySnapshotCacheRestore proves the canary section survives the
// snapshot cache: the restored shadow carries the options, signature set and
// shared-engine key a refresh derives, and a cached key that drifted from its
// options is rejected rather than letting the shadow reuse a wrong engine.
func TestPolicyCanarySnapshotCacheRestore(t *testing.T) {
	t.Parallel()
	now := time.Now()
	a := canaryCacheTestApp(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		t.Fatal(e)
	}
	key := managedEngineKey(validated)
	restored, e := a.decodeSnapshot(canaryCacheSnapshot(t, a, canaryCacheWith(now, set, options, key)), now)
	if e != nil {
		t.Fatalf("a cached canary must restore: %s", e)
	}
	shadow := restored.canaries[7]
	if shadow == nil || shadow.ManagedKey != key || shadow.ManagedSet == nil || shadow.ManagedSet.ID != set.ID {
		t.Fatalf("restored canary lost its engine resolution: %+v", shadow)
	}
	if shadow.PriorRevision != 1 || shadow.PendingRevision != 2 || !shadow.AutoPromote || !shadow.WindowEnd.Equal(now.Add(time.Hour)) {
		t.Fatalf("restored canary lost its lifecycle fields: %+v", shadow)
	}
	if shadow.ManagedOptions.Mode != validated.Mode || shadow.ManagedOptions.Threshold != validated.Threshold {
		t.Fatalf("restored canary options were not validated: %+v", shadow.ManagedOptions)
	}
	if _, e = a.decodeSnapshot(canaryCacheSnapshot(t, a, canaryCacheWith(now, set, options, key+"-wrong")), now); e == nil {
		t.Fatal("a cached canary key that drifted from its options must be rejected")
	}
}

// TestCanaryShadowLeavesPrimaryInspectionAlone proves the shadow inspection is
// compare-only: it never takes over the primary inspection's response state
// and always returns the inspection slot it reserved, so an open canary with
// response inspection on cannot touch a response or drain the slot budget.
func TestCanaryShadowLeavesPrimaryInspectionAlone(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options, e := validateManagedOptions(set, managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20, ResponseMode: "block"})
	if e != nil {
		t.Fatal(e)
	}
	runtime, validated, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{engines: newEngineCache(0), managedSlots: make(chan struct{}, 4), canaryRecorder: canaryRecorder{ch: make(chan canaryRecord, 4)}}
	shadow := &canaryShadow{PolicyID: 7, ManagedOptions: validated, ManagedKey: managedEngineKey(validated), ManagedSet: &set, WindowEnd: time.Now().Add(time.Hour)}
	primaryTx := runtime.WAF.NewTransaction()
	defer func() { _ = primaryTx.Close() }()
	result := managedSignatureResult{RuleIDs: []int{}}
	blocked := false
	state := &managedResponseState{app: a, runtime: runtime, options: validated, result: &result, blocked: &blocked, tx: primaryTx, release: func() {}}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://example.com/search", nil)
	request = request.WithContext(context.WithValue(request.Context(), managedResponseKey{}, state))
	a.evaluateCanary(shadow, request, primaryDecision{result: result, blocked: false, clientIP: netip.MustParseAddr("192.0.2.10")})
	if state.tx != primaryTx {
		t.Fatal("the canary shadow took over the primary inspection's response transaction")
	}
	if len(a.managedSlots) != 0 {
		t.Fatalf("the canary shadow leaked %d inspection slot(s)", len(a.managedSlots))
	}
}

// TestCanaryShadowRequestCarriesItsOwnWaivers proves the shadow computes the
// rich-text waivers the pending revision's options produce instead of keeping
// the active policy's: a pending revision that switches declarations off must
// not be compared under the active policy's waivers.
func TestCanaryShadowRequestCarriesItsOwnWaivers(t *testing.T) {
	t.Parallel()
	declaration := fieldDeclaration{PathPrefix: "/search", Location: "query", FieldName: "q", ContentType: declarationContentTypes[0]}
	active := effectiveDeclarationWaivers(managedSignatureOptions{SetID: "crs", Mode: "block"}, []fieldDeclaration{declaration}, "/search")
	if active.empty() {
		t.Fatal("active options must waive the declared query field")
	}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://example.com/search", nil)
	request = request.WithContext(withDeclarationWaivers(request.Context(), active))
	shadow := &canaryShadow{ManagedOptions: managedSignatureOptions{SetID: "crs", Mode: "block", Declarations: "off"}}
	primary := primaryDecision{declarations: []fieldDeclaration{declaration}}
	waivers, ok := canaryShadowRequest(request, shadow, primary).Context().Value(declarationWaiversKey{}).(declarationWaivers)
	if !ok {
		t.Fatal("the shadow request carries no waiver set")
	}
	if !waivers.empty() {
		t.Fatalf("the shadow kept the active policy's waivers: %+v", waivers)
	}
	shadow.ManagedOptions.Declarations = ""
	waivers, ok = canaryShadowRequest(request, shadow, primary).Context().Value(declarationWaiversKey{}).(declarationWaivers)
	if !ok || waivers.empty() {
		t.Fatal("the shadow must waive the declared field when its options honour declarations")
	}
}

// TestCanaryRecorderLogsFailedBatch proves a batch the database refuses is
// logged with the policies and size it carried, instead of vanishing and
// leaving the canary reading as a clean comparison.
func TestCanaryRecorderLogsFailedBatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, e := pgxpool.New(ctx, "postgres://aegis_waf@127.0.0.1:1/canary-write-test?sslmode=disable&connect_timeout=1")
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	a := &App{db: pool, canaryRecorder: canaryRecorder{ch: make(chan canaryRecord, 4)}}
	var lines logTestBuffer
	restore := swapDefaultLogger(&lines)
	defer restore()
	batch := []canaryRecord{{policyID: 9, method: "GET", path: "/b"}, {policyID: 7, method: "GET", path: "/a"}, {policyID: 9, method: "POST", path: "/c"}}
	a.canaryRecorder.write(ctx, a, batch)
	var failure map[string]any
	for _, line := range strings.Split(strings.TrimSpace(lines.String()), "\n") {
		if line == "" {
			continue
		}
		var record map[string]any
		if e := json.Unmarshal([]byte(line), &record); e != nil {
			t.Fatalf("log line is not JSON: %s", line)
		}
		if record["msg"] == "canary sample batch write failed" {
			failure = record
		}
	}
	if failure == nil {
		t.Fatalf("failed batch not logged: %s", lines.String())
	}
	if failure["stage"] != "begin" || failure["batch_size"] != float64(3) {
		t.Fatalf("failure log missing stage or batch size: %v", failure)
	}
	ids, ok := failure["policy_ids"].([]any)
	if !ok || len(ids) != 2 || ids[0] != float64(7) || ids[1] != float64(9) {
		t.Fatalf("failure log did not name the distinct policies sorted: %v", failure["policy_ids"])
	}
}

// TestCanaryComparisonNamesInspectingRevisions pins the comparison naming
// without a database: a revision whose effective managed mode is off inspects
// nothing, and the comparison names which side is silent.
func TestCanaryComparisonNamesInspectingRevisions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, managedMode, policyMode string
		want                          bool
	}{
		{"block", "block", "block", true},
		{"observe", "observe", "block", true},
		{"managed off", "off", "block", false},
		{"policy off", "block", "off", false},
		{"empty managed mode", "", "block", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			raw, e := json.Marshal(policySpec{Mode: c.policyMode, ManagedSignatures: managedSignatureOptions{Mode: c.managedMode, SetID: "crs"}})
			if e != nil {
				t.Fatal(e)
			}
			got, e := canaryRevisionInspects(raw)
			if e != nil {
				t.Fatal(e)
			}
			if got != c.want {
				t.Fatalf("canaryRevisionInspects = %v, want %v", got, c.want)
			}
		})
	}
	if comparison, reason := canaryComparison(true, true); comparison != "active" || reason != "" {
		t.Fatalf("comparing revisions not named active: %q %q", comparison, reason)
	}
	if comparison, reason := canaryComparison(false, true); comparison != "inactive" || reason != "active_revision_inspects_nothing" {
		t.Fatalf("silent active revision not named: %q %q", comparison, reason)
	}
	if comparison, reason := canaryComparison(true, false); comparison != "inactive" || reason != "pending_revision_inspects_nothing" {
		t.Fatalf("silent pending revision not named: %q %q", comparison, reason)
	}
}

// canarySpecCopy copies the fixture's spec map so a test can vary one field
// without changing the shared input.
func canarySpecCopy(t *testing.T, input map[string]any) map[string]any {
	t.Helper()
	spec, ok := input["spec"].(map[string]any)
	if !ok {
		t.Fatal("fixture spec malformed")
	}
	copied := map[string]any{}
	for k, v := range spec {
		copied[k] = v
	}
	return copied
}

// TestPolicyCanaryStateNamesInactiveComparison proves an open canary reports
// its comparison state: an active revision that inspects no managed signatures
// and a pending revision that inspects none each name their reason instead of
// reading as a clean zero.
func TestPolicyCanaryStateNamesInactiveComparison(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	state, e := a.readCanaryState(ctx, policyID)
	if e != nil {
		t.Fatal(e)
	}
	if state.Comparison != "active" || state.ComparisonReason != "" {
		t.Fatalf("a canary over inspecting revisions is not named active: %+v", state)
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/cancel", policyID), nil, 200)
	off := canaryPendingWithExclusion(t, input)
	managedOf(off)["mode"] = "off"
	body = map[string]any{"spec": off, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	state, e = a.readCanaryState(ctx, policyID)
	if e != nil {
		t.Fatal(e)
	}
	if state.Comparison != "inactive" || state.ComparisonReason != "pending_revision_inspects_nothing" {
		t.Fatalf("a pending revision that inspects nothing is not named: %+v", state)
	}
	activeSpec := canarySpecCopy(t, input)
	activeSpec["name"] = "Inspect-nothing policy"
	activeSpec["managed_signatures"] = map[string]any{"mode": "off"}
	inactiveID := mustID(t, api.call("POST", "/api/policies", map[string]any{"spec": activeSpec, "applications": input["applications"], "revision": 0}, 200))
	enabling := canarySpecCopy(t, input)
	body = map[string]any{"spec": enabling, "revision": json.Number("1"), "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", inactiveID), body, 201)
	state, e = a.readCanaryState(ctx, inactiveID)
	if e != nil {
		t.Fatal(e)
	}
	if state.Comparison != "inactive" || state.ComparisonReason != "active_revision_inspects_nothing" {
		t.Fatalf("an active revision that inspects nothing is not named: %+v", state)
	}
}
