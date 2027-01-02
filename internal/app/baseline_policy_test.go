package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestBaselinePolicyProvisioningAndAssignment(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	ctx := context.Background()
	var id int64
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT p.id,p.spec FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key='baseline-protection'").Scan(&id, &raw); e != nil {
		t.Fatal(e)
	}
	var baseline policySpec
	if e := json.Unmarshal(raw, &baseline); e != nil {
		t.Fatal(e)
	}
	if baseline.Name != "Baseline protection" || baseline.Mode != "block" || baseline.ManagedSignatures.Mode != "block" || baseline.ManagedSignatures.Paranoia != 1 || baseline.ManagedSignatures.BodyLimit != 1<<20 || baseline.BotEnabled || baseline.FloodEnabled || baseline.ManagedSignatures.ResponseMode != "off" || baseline.ManagedSignatures.ResponseBodyLimit != 256<<10 || baseline.ManagedSignatures.BodyLimitAction != "reject" {
		t.Fatalf("unexpected baseline %+v", baseline)
	}
	if !baseline.ManagedSignatures.DetectionPack {
		t.Fatal("seeded baseline must ship with the detection pack enabled")
	}
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "baseline test password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	mustDecode(t, api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "baseline test password 123"}, 200), &login)
	api.csrf = login["csrf"]
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	defer upstream.Close()
	input := map[string]any{"name": "Baseline app", "hostnames": []string{"baseline.test"}, "upstream": upstream.URL, "enabled": true, "redirect_https": false, "initial_policy_id": id}
	site := mustID(t, api.call("POST", "/api/sites", input, 200))
	for _, replica := range []*App{a, b} {
		if e := replica.refresh(ctx); e != nil {
			t.Fatal(e)
		}
		for _, attack := range []bool{false, true} {
			target := "http://baseline.test/products"
			want := 202
			if attack {
				target += "?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
				want = 403
			}
			request := httptest.NewRequestWithContext(context.Background(), "GET", target, nil)
			request.Header.Set("User-Agent", "browser")
			request.Header.Set("Accept", "text/html")
			response := httptest.NewRecorder()
			replica.Public(response, request)
			if response.Code != want {
				t.Fatalf("baseline HTTP %d want %d", response.Code, want)
			}
		}
	}
	input["initial_policy_id"] = 999999
	input["hostnames"] = []string{"missing-policy.test"}
	api.call("POST", "/api/sites", input, 400)
	var sites int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM sites").Scan(&sites); e != nil {
		t.Fatal(e)
	}
	if sites != 1 {
		t.Fatal("failed policy assignment committed a site")
	}
	modified := policySpecInput{Name: "My baseline", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, ManagedSignatures: baseline.ManagedSignatures}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", id), policyInput{Revision: 2, Spec: modified, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}, 200)
	// Simulate an existing installation before the provisioning marker existed.
	// The user's edited policy and its assignments must remain untouched.
	if _, e := a.db.Exec(ctx, "DELETE FROM built_in_policies"); e != nil {
		t.Fatal(e)
	}
	for _, replica := range []*App{a, b} {
		if e := replica.initialize(ctx); e != nil {
			t.Fatal(e)
		}
	}
	var oldName string
	var revision int64
	if e := a.db.QueryRow(ctx, "SELECT spec->>'name',revision FROM policies WHERE id=$1", id).Scan(&oldName, &revision); e != nil {
		t.Fatal(e)
	}
	if oldName != "My baseline" || revision != 3 {
		t.Fatal("provisioning changed existing policy")
	}
	var assigned int64
	if e := a.db.QueryRow(ctx, "SELECT policy_id FROM policy_assignments WHERE site_id=$1", site).Scan(&assigned); e != nil {
		t.Fatal(e)
	}
	if assigned != id {
		t.Fatal("provisioning reassigned existing application")
	}
	var newID int64
	if e := a.db.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&newID); e != nil {
		t.Fatal(e)
	}
	if newID == id || newID == 0 {
		t.Fatal("baseline was not provisioned exactly once")
	}
	api.call("DELETE", fmt.Sprintf("/api/policies/%d", newID), map[string]int64{"revision": 1}, 200)
	for _, replica := range []*App{a, b} {
		if e := replica.initialize(ctx); e != nil {
			t.Fatal(e)
		}
	}
	var recreated bool
	if e := a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM policies WHERE id=$1)", newID).Scan(&recreated); e != nil {
		t.Fatal(e)
	}
	if recreated {
		t.Fatal("deleted baseline recreated on restart")
	}
	var name string
	if e := a.db.QueryRow(ctx, "SELECT spec->>'name' FROM policies WHERE id=$1", id).Scan(&name); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(name, "My baseline") {
		t.Fatal("existing policy lost")
	}
}

// Pre-existing baselines gain detection_pack exactly once: the upgrade fires
// when the field is absent, never re-enables an operator's explicit "off", and
// leaves the marker query empty afterwards.
func TestBaselineDetectionPackUpgradeIsOneTime(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	var id int64
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT p.id,p.spec FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key='baseline-protection'").Scan(&id, &raw); e != nil {
		t.Fatal(e)
	}
	// Rewind the spec to its pre-pack shape: same settings, no detection_pack field.
	var spec map[string]any
	if e := json.Unmarshal(raw, &spec); e != nil {
		t.Fatal(e)
	}
	managed, ok := spec["managed_signatures"].(map[string]any)
	if !ok {
		t.Fatal("policy spec lost managed_signatures")
	}
	delete(managed, "detection_pack")
	rewound, e := json.Marshal(spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "UPDATE policies SET spec=$2 WHERE id=$1", id, rewound); e != nil {
		t.Fatal(e)
	}
	upgrade := func() {
		tx, e := a.db.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() {
			if e := tx.Rollback(ctx); e != nil {
				t.Logf("rollback: %v", e)
			}
		}()
		if e := seedBaselinePolicy(ctx, tx); e != nil {
			t.Fatal(e)
		}
		if e := tx.Commit(ctx); e != nil {
			t.Fatal(e)
		}
	}
	upgrade()
	var enabled bool
	if e := a.db.QueryRow(ctx, "SELECT (p.spec->'managed_signatures'->>'detection_pack')::boolean FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key='baseline-protection'").Scan(&enabled); e != nil || !enabled {
		t.Fatal("pre-existing baseline did not gain the detection pack", e)
	}
	// An operator turning the pack off must keep that choice across restarts.
	if _, e := a.db.Exec(ctx, "UPDATE policies SET spec=jsonb_set(spec, '{managed_signatures,detection_pack}', 'false') WHERE id=$1", id); e != nil {
		t.Fatal(e)
	}
	upgrade()
	if e := a.db.QueryRow(ctx, "SELECT (p.spec->'managed_signatures'->>'detection_pack')::boolean FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key='baseline-protection'").Scan(&enabled); e != nil || enabled {
		t.Fatal("upgrade re-enabled an explicitly disabled detection pack", e)
	}
}

// editorRuleID extracts a rule_id from a stored rule entry in the editor's
// read shape; every entry carries one, so a missing ID is a spec bug.
func editorRuleID(t *testing.T, entry map[string]any) int64 {
	t.Helper()
	id, ok := entry["rule_id"].(float64)
	if !ok {
		t.Fatalf("rule entry %v lacks rule_id", entry)
	}
	return int64(id)
}

// The operator's off must survive the real save path and every later boot:
// both the editor's omit-when-unchecked shape and an explicit false from API
// clients must leave detection_pack present-and-false in the stored spec, so
// the one-time baseline upgrade never re-enables the pack (no phantom
// revision, no 'system' audit row).
func TestBaselineDetectionPackOffSurvivesRealSave(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "detection pack save password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "detection pack save password 123"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	var id int64
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT p.id,p.spec FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key='baseline-protection'").Scan(&id, &raw); e != nil {
		t.Fatal(e)
	}
	// editorInput converts the stored spec into the write shape the web editor
	// sends: the read view's expanded community and group rule arrays collapse
	// to rule_ids lists.
	editorInput := func() map[string]any {
		var spec map[string]any
		if e := json.Unmarshal(raw, &spec); e != nil {
			t.Fatal(e)
		}
		if community, ok := spec["community_mitigations"].(map[string]any); ok {
			ids := []int64{}
			if rules, ok := community["rules"].([]any); ok {
				for _, rule := range rules {
					if entry, ok := rule.(map[string]any); ok {
						ids = append(ids, editorRuleID(t, entry))
					}
				}
			}
			community["rule_ids"] = ids
			delete(community, "rules")
		}
		if groups, ok := spec["groups"].([]any); ok {
			for _, group := range groups {
				entry, ok := group.(map[string]any)
				if !ok {
					continue
				}
				ids := []int64{}
				if rules, ok := entry["rules"].([]any); ok {
					for _, rule := range rules {
						if r, ok := rule.(map[string]any); ok {
							ids = append(ids, editorRuleID(t, r))
						}
					}
				}
				entry["rule_ids"] = ids
				delete(entry, "rules")
			}
		}
		return spec
	}
	for _, variant := range []string{"editor omit", "explicit false"} {
		var revision int64
		if e := a.db.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", id).Scan(&revision); e != nil {
			t.Fatal(e)
		}
		spec := editorInput()
		managed, ok := spec["managed_signatures"].(map[string]any)
		if !ok {
			t.Fatal("policy spec lost managed_signatures")
		}
		delete(managed, "detection_pack")
		if variant == "explicit false" {
			managed["detection_pack"] = false
		}
		api.call("PUT", fmt.Sprintf("/api/policies/%d", id), map[string]any{"revision": revision, "spec": spec, "applications": []map[string]any{}}, 200)
		if e := a.initialize(ctx); e != nil {
			t.Fatal(e)
		}
		var present bool
		var enabled bool
		if e := a.db.QueryRow(ctx, "SELECT p.spec->'managed_signatures' ? 'detection_pack',(p.spec->'managed_signatures'->>'detection_pack')::boolean FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key='baseline-protection'").Scan(&present, &enabled); e != nil || !present || enabled {
			t.Fatalf("%s: detection pack not durably off after restart (present=%v enabled=%v err=%v)", variant, present, enabled, e)
		}
		var after int64
		if e := a.db.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", id).Scan(&after); e != nil {
			t.Fatal(e)
		}
		if after != revision+1 {
			t.Fatalf("%s: restart produced a phantom revision (%d after a save from %d)", variant, after, revision)
		}
		var upgrades int
		if e := a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='policy.baseline_detection_pack_enabled'").Scan(&upgrades); e != nil || upgrades != 0 {
			t.Fatalf("%s: restart re-enabled the pack through the upgrade path (rows=%d err=%v)", variant, upgrades, e)
		}
	}
}
