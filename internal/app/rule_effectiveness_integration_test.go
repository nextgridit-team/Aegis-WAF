package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type ruleEffectListRow struct {
	ID                int64              `json:"id"`
	SiteID            int64              `json:"site_id"`
	Name              string             `json:"name"`
	Action            string             `json:"action"`
	Status            string             `json:"status"`
	Spec              json.RawMessage    `json:"spec"`
	Effective         bool               `json:"effective"`
	EffectiveScope    string             `json:"effective_scope"`
	EffectiveSource   string             `json:"effective_source"`
	EffectiveReason   string             `json:"effective_reason"`
	EffectivePolicies []ruleEffectPolicy `json:"effective_policies"`
}

type ruleEffectFixture struct {
	app       *App
	api       testAPI
	observeID int64
	freeSite  int64
	shopSite  int64
}

func newRuleEffectFixture(t *testing.T) ruleEffectFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar, Timeout: 20 * time.Second}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "rule effect test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "rule effect test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	var observe int64
	if e := a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key=$1", baselineObservePolicyKey).Scan(&observe); e != nil {
		t.Fatal(e)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	t.Cleanup(up.Close)
	create := func(body map[string]any) int64 {
		body["upstream"], body["enabled"], body["redirect_https"] = up.URL, true, false
		return mustID(t, api.call("POST", "/api/sites", body, 200))
	}
	free := create(map[string]any{"initial_policy_id": 0, "name": "Free app", "hostnames": []string{"free.test"}})
	shop := create(map[string]any{"initial_policy_id": observe, "name": "Shop", "hostnames": []string{"shop.test"}})
	return ruleEffectFixture{a, api, observe, free, shop}
}

func readRuleEffectRows(t *testing.T, api testAPI) map[int64]ruleEffectListRow {
	t.Helper()
	var rows []ruleEffectListRow
	if e := json.Unmarshal(api.call("GET", "/api/rules", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	out := map[int64]ruleEffectListRow{}
	for _, row := range rows {
		out[row.ID] = row
	}
	return out
}

func createEffectRule(t *testing.T, api testAPI, site int64) int64 {
	t.Helper()
	spec := probeRule("path", "", "equals", "/.env")
	spec.Scope.SiteID = site
	return mustID(t, api.call("POST", "/api/rules", spec, 200))
}

func decodeEffectMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if e := json.Unmarshal(raw, &out); e != nil {
		t.Fatal(e)
	}
	return out
}

func TestRuleListAndActivationReportPolicyReplacement(t *testing.T) {
	t.Parallel()
	f := newRuleEffectFixture(t)
	freeRule := createEffectRule(t, f.api, f.freeSite)
	shopRule := createEffectRule(t, f.api, f.shopSite)
	rows := readRuleEffectRows(t, f.api)
	if free := rows[freeRule]; free.Status != "draft" || free.Effective || free.EffectiveScope != ruleScopeNone || free.EffectiveReason != ruleReasonNotActivated || free.EffectiveSource != ruleSourceStandalone || len(free.EffectivePolicies) != 0 {
		t.Fatalf("unpublished rule on a policy-free application misreported: %+v", free)
	}
	if shop := rows[shopRule]; shop.Effective || shop.EffectiveScope != ruleScopeNone || shop.EffectiveReason != ruleReasonAssigned || shop.EffectiveSource != ruleSourcePolicy || len(shop.EffectivePolicies) != 1 || shop.EffectivePolicies[0].Name != "Baseline protection (Observe)" || shop.EffectivePolicies[0].Mode != "observe" || shop.EffectivePolicies[0].UsesRule {
		t.Fatalf("rule replaced by an Observe policy misreported: %+v", shop)
	}
	freeAnswer := decodeEffectMap(t, f.api.call("POST", fmt.Sprintf("/api/rules/%d/activate", freeRule), map[string]any{"action": "block", "ttl_seconds": 300}, 200))
	if freeAnswer["in_effect"] != true || freeAnswer["effective"] != true || freeAnswer["effective_scope"] != ruleScopeAll || freeAnswer["effective_source"] != ruleSourceStandalone {
		t.Fatalf("standalone activation answer wrong: %v", freeAnswer)
	}
	if _, caveat := freeAnswer["message"]; caveat {
		t.Fatalf("standalone activation reported a policy caveat: %v", freeAnswer)
	}
	shopAnswer := decodeEffectMap(t, f.api.call("POST", fmt.Sprintf("/api/rules/%d/activate", shopRule), map[string]any{"action": "block", "ttl_seconds": 300}, 200))
	if shopAnswer["in_effect"] != false || shopAnswer["effective"] != false || shopAnswer["policy_bound"] != true || shopAnswer["effective_scope"] != ruleScopeNone || shopAnswer["effective_reason"] != ruleReasonAssigned || shopAnswer["effective_source"] != ruleSourcePolicy {
		t.Fatalf("policy-bound activation answer misreported effect: %v", shopAnswer)
	}
	message, ok := shopAnswer["message"].(string)
	if !ok || !strings.Contains(message, "Baseline protection (Observe)") || strings.Contains(message, "(Observe) (Observe)") || !strings.Contains(message, "Add the rule to the policy") {
		t.Fatalf("policy-bound activation answer does not name the policy and remedies: %q", message)
	}
	full := readRuleEffectRows(t, f.api)
	if full[shopRule].Status != "block" || full[shopRule].Effective || len(full[shopRule].Spec) == 0 {
		t.Fatalf("full list lost the activated policy-bound rule: %+v", full[shopRule])
	}
	if !full[freeRule].Effective || full[freeRule].EffectiveScope != ruleScopeAll || full[freeRule].EffectiveSource != ruleSourceStandalone {
		t.Fatalf("full list misreports the live standalone rule: %+v", full[freeRule])
	}
	// The console now tells the truth without changing what the gateway does.
	if e := f.app.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	for _, check := range []struct {
		host string
		want int
	}{{"free.test", http.StatusForbidden}, {"shop.test", http.StatusOK}} {
		request := httptest.NewRequestWithContext(context.Background(), "GET", "http://"+check.host+"/.env", nil)
		recorder := httptest.NewRecorder()
		f.app.Public(recorder, request)
		if recorder.Code != check.want {
			t.Fatalf("%s: got %d want %d", check.host, recorder.Code, check.want)
		}
	}
}

func TestRuleEffectivenessReportsScopedPolicies(t *testing.T) {
	t.Parallel()
	f := newRuleEffectFixture(t)
	scopedSite := mustID(t, f.api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Office app", "hostnames": []string{"office.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false}, 200))
	policy := policyInput{Spec: policySpecInput{Name: "Office policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}}}
	policyID := mustID(t, f.api.call("POST", "/api/policies", policy, 200))
	if _, e := f.app.db.Exec(context.Background(), "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,'{10.0.0.0/8}',10)", policyID, scopedSite); e != nil {
		t.Fatal(e)
	}
	rule := createEffectRule(t, f.api, scopedSite)
	answer := decodeEffectMap(t, f.api.call("POST", fmt.Sprintf("/api/rules/%d/activate", rule), map[string]any{"action": "block", "ttl_seconds": 300}, 200))
	if answer["in_effect"] != true || answer["effective"] != true || answer["effective_scope"] != ruleScopeSome || answer["effective_reason"] != ruleReasonScoped || answer["effective_source"] != ruleSourceStandalone {
		t.Fatalf("scoped policy activation answer wrong: %v", answer)
	}
	policies, ok := answer["effective_policies"].([]any)
	if !ok || len(policies) != 1 {
		t.Fatalf("scoped policy missing from effective_policies: %v", answer)
	}
	entry, ok := policies[0].(map[string]any)
	if !ok {
		t.Fatalf("scoped policy view is not an object: %v", policies[0])
	}
	scopes, ok := entry["source_cidrs"].([]any)
	if !ok || entry["name"] != "Office policy" || entry["uses_rule"] != false || len(scopes) != 1 || scopes[0] != "10.0.0.0/8" {
		t.Fatalf("scoped policy entry wrong: %v", entry)
	}
	rows := readRuleEffectRows(t, f.api)
	if got := rows[rule]; !got.Effective || got.EffectiveScope != ruleScopeSome || got.EffectiveReason != ruleReasonScoped || len(got.EffectivePolicies) != 1 || len(got.EffectivePolicies[0].SourceCIDRs) != 1 {
		t.Fatalf("rule list does not report the partial scoped effect: %+v", got)
	}
}

func TestRuleEffectivenessReportsSelectedPolicyRules(t *testing.T) {
	t.Parallel()
	f := newRuleEffectFixture(t)
	rule := createEffectRule(t, f.api, f.freeSite)
	policy := policyInput{
		Spec:         policySpecInput{Name: "Probe policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Probe group", RuleIDs: []int64{rule}}}},
		Applications: []policyAssignment{{SiteID: f.freeSite, SourceCIDRs: []string{}}},
	}
	mustID(t, f.api.call("POST", "/api/policies", policy, 200))
	rows := readRuleEffectRows(t, f.api)
	if got := rows[rule]; !got.Effective || got.EffectiveScope != ruleScopeAll || got.EffectiveSource != ruleSourcePolicy || got.EffectiveReason != "" || len(got.EffectivePolicies) != 1 || !got.EffectivePolicies[0].UsesRule {
		t.Fatalf("rule selected by its application's policy not reported in use: %+v", got)
	}
	answer := decodeEffectMap(t, f.api.call("POST", fmt.Sprintf("/api/rules/%d/activate", rule), map[string]any{"action": "block", "ttl_seconds": 300}, 200))
	message, ok := answer["message"].(string)
	if !ok || answer["effective"] != true || answer["effective_scope"] != ruleScopeAll || answer["effective_source"] != ruleSourcePolicy || !strings.Contains(message, "Probe policy") || !strings.Contains(message, "frozen copy") {
		t.Fatalf("selected policy activation answer wrong: %v", answer)
	}
	if e := f.app.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://free.test/.env", nil)
	recorder := httptest.NewRecorder()
	f.app.Public(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("policy group copy did not block: %d", recorder.Code)
	}
}

func TestRuleEffectivenessReportsOffPolicySelection(t *testing.T) {
	t.Parallel()
	f := newRuleEffectFixture(t)
	rule := createEffectRule(t, f.api, f.freeSite)
	policy := policyInput{
		Spec:         policySpecInput{Name: "Paused policy", Mode: "off", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Probe group", RuleIDs: []int64{rule}}}},
		Applications: []policyAssignment{{SiteID: f.freeSite, SourceCIDRs: []string{}}},
	}
	mustID(t, f.api.call("POST", "/api/policies", policy, 200))
	rows := readRuleEffectRows(t, f.api)
	if got := rows[rule]; got.Effective || got.EffectiveScope != ruleScopeNone || got.EffectiveReason != ruleReasonPolicyOff || len(got.EffectivePolicies) != 1 || !got.EffectivePolicies[0].UsesRule {
		t.Fatalf("rule selected by an off policy misreported: %+v", got)
	}
	answer := decodeEffectMap(t, f.api.call("POST", fmt.Sprintf("/api/rules/%d/activate", rule), map[string]any{"action": "block", "ttl_seconds": 300}, 200))
	if answer["effective"] != false || answer["effective_reason"] != ruleReasonPolicyOff {
		t.Fatalf("off policy activation answer wrong: %v", answer)
	}
}

func TestScopedAgentKeyReadsRuleEffectiveness(t *testing.T) {
	t.Parallel()
	f := newRuleEffectFixture(t)
	createEffectRule(t, f.api, f.freeSite)
	shopRule := createEffectRule(t, f.api, f.shopSite)
	server := httptest.NewTLSServer(f.app.Management())
	t.Cleanup(server.Close)
	peer := mustID(t, f.api.call("POST", "/api/address-objects", map[string]string{"name": "Rule effect peer", "value": "127.0.0.1"}, 200))
	f.api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Rule effect key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}}
	secret := boundaryKey(t, f.api, boundaryInput(base, map[string]any{"scopes": []string{"read"}, "application_scope": []int64{f.shopSite}}))
	var rows []ruleEffectListRow
	if e := json.Unmarshal([]byte(boundaryKeySession(t, server, secret).mustCall("list_rules", map[string]any{})), &rows); e != nil {
		t.Fatal(e)
	}
	if len(rows) != 1 || rows[0].ID != shopRule {
		t.Fatalf("key for one application reads other rules: %+v", rows)
	}
	if got := rows[0]; got.Effective || got.EffectiveReason != ruleReasonAssigned || len(got.EffectivePolicies) != 1 {
		t.Fatalf("key for one application misses the verdict: %+v", got)
	}
}
