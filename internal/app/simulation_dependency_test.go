package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSimulationReceiptDependencies pins the dependency scope of a receipt
// (#609): a change to another application, or to an address object nothing
// references, leaves the receipt valid; a change to an address object the
// evaluated application's settings resolve voids it.
func TestSimulationReceiptDependencies(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	upstream := a.active.Load().routes["bot.test"].site.Upstream
	obj := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Trusted peer", "value": "198.51.100.7"}, 200))
	settings := defaultProtection()
	settings.TrustedAddresses = addressSelection{ObjectIDs: []int64{obj}}
	api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), settings, 200)
	rule := probeRule("path", "", "regex", `^/private`)
	rule.Scope.SiteID = site
	ruleID := mustID(t, api.call("POST", "/api/rules", rule, 200))
	other := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Other app", "hostnames": []string{"other.test"}, "upstream": upstream, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	var key struct {
		ID int64 `json:"id"`
	}
	if e := json.Unmarshal(api.call("POST", "/api/agent-keys", map[string]any{"name": "Dependency simulator", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read", "enforce", "configuration"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	principal := agentPrincipal{ID: key.ID, Scopes: []string{"read", "enforce", "configuration"}}
	mux := http.NewServeMux()
	ruleAPI(a, mux)
	dashboardAPI(a, mux)
	policyAPI(a, mux)
	addressAPI(a, mux)
	input := simulationInput{Method: "POST", Path: fmt.Sprintf("/api/rules/%d/activate", ruleID), Input: json.RawMessage(`{"action":"block","ttl_seconds":300}`), TestPayloads: []simulationPayload{{Host: "bot.test", Path: "/private/key", Expected: "block"}, {Host: "bot.test", Path: "/", Expected: "allow"}}}
	simulate := func(in simulationInput) simulationSummary {
		t.Helper()
		summary, e := a.simulateRuleImpact(ctx, principal, mux, in)
		if e != nil || !summary.Eligible || summary.ID == "" {
			t.Fatalf("simulation failed: %+v, %v", summary, e)
		}
		return summary
	}
	apply := func(in simulationInput, receipt string) int {
		t.Helper()
		digest, e := simulationCandidateHash(in.Method, in.Path, in.Input)
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequestWithContext(ctx, in.Method, in.Path, strings.NewReader(string(in.Input)))
		r.Header.Set("Content-Type", "application/json")
		_, pattern := mux.Handler(r)
		r = r.WithContext(context.WithValue(ctx, agentInvocationKey{}, agentInvocation{Principal: principal, Pattern: pattern, Scope: agentScopeFor(pattern), SimulationID: receipt, CandidateHash: digest}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	summary := simulate(input)
	otherSettings := defaultProtection()
	otherSettings.Mode = "block"
	otherSettings.RequestsPerSecond = 30
	otherSettings.Burst = 65
	api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", other), otherSettings, 200)
	if got := apply(input, summary.ID); got != 200 {
		t.Fatal("unrelated application change voided receipt", got)
	}
	summary = simulate(input)
	api.call("PUT", fmt.Sprintf("/api/address-objects/%d", obj), map[string]string{"name": "Trusted peer", "value": "198.51.100.8"}, 200)
	if got := apply(input, summary.ID); got != 428 {
		t.Fatal("referenced address object change kept receipt", got)
	}
	summary = simulate(input)
	edited := rule
	edited.All = append([]RuleCondition{}, rule.All...)
	edited.All[0].Value = json.RawMessage(`"^/other"`)
	api.call("PUT", fmt.Sprintf("/api/rules/%d", ruleID), edited, 200)
	if got := apply(input, summary.ID); got != 428 {
		t.Fatal("rule library change kept receipt", got)
	}
	// The acceptance example: an unused address object does not void a
	// receipt for a policy change.
	policy := policyInput{Spec: policySpecInput{Name: "Dependency policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	policyID := mustID(t, api.call("POST", "/api/policies", policy, 200))
	policy.Revision = 1
	policy.Spec.Name = "Dependency policy updated"
	raw, e := json.Marshal(policy)
	if e != nil {
		t.Fatal(e)
	}
	policyChange := simulationInput{Method: "PUT", Path: fmt.Sprintf("/api/policies/%d", policyID), Input: raw, TestPayloads: []simulationPayload{{Host: "bot.test", Path: "/", Expected: "allow"}}}
	summary = simulate(policyChange)
	api.call("POST", "/api/address-objects", map[string]string{"name": "Unused policy object", "value": "192.0.2.57"}, 200)
	if got := apply(policyChange, summary.ID); got != 200 {
		t.Fatal("unused address object voided policy receipt", got)
	}
}
