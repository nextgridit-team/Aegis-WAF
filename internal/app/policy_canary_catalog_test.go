package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// canaryRoutePatterns are the four policy-canary lifecycle routes the policy
// area file documents at the MCP enforce scope (issue #506).
var canaryRoutePatterns = []string{
	"POST /api/policies/{id}/canary",
	"GET /api/policies/{id}/canary",
	"POST /api/policies/{id}/canary/promote",
	"POST /api/policies/{id}/canary/cancel",
}

// TestPolicyCanaryRoutesInAgentCatalog pins the catalog, index, scope and
// boundary wiring of the four canary lifecycle routes: each is a catalogued
// enforce operation, the three mutations take the normal policy simulation
// receipt, the served contract documents them instead of disclaiming them,
// and the administrator application-scope map resolves their policy like
// their policy siblings.
func TestPolicyCanaryRoutesInAgentCatalog(t *testing.T) {
	catalog := agentOperationCatalog()
	for _, pattern := range canaryRoutePatterns {
		if catalog[pattern] != "enforce" {
			t.Errorf("catalog %s scope = %q, want enforce", pattern, catalog[pattern])
		}
		query, mapped := adminObjectSiteRoutes[pattern]
		if !mapped || query != "SELECT site_id FROM policy_assignments WHERE policy_id=$1" {
			t.Errorf("%s administrator scope mapping = %q (mapped %t)", pattern, query, mapped)
		}
	}
	for _, pattern := range []string{canaryRoutePatterns[0], canaryRoutePatterns[2], canaryRoutePatterns[3]} {
		if !requiresRuleSimulation(pattern) {
			t.Errorf("%s must take the usual simulation receipt", pattern)
		}
	}
	if requiresRuleSimulation(canaryRoutePatterns[1]) {
		t.Error("the canary state read must not require a simulation receipt")
	}
	if !strings.Contains(agentManagementContract, "All four routes require the MCP `enforce` scope") {
		t.Error("the served contract no longer documents the canary routes' enforce scope")
	}
	if strings.Contains(canaryContractSection(t), "absent from the MCP operation catalog") {
		t.Error("the served contract still says the canary routes are absent from the catalog")
	}
	entry := contractOperationEntry(canaryRoutePatterns[1])
	if !strings.Contains(entry, "would_change") || !strings.Contains(entry, "would_block_more") {
		t.Errorf("canary state entry lacks its payload documentation: %.200s", entry)
	}
}

// canaryContractSection returns the served contract's policy canary section.
// The disclaimer check belongs to that section alone: other area files may
// truthfully say a route stays outside the MCP catalog.
func canaryContractSection(t *testing.T) string {
	t.Helper()
	_, docs := contractSections()
	for _, doc := range docs {
		if strings.HasPrefix(doc, "## Policy canaries\n") {
			return doc
		}
	}
	t.Fatal("the served contract has no Policy canaries section")
	return ""
}

// canaryTestReceipt is the subset of a simulation summary the test needs to
// turn one simulate_rule_impact call into a mutation receipt.
type canaryTestReceipt struct {
	ID       string `json:"simulation_id"`
	Eligible bool   `json:"eligible_for_enforcement"`
}

func canaryTestDecode(t *testing.T, text string, into any) {
	t.Helper()
	if e := json.Unmarshal([]byte(text), into); e != nil {
		t.Fatalf("answer is not JSON: %v %.300s", e, text)
	}
}

// canaryTestReceiptFor simulates one canary operation and returns its
// receipt id. The probe payload is the fixture's injection request: the
// active revision blocks it, the pending revision allows it.
func canaryTestReceiptFor(t *testing.T, agent boundaryClient, path string, input map[string]any, expected string) string {
	t.Helper()
	text := agent.mustCall("simulate_rule_impact", map[string]any{
		"method": "POST", "path": path, "input": input,
		"test_payloads": []any{map[string]any{"host": "bot.test", "path": "/search?q=1%27%20OR%20%271%27%3D%271", "expected": expected}},
	})
	var receipt canaryTestReceipt
	canaryTestDecode(t, text, &receipt)
	if !receipt.Eligible || receipt.ID == "" {
		t.Fatalf("simulation receipt: %+v (%.400s)", receipt, text)
	}
	return receipt.ID
}

// canaryTestWaitSample polls the stored canary state until the would_change
// counter reaches the wanted value or the ceiling passes.
func canaryTestWaitSample(t *testing.T, a *App, policyID, want int64) canaryState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var state canaryState
	for time.Now().Before(deadline) {
		var e error
		state, e = a.readCanaryState(context.Background(), policyID)
		if e == nil && state.WouldAllowMore >= want {
			return state
		}
		time.Sleep(20 * time.Millisecond)
	}
	return state
}

// TestPolicyCanaryLifecycleThroughMCP drives the whole canary lifecycle as an
// agent enforcement key: the four routes are listed, the three mutations are
// refused without a simulation receipt, and with one they start a canary,
// read its would_change state in one management_read call, promote it, start
// a second and cancel it. A read-only key cannot read the canary state.
func TestPolicyCanaryLifecycleThroughMCP(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Canary agent", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, api, map[string]any{
		"name": "Canary agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}},
		"scopes": []string{"read", "enforce"},
	})
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	agent := boundaryKeySession(t, srv, secret)
	readOnly := boundaryKeySession(t, srv, boundaryKey(t, api, map[string]any{
		"name": "Canary reader", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}},
		"scopes": []string{"read"},
	}))
	catalog := agent.mustCall("list_management_operations", map[string]any{})
	for _, pattern := range canaryRoutePatterns {
		if !strings.Contains(catalog, `"`+pattern+`"`) || !strings.Contains(catalog, `"required_scope":"enforce"`) {
			t.Fatalf("operation catalog lacks %s at enforce: %.400s", pattern, catalog)
		}
	}
	path := fmt.Sprintf("/api/policies/%d/canary", policyID)
	readOnly.mustRefuse("management_read", map[string]any{"method": "GET", "path": path}, "operation is unavailable")
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	agent.mustRefuse("management_operation", map[string]any{"method": "POST", "path": path, "input": body}, "simulate_rule_impact")
	receipt := canaryTestReceiptFor(t, agent, path, body, "block")
	started := agent.mustCall("management_operation", map[string]any{"method": "POST", "path": path, "input": body, "simulation_id": receipt})
	var start struct {
		PolicyID        int64 `json:"policy_id"`
		PendingRevision int64 `json:"pending_revision"`
	}
	canaryTestDecode(t, started, &start)
	if start.PolicyID != policyID || start.PendingRevision != 2 {
		t.Fatalf("started canary = %+v (%.300s)", start, started)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	a.startCanaryRecorder(ctx)
	const probes = 3
	for i := 0; i < probes; i++ {
		if !canaryBlocked(a) {
			t.Fatalf("canary changed a response on probe %d", i)
		}
	}
	if state := canaryTestWaitSample(t, a, policyID, probes); state.WouldAllowMore < probes {
		t.Fatalf("would_change samples missing: %+v", state)
	}
	var state canaryState
	canaryTestDecode(t, agent.mustCall("management_read", map[string]any{"method": "GET", "path": path}), &state)
	if state.Status != "canary" || state.Comparison != "active" || state.WouldAllowMore < probes || len(state.Samples) == 0 {
		t.Fatalf("canary state through MCP = %+v", state)
	}
	promotePath := path + "/promote"
	receipt = canaryTestReceiptFor(t, agent, promotePath, map[string]any{}, "allow")
	promoted := agent.mustCall("management_operation", map[string]any{"method": "POST", "path": promotePath, "input": map[string]any{}, "simulation_id": receipt})
	if !strings.Contains(promoted, `"status":"promoted"`) {
		t.Fatalf("promote answer = %.300s", promoted)
	}
	var revision int64
	if e := a.db.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", policyID).Scan(&revision); e != nil || revision != 2 {
		t.Fatalf("active revision after promote = %d, err=%v", revision, e)
	}
	second := map[string]any{"spec": pending, "revision": json.Number("2"), "canary_window_minutes": json.Number("15")}
	receipt = canaryTestReceiptFor(t, agent, path, second, "allow")
	restarted := agent.mustCall("management_operation", map[string]any{"method": "POST", "path": path, "input": second, "simulation_id": receipt})
	canaryTestDecode(t, restarted, &start)
	if start.PendingRevision != 3 {
		t.Fatalf("second canary = %+v (%.300s)", start, restarted)
	}
	cancelPath := path + "/cancel"
	receipt = canaryTestReceiptFor(t, agent, cancelPath, map[string]any{}, "allow")
	cancelled := agent.mustCall("management_operation", map[string]any{"method": "POST", "path": cancelPath, "input": map[string]any{}, "simulation_id": receipt})
	if !strings.Contains(cancelled, `"status":"cancelled"`) {
		t.Fatalf("cancel answer = %.300s", cancelled)
	}
	canaryTestDecode(t, agent.mustCall("management_read", map[string]any{"method": "GET", "path": path}), &state)
	if state.Status != "cancelled" {
		t.Fatalf("canary state after cancel = %+v", state)
	}
}

// canaryCatalogPolicy creates one mode-off policy assigned to site and
// returns its id and the submit body naming its first revision.
func canaryCatalogPolicy(t *testing.T, f scopeBodyFix, name string, site int64) (int64, map[string]any) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	spec := map[string]any{
		"name": name, "mode": "off", "requests_per_second": 20, "burst": 60,
		"site_requests_per_second": 1000, "site_burst": 2000,
		"managed_signatures": map[string]any{"set_id": set.ID, "mode": "off"},
		"groups":             []map[string]any{},
	}
	body := map[string]any{
		"spec":         spec,
		"applications": []map[string]any{{"site_id": site, "source_cidrs": []string{}}},
		"revision":     json.Number("1"),
	}
	id := mustID(t, f.owner.call("POST", "/api/policies", body, 200))
	body["canary_window_minutes"] = json.Number("15")
	return id, body
}

// TestScopedCanaryRoutesAuthorizeThePolicyApplication proves the canary
// routes resolve their policy's application in the administrator scope map:
// a scoped administrator and a scoped agent key reach the canary of a policy
// assigned to their application and are refused another application's.
func TestScopedCanaryRoutesAuthorizeThePolicyApplication(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	own, ownBody := canaryCatalogPolicy(t, f, "Canary Alpha", f.siteA)
	other, otherBody := canaryCatalogPolicy(t, f, "Canary Beta", f.siteB)
	ownPath := fmt.Sprintf("/api/policies/%d/canary", own)
	otherPath := fmt.Sprintf("/api/policies/%d/canary", other)
	f.limited.call("POST", otherPath, otherBody, 403)
	f.limited.call("POST", ownPath, ownBody, 201)
	f.key.mustRefuse("management_read", map[string]any{"method": "GET", "path": otherPath}, "outside this key's application scope")
	var state canaryState
	canaryTestDecode(t, f.key.mustCall("management_read", map[string]any{"method": "GET", "path": ownPath}), &state)
	if state.Status != "canary" || state.PendingRevision != 2 {
		t.Fatalf("scoped canary state = %+v", state)
	}
	promotePath := ownPath + "/promote"
	text := f.key.mustCall("simulate_rule_impact", map[string]any{
		"method": "POST", "path": promotePath, "input": map[string]any{},
		"test_payloads": []any{map[string]any{"host": f.siteAHost, "path": "/", "expected": "allow"}},
	})
	var receipt canaryTestReceipt
	canaryTestDecode(t, text, &receipt)
	if !receipt.Eligible || receipt.ID == "" {
		t.Fatalf("promote simulation receipt: %+v (%.300s)", receipt, text)
	}
	promoted := f.key.mustCall("management_operation", map[string]any{"method": "POST", "path": promotePath, "input": map[string]any{}, "simulation_id": receipt.ID})
	if !strings.Contains(promoted, `"status":"promoted"`) {
		t.Fatalf("scoped promote answer = %.300s", promoted)
	}
}
