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

// TestSimulationAuditRows pins issue #136: every simulate_rule_impact run —
// successful, assertion-failed or errored — must leave an agent.simulation_run
// audit row with the route template, a receipt hash prefix (never the usable
// token) and the aggregate results, and the mutation a receipt authorized must
// carry the same receipt identifier so the change joins back to its
// simulation.
func TestSimulationAuditRows(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), defaultProtection(), 200)
	rule := probeRule("path", "", "regex", `^/private`)
	rule.Scope.SiteID = site
	id := mustID(t, api.call("POST", "/api/rules", rule, 200))
	obj := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Simulation auditor", "value": "127.0.0.1"}, 200))
	var key struct {
		ID int64 `json:"id"`
	}
	json.Unmarshal(api.call("POST", "/api/agent-keys", map[string]any{"name": "Auditor", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read", "enforce", "configuration", "evidence"}}, 201), &key)
	principal := agentPrincipal{ID: key.ID, Scopes: []string{"read", "enforce", "configuration", "evidence"}}
	actor := fmt.Sprintf("agent-key:%d", key.ID)
	mux := http.NewServeMux()
	ruleAPI(a, mux)
	dashboardAPI(a, mux)
	policyAPI(a, mux)
	addressAPI(a, mux)
	ctx := context.Background()
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	lastRow := func() string {
		t.Helper()
		var resource string
		if e := a.db.QueryRow(ctx, "SELECT resource FROM audit_events WHERE action='agent.simulation_run' AND actor=$1 ORDER BY id DESC LIMIT 1", actor).Scan(&resource); e != nil {
			t.Fatalf("missing agent.simulation_run audit row for %s: %v", actor, e)
		}
		return resource
	}
	mutationRow := func(action string) string {
		t.Helper()
		var resource string
		if e := a.db.QueryRow(ctx, "SELECT resource FROM audit_events WHERE action=$1 AND actor=$2 ORDER BY id DESC LIMIT 1", action, actor).Scan(&resource); e != nil {
			t.Fatalf("missing %s audit row for %s: %v", action, actor, e)
		}
		return resource
	}
	simulate := func(in simulationInput) (simulationSummary, error) {
		t.Helper()
		return a.simulateRuleImpact(ctx, principal, mux, in)
	}
	input := simulationInput{Method: "POST", Path: fmt.Sprintf("/api/rules/%d/activate", id), Input: json.RawMessage(`{"action":"block","ttl_seconds":300}`), TestPayloads: []simulationPayload{{Host: "bot.test", Path: "/private/key", Expected: "block"}, {Host: "bot.test", Path: "/", Expected: "allow"}}}

	// A failed expected outcome (assertion failed, no receipt issued) is audited.
	failed := input
	failed.TestPayloads = []simulationPayload{{Host: "bot.test", Path: "/private", Expected: "allow"}}
	summary, e := simulate(failed)
	if e != nil || summary.ID != "" || summary.Eligible {
		t.Fatalf("assertion-failure simulation: %v %+v", e, summary)
	}
	if row := lastRow(); !strings.Contains(row, "eligible_for_enforcement=false") || !strings.Contains(row, "tests_failed=1") || !strings.Contains(row, "receipt=none") {
		t.Fatalf("assertion-failure row missing aggregates: %s", row)
	}

	// An invalid request (validation error, no receipt issued) is audited too.
	tooWide := input
	tooWide.LookbackMinutes = 5000
	if _, e = simulate(tooWide); e == nil {
		t.Fatal("out-of-range lookback accepted")
	}
	if row := lastRow(); !strings.Contains(row, "error=400") || !strings.Contains(row, "receipt=none") {
		t.Fatalf("failed simulation row missing error code: %s", row)
	}

	// A successful simulation records the route template, the receipt hash
	// prefix and the aggregate results.
	summary, e = simulate(input)
	if e != nil || !summary.Eligible || summary.ID == "" {
		t.Fatalf("eligible simulation: %v %+v", e, summary)
	}
	prefix := hash(summary.ID)[:12]
	if row := lastRow(); !strings.Contains(row, "POST /api/rules/{id}/activate") || !strings.Contains(row, "receipt="+prefix+" ") || !strings.Contains(row, "eligible_for_enforcement=true") || !strings.Contains(row, "newly_blocked=") || !strings.Contains(row, "newly_unblocked=") || !strings.Contains(row, "unknown=") || !strings.Contains(row, "tests_passed=2") || !strings.Contains(row, "tests_failed=0") {
		t.Fatalf("simulation row missing required fields: %s", row)
	}

	// The mutation the receipt authorized records the same receipt identifier.
	digest, e := simulationCandidateHash(input.Method, input.Path, input.Input)
	if e != nil {
		t.Fatal(e)
	}
	request := httptest.NewRequestWithContext(context.Background(), input.Method, input.Path, strings.NewReader(string(input.Input)))
	request.Header.Set("Content-Type", "application/json")
	_, pattern := mux.Handler(request)
	request = request.WithContext(context.WithValue(ctx, agentInvocationKey{}, agentInvocation{Principal: principal, Pattern: pattern, Scope: agentScopeFor(pattern), SimulationID: summary.ID, CandidateHash: digest}))
	writer := httptest.NewRecorder()
	mux.ServeHTTP(writer, request)
	if writer.Code != 200 {
		t.Fatalf("receipt-backed activation rejected: %d", writer.Code)
	}
	if row := mutationRow("rule.activated.block"); !strings.HasSuffix(row, " simulation="+prefix) {
		t.Fatalf("mutation row missing receipt link: %s", row)
	}

	// The usable receipt token never reaches the audit trail.
	var leaked int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE strpos(resource,$1)>0 OR strpos(actor,$1)>0", summary.ID).Scan(&leaked); e != nil {
		t.Fatal(e)
	}
	if leaked != 0 {
		t.Fatal("usable receipt token recorded in audit events")
	}
}
