package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// impactFixture is one application, rule, active agent key and route table a
// simulateRuleImpact behavior test drives.
type impactFixture struct {
	a         *App
	api       testAPI
	site      int64
	ruleID    int64
	keyID     int64
	mux       *http.ServeMux
	principal agentPrincipal
}

func newImpactFixture(t *testing.T) *impactFixture {
	t.Helper()
	a, _, api, site, _ := captchaFixture(t)
	api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), defaultProtection(), 200)
	rule := probeRule("path", "", "regex", `^/private`)
	rule.Scope.SiteID = site
	ruleID := mustID(t, api.call("POST", "/api/rules", rule, 200))
	peer := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Impact simulator peer", "value": "127.0.0.1"}, 200))
	scopes := []string{"read", "enforce", "configuration", "evidence"}
	var key struct {
		ID int64 `json:"id"`
	}
	data := api.call("POST", "/api/agent-keys", map[string]any{"name": "Impact simulator", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": scopes}, 201)
	if e := json.Unmarshal(data, &key); e != nil || key.ID == 0 {
		t.Fatalf("agent key: %v %s", e, data)
	}
	mux := http.NewServeMux()
	for _, register := range routeRegistrars {
		register(a, mux)
	}
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	return &impactFixture{a: a, api: api, site: site, ruleID: ruleID, keyID: key.ID, mux: mux, principal: agentPrincipal{ID: key.ID, Scopes: scopes}}
}

func impactActivate(f *impactFixture, payloads ...simulationPayload) simulationInput {
	return simulationInput{Method: "POST", Path: fmt.Sprintf("/api/rules/%d/activate", f.ruleID), Input: json.RawMessage(`{"action":"block","ttl_seconds":300}`), TestPayloads: payloads}
}

func impactPayloads() []simulationPayload {
	return []simulationPayload{
		{Host: "bot.test", Path: "/private/key", Expected: "block"},
		{Host: "bot.test", Path: "/", Expected: "allow"},
	}
}

// impactRefusal is the refusal fields one direct simulateRuleImpact call
// returned.
type impactRefusal struct {
	message  string
	status   int
	problem  refusalProblem
	problems []refusalProblem
}

func impactRefusalOf(t *testing.T, err error) impactRefusal {
	t.Helper()
	if err == nil {
		t.Fatal("expected a refusal, got nil error")
	}
	var re *refusalError
	if errors.As(err, &re) {
		problems := re.refusal.Problems
		if len(problems) == 0 {
			problems = []refusalProblem{re.refusal.refusalProblem}
		}
		return impactRefusal{message: re.message, status: re.status, problem: re.refusal.refusalProblem, problems: problems}
	}
	var api apiError
	if errors.As(err, &api) {
		return impactRefusal{message: api.message, status: api.status}
	}
	t.Fatalf("unexpected error type %T: %v", err, err)
	return impactRefusal{}
}

func (f *impactFixture) lastSimulationAudit(t *testing.T) string {
	t.Helper()
	var resource string
	if e := f.a.db.QueryRow(context.Background(), "SELECT resource FROM audit_events WHERE action='agent.simulation_run' AND actor=$1 ORDER BY id DESC LIMIT 1", fmt.Sprintf("agent-key:%d", f.keyID)).Scan(&resource); e != nil {
		t.Fatalf("missing simulation audit row: %v", e)
	}
	return resource
}

func TestSimulationRuleImpactInputRefusals(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	base := "use lookback 1–1440 minutes, at most 500 log rows, 100 tests and 1 MiB input"
	large := simulationInput{Method: "POST", Path: "/api/rules/1/activate", Input: json.RawMessage(`{"pad":"` + strings.Repeat("a", 1<<20) + `"}`)}
	cases := []struct {
		name   string
		input  simulationInput
		detail string
		code   string
		field  string
	}{
		{"lookback below range", simulationInput{Method: "POST", Path: "/api/rules/1/activate", Input: json.RawMessage(`{}`), LookbackMinutes: -1}, "lookback_minutes -1 is outside 1–1440", codeOutOfRange, "lookback_minutes"},
		{"max events above range", simulationInput{Method: "POST", Path: "/api/rules/1/activate", Input: json.RawMessage(`{}`), MaxEvents: 501}, "max_events 501 is outside 1–500", codeOutOfRange, "max_events"},
		{"payloads over cap", simulationInput{Method: "POST", Path: "/api/rules/1/activate", Input: json.RawMessage(`{}`), TestPayloads: make(simulationPayloadList, maxSimulationTestPayloads+1)}, "test_payloads 101 exceeds the maximum 100 tests", codeTooMany, "test_payloads"},
		{"input over cap", large, fmt.Sprintf("input %d exceeds the maximum 1048576 bytes", len(large.Input)), codeTooLarge, "input"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, tc.input)
			got := impactRefusalOf(t, e)
			want := base + ": " + tc.detail
			if got.message != want || got.status != 400 || got.problem.Code != tc.code || got.problem.Field != tc.field {
				t.Fatalf("refusal = %+v, want %q code %s field %s", got, want, tc.code, tc.field)
			}
		})
	}
	// Every broken bound at once is named in one refusal.
	broken := large
	broken.LookbackMinutes = 1441
	broken.MaxEvents = 501
	broken.TestPayloads = make(simulationPayloadList, maxSimulationTestPayloads+1)
	_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, broken)
	got := impactRefusalOf(t, e)
	want := base + fmt.Sprintf(": lookback_minutes 1441 is outside 1–1440; max_events 501 is outside 1–500; test_payloads 101 exceeds the maximum 100 tests; input %d exceeds the maximum 1048576 bytes", len(broken.Input))
	if got.message != want || len(got.problems) != 4 {
		t.Fatalf("combined refusal = %q (%d problems), want %q", got.message, len(got.problems), want)
	}
	// Broken test payloads are refused together under the invalid test
	// payload sentence.
	badPayloads := impactActivate(f, simulationPayload{Host: "bot.test", Path: "/", ClientIP: "not-an-ip", Expected: "bogus"})
	_, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, badPayloads)
	got = impactRefusalOf(t, e)
	want = "invalid test payload: test_payloads[0].client_ip received not-an-ip; test_payloads[0].expected must be one of allow, block, challenge, unroutable"
	if got.message != want || got.status != 400 || got.problem.Code != codeInvalidValue || got.problem.Field != "test_payloads[0].client_ip" {
		t.Fatalf("payload refusal = %+v, want %q", got, want)
	}
	// Broken candidate inputs are refused before any route is resolved.
	hashCases := []struct {
		name    string
		input   simulationInput
		message string
		code    string
		field   string
		hint    string
	}{
		{"invalid path", simulationInput{Method: "POST", Path: "https://evil.example/api/rules/1/activate", Input: json.RawMessage(`{}`)}, "invalid simulation path", codeInvalidValue, "path", "provide a relative /api/ path without a host, fragment or backslash, at most 2048 bytes"},
		{"missing input object", simulationInput{Method: "POST", Path: "/api/rules/1/activate", Input: json.RawMessage(`[]`)}, "provide a candidate input object", codeMissingField, "input", "pass the operation's input as one JSON object"},
		{"two input objects", simulationInput{Method: "POST", Path: "/api/rules/1/activate", Input: json.RawMessage(`{} {}`)}, "provide one candidate input object", codeInvalidValue, "input", "pass exactly one JSON object"},
	}
	for _, tc := range hashCases {
		t.Run(tc.name, func(t *testing.T) {
			_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, tc.input)
			got := impactRefusalOf(t, e)
			if got.message != tc.message || got.status != 400 || got.problem.Code != tc.code || got.problem.Field != tc.field || got.problem.Hint != tc.hint {
				t.Fatalf("refusal = %+v, want %q code %s field %s hint %q", got, tc.message, tc.code, tc.field, tc.hint)
			}
		})
	}
	// A method outside the three audited mutations is recorded as unresolved.
	_, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, simulationInput{Method: "PATCH", Path: "/api/no-such-route", Input: json.RawMessage(`{}`)})
	impactRefusalOf(t, e)
	row := f.lastSimulationAudit(t)
	wantRow := "unresolved receipt=none eligible_for_enforcement=false newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=0 tests_failed=0 error=400"
	if row != wantRow {
		t.Fatalf("audit row = %q, want %q", row, wantRow)
	}
}

func TestSimulationRuleImpactDefaultsAndSampling(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	input := impactActivate(f)
	// An empty run reports the initial summary defaults and issues no receipt.
	summary, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	if e != nil {
		t.Fatal(e)
	}
	if summary.ID != "" || summary.Expires != nil || summary.Eligible || summary.Sampled != 0 || summary.Judged != 0 || summary.JudgedShare != nil || summary.Truncated || summary.PreviouslyAllowed != 0 || summary.NewlyBlocked != 0 || summary.NewlyUnblocked != 0 || summary.Unknown != 0 {
		t.Fatalf("empty summary = %+v", summary)
	}
	if summary.Harness == nil || len(summary.Harness) != 0 || summary.UnknownReasons == nil || summary.ComposedScopes == nil || len(summary.ComposedScopes) != 0 {
		t.Fatalf("empty slice defaults = %+v", summary)
	}
	if len(summary.Applications) != 1 || summary.Applications[0].SiteID != f.site || summary.Applications[0].Name != "Captcha app" || summary.Applications[0].Sampled != 0 || summary.Applications[0].Judged != 0 || summary.Applications[0].Unknown != 0 {
		t.Fatalf("empty run applications = %+v", summary.Applications)
	}
	if summary.ReceiptWithheld == nil || summary.ReceiptWithheld.Code != codeReceiptWithheld || summary.ReceiptWithheld.FailedTestIndexes == nil || len(summary.ReceiptWithheld.FailedTestIndexes) != 0 {
		t.Fatalf("receipt_withheld = %+v", summary.ReceiptWithheld)
	}
	wantWarnings := []string{
		"Recorded allowed requests are not verified legitimate traffic. Uncaptured/redacted facts remain unknown.",
		"Rate state, live connection counts, streaming duration/idle limits, browser clearance, upstream behavior and uncaptured CRS payloads cannot be reconstructed from access metadata.",
		"No receipt issued: provide evaluable traffic/test payloads and resolve failed expected outcomes.",
	}
	if len(summary.Warnings) != len(wantWarnings) {
		t.Fatalf("warnings = %q", summary.Warnings)
	}
	for i, want := range wantWarnings {
		if summary.Warnings[i] != want {
			t.Fatalf("warning %d = %q, want %q", i, summary.Warnings[i], want)
		}
	}
	wantRow := "POST /api/rules/{id}/activate receipt=none eligible_for_enforcement=false newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=0 tests_failed=0"
	if row := f.lastSimulationAudit(t); row != wantRow {
		t.Fatalf("audit row = %q, want %q", row, wantRow)
	}
	// The default lookback is 60 minutes: a sample older than that is left out.
	if _, e = f.a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) VALUES(now()-interval '61 minutes',$1,'GET',200,0,'198.51.100.9',false),(now()-interval '59 minutes',$1,'GET',200,0,'198.51.100.9',false)", f.site); e != nil {
		t.Fatal(e)
	}
	summary, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 1 || summary.Unknown != 1 || summary.Judged != 0 || summary.Truncated || summary.JudgedShare == nil || *summary.JudgedShare != 0 {
		t.Fatalf("default lookback summary = %+v", summary)
	}
	if len(summary.UnknownReasons) != 1 || summary.UnknownReasons[0].Reason != unknownReasonUncaptured || summary.UnknownReasons[0].Count != 1 {
		t.Fatalf("unknown reasons = %+v", summary.UnknownReasons)
	}
	if len(summary.Warnings) != 4 || summary.Warnings[2] != "Most sampled requests could not be judged (1 of 1 unknown) and no test payloads were sent; add representative test_payloads before relying on this simulation." || summary.Warnings[3] != "No receipt issued: provide evaluable traffic/test payloads and resolve failed expected outcomes." {
		t.Fatalf("low coverage warnings = %q", summary.Warnings)
	}
	// The default max_events is 200 rows: a larger sample is truncated there.
	if _, e = f.a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) SELECT now(),$1,'GET',200,0,'198.51.100.9',false FROM generate_series(1,205)", f.site); e != nil {
		t.Fatal(e)
	}
	summary, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 200 || !summary.Truncated || summary.Unknown != 200 || summary.Judged != 0 {
		t.Fatalf("default max_events summary = %+v", summary)
	}
	if len(summary.Warnings) != 4 || summary.Warnings[2] != "Most sampled requests could not be judged (200 of 200 unknown) and no test payloads were sent; add representative test_payloads before relying on this simulation." || summary.Warnings[3] != "No receipt issued: provide evaluable traffic/test payloads and resolve failed expected outcomes." {
		t.Fatalf("truncated warnings = %q", summary.Warnings)
	}
	// An explicit max_events of one row truncates at that bound.
	small := input
	small.MaxEvents = 1
	summary, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, small)
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 1 || !summary.Truncated || summary.Unknown != 1 {
		t.Fatalf("explicit max_events summary = %+v", summary)
	}
}

func TestSimulationRuleImpactAccessRefusals(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	base := "select a permitted live rule, policy, host, application access, protection or existing-address mutation"
	// An unknown route names the catalog hint.
	_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, simulationInput{Method: "POST", Path: "/api/unknown-route", Input: json.RawMessage(`{}`)})
	got := impactRefusalOf(t, e)
	if got.message != base || got.status != 400 || got.problem.Code != codeNotFound || got.problem.Field != "path" || got.problem.Hint != "use a management API path from list_management_operations" {
		t.Fatalf("unknown route refusal = %+v", got)
	}
	// A key without the operation's scope is refused as not permitted.
	restricted := agentPrincipal{ID: f.keyID, Scopes: []string{"read"}}
	_, e = f.a.simulateRuleImpact(ctx, restricted, f.mux, impactActivate(f))
	got = impactRefusalOf(t, e)
	if got.message != base || got.status != 400 || got.problem.Code != codeNotPermitted || got.problem.Field != "path" || got.problem.Hint != "choose an operation this key's scopes permit; list_management_operations lists them" {
		t.Fatalf("not permitted refusal = %+v", got)
	}
	// A permitted operation that needs no simulation receipt is refused.
	config := agentPrincipal{ID: f.keyID, Scopes: []string{"read", "configuration"}}
	_, e = f.a.simulateRuleImpact(ctx, config, f.mux, simulationInput{Method: "POST", Path: "/api/notification-channels", Input: json.RawMessage(`{}`)})
	got = impactRefusalOf(t, e)
	if got.message != base || got.status != 400 || got.problem.Code != codeNotGuardedMutation || got.problem.Field != "path" || got.problem.Hint != "this operation needs no simulation receipt; call it directly" {
		t.Fatalf("not guarded refusal = %+v", got)
	}
	// A key holding only the propose scope may simulate a guarded operation.
	proposer := agentPrincipal{ID: f.keyID, Scopes: []string{"propose"}}
	summary, e := f.a.simulateRuleImpact(ctx, proposer, f.mux, impactActivate(f, impactPayloads()...))
	if e != nil || !summary.Eligible || summary.ID == "" || len(summary.Harness) != 2 || !summary.Harness[0].Passed || !summary.Harness[1].Passed {
		t.Fatalf("propose simulation = %+v, %v", summary, e)
	}
}

func TestSimulationRuleImpactInvalidCandidate(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	// A candidate method that cannot form a request is refused as an invalid
	// candidate request and audited as unresolved.
	badMethod := simulationInput{Method: "BAD METHOD", Path: "/api/rules/1/activate", Input: json.RawMessage(`{}`)}
	_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, badMethod)
	got := impactRefusalOf(t, e)
	if got.message != "invalid candidate request" || got.status != 400 || got.problem.Code != codeInvalidValue || got.problem.Field != "path" || got.problem.Hint != "provide a relative /api/ path the method accepts" {
		t.Fatalf("invalid method refusal = %+v", got)
	}
	wantRow := "unresolved receipt=none eligible_for_enforcement=false newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=0 tests_failed=0 error=400"
	if row := f.lastSimulationAudit(t); row != wantRow {
		t.Fatalf("audit row = %q, want %q", row, wantRow)
	}
	// A handler refusal becomes the simulation's candidate refusal and carries
	// the resolved route template, status and result in the audit row.
	invalid := simulationInput{Method: "POST", Path: fmt.Sprintf("/api/rules/%d/activate", f.ruleID), Input: json.RawMessage(`{"action":"block","ttl_seconds":10}`)}
	_, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, invalid)
	got = impactRefusalOf(t, e)
	want := "candidate validation failed: ttl_seconds must be between 60 and 86400"
	if got.message != want || got.status != 400 || got.problem.Code != codeOutOfRange || got.problem.Field != "ttl_seconds" || got.problem.Hint != "use ttl_seconds between 60 and 86400" {
		t.Fatalf("candidate refusal = %+v, want %q", got, want)
	}
	row := f.lastSimulationAudit(t)
	if !strings.HasPrefix(row, "POST /api/rules/{id}/activate receipt=none eligible_for_enforcement=false ") || !strings.HasSuffix(row, " error=400") {
		t.Fatalf("candidate refusal audit row = %q", row)
	}
}

func TestSimulationRuleImpactSampleOutcomes(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	insertSample := func(id, path, peer string, blocked bool, site int64) {
		t.Helper()
		if id != "" {
			evidence := TrafficEvidence{SchemaVersion: 1, Facts: map[string]Fact{factKey("path", ""): {State: "present", Values: []string{path}}}}
			raw, e := json.Marshal(evidence)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = f.a.db.Exec(ctx, "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES($1,now(),$2,now()+interval '1 hour',$3)", id, site, raw); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := f.a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked,event_id) VALUES(now(),$1,'GET',200,0,$2,$3,$4)", site, peer, blocked, id); e != nil {
			t.Fatal(e)
		}
	}
	input := impactActivate(f)
	// A previously allowed request the candidate blocks is counted newly
	// blocked; a previously blocked request the candidate allows is newly
	// unblocked.
	insertSample("impact-evidence-block", "/private/key", "198.51.100.1", false, f.site)
	insertSample("impact-evidence-allow", "/", "198.51.100.2", true, f.site)
	summary, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 2 || summary.Judged != 2 || summary.Unknown != 0 || summary.PreviouslyAllowed != 1 || summary.NewlyBlocked != 1 || summary.NewlyUnblocked != 1 || summary.JudgedShare == nil || *summary.JudgedShare != 1 {
		t.Fatalf("sample summary = %+v", summary)
	}
	if len(summary.Applications) != 1 {
		t.Fatalf("applications = %+v", summary.Applications)
	}
	appEntry := summary.Applications[0]
	if appEntry.SiteID != f.site || appEntry.Name != "Captcha app" || appEntry.Sampled != 2 || appEntry.Judged != 2 || appEntry.PreviouslyAllowed != 1 || appEntry.NewlyBlocked != 1 || appEntry.NewlyUnblocked != 1 || appEntry.Unknown != 0 || appEntry.TestsPassed != 0 || appEntry.TestsFailed != 0 {
		t.Fatalf("application entry = %+v", appEntry)
	}
	// A sample with an invalid client address is unknown for that reason.
	insertSample("", "", "not-an-ip", false, f.site)
	summary, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 3 || summary.Judged != 2 || summary.Unknown != 1 || summary.JudgedShare == nil || *summary.JudgedShare != 0.667 {
		t.Fatalf("invalid peer summary = %+v", summary)
	}
	if len(summary.UnknownReasons) != 1 || summary.UnknownReasons[0].Reason != unknownReasonClientIP || summary.UnknownReasons[0].Count != 1 {
		t.Fatalf("invalid peer reasons = %+v", summary.UnknownReasons)
	}
	// A sample for an application the candidate does not route is unknown as
	// not routed; equal counts sort by reason name.
	insertSample("", "", "198.51.100.5", false, 999999)
	summary, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	if e != nil {
		t.Fatal(e)
	}
	if len(summary.UnknownReasons) != 2 || summary.UnknownReasons[0].Reason != unknownReasonNotRouted || summary.UnknownReasons[1].Reason != unknownReasonClientIP {
		t.Fatalf("sorted reasons = %+v", summary.UnknownReasons)
	}
	// A higher count sorts before a lower one, and a majority unknown sample
	// with no test payloads warns about low coverage.
	insertSample("", "", "still-not-an-ip", false, f.site)
	summary, e = f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 5 || summary.Unknown != 3 || summary.Judged != 2 || summary.JudgedShare == nil || *summary.JudgedShare != 0.4 {
		t.Fatalf("counted summary = %+v", summary)
	}
	if len(summary.UnknownReasons) != 2 || summary.UnknownReasons[0].Reason != unknownReasonClientIP || summary.UnknownReasons[0].Count != 2 || summary.UnknownReasons[1].Reason != unknownReasonNotRouted || summary.UnknownReasons[1].Count != 1 {
		t.Fatalf("ordered reasons = %+v", summary.UnknownReasons)
	}
	if summary.Warnings[len(summary.Warnings)-1] != "Most sampled requests could not be judged (3 of 5 unknown) and no test payloads were sent; add representative test_payloads before relying on this simulation." {
		t.Fatalf("coverage warnings = %q", summary.Warnings)
	}
}

func TestSimulationRuleImpactNoReceiptEvaluation(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.WithValue(context.Background(), simulationNoReceiptKey{}, true)
	summary, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, impactActivate(f, impactPayloads()...))
	if e != nil || !summary.Eligible || summary.ID != "" || summary.Expires != nil {
		t.Fatalf("no-receipt simulation = %+v, %v", summary, e)
	}
	var count int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM mcp_simulations WHERE agent_id=$1", f.keyID).Scan(&count); e != nil || count != 0 {
		t.Fatalf("stored receipts = %d (%v), want none", count, e)
	}
	wantRow := "POST /api/rules/{id}/activate receipt=none eligible_for_enforcement=true newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=2 tests_failed=0"
	if row := f.lastSimulationAudit(t); row != wantRow {
		t.Fatalf("audit row = %q, want %q", row, wantRow)
	}
}

func TestSimulationRuleImpactBusyAndReceiptStorage(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	input := impactActivate(f, impactPayloads()...)
	// A full simulation slot refuses with 429 and the method label.
	for i := 0; i < cap(f.a.simulationWork); i++ {
		f.a.simulationWork <- struct{}{}
	}
	_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	for i := 0; i < cap(f.a.simulationWork); i++ {
		<-f.a.simulationWork
	}
	got := impactRefusalOf(t, e)
	if got.message != "simulation capacity busy; retry" || got.status != 429 || got.problem.Code != codeSimulationBusy || got.problem.Hint != "retry the simulation after another finishes" {
		t.Fatalf("busy refusal = %+v", got)
	}
	wantBusy := "POST receipt=none eligible_for_enforcement=false newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=0 tests_failed=0 error=429"
	if row := f.lastSimulationAudit(t); row != wantBusy {
		t.Fatalf("busy audit row = %q, want %q", row, wantBusy)
	}
	// An eligible run issues a two-minute receipt and stores its summary
	// without the bearer token.
	before := time.Now()
	summary, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, input)
	if e != nil || !summary.Eligible || summary.ID == "" || summary.Expires == nil {
		t.Fatalf("eligible simulation = %+v, %v", summary, e)
	}
	expiry := summary.Expires.Sub(before)
	if expiry < time.Minute || expiry > 2*time.Minute+5*time.Second {
		t.Fatalf("receipt lifetime = %v, want about two minutes", expiry)
	}
	var storedSummary []byte
	var digest string
	if e = f.a.db.QueryRow(ctx, "SELECT summary, dependency_digest FROM mcp_simulations WHERE agent_id=$1 AND token_hash=$2", f.keyID, hash(summary.ID)).Scan(&storedSummary, &digest); e != nil {
		t.Fatalf("stored receipt: %v", e)
	}
	if digest == "" {
		t.Fatal("stored receipt has an empty dependency digest")
	}
	var stored map[string]any
	if e = json.Unmarshal(storedSummary, &stored); e != nil {
		t.Fatal(e)
	}
	if _, present := stored["simulation_id"]; present {
		t.Fatalf("stored summary carries simulation_id: %s", storedSummary)
	}
	if stored["eligible_for_enforcement"] != true {
		t.Fatalf("stored summary = %s", storedSummary)
	}
	if results, ok := stored["test_results"].([]any); !ok || len(results) != 2 {
		t.Fatalf("stored summary test_results = %v", stored["test_results"])
	}
	if _, present := stored["expires_at"]; !present {
		t.Fatalf("stored summary misses expires_at: %s", storedSummary)
	}
	// The issued receipt's audit row is the receipt-bound one with the hash
	// prefix and the aggregate counts.
	prefix := hash(summary.ID)[:12]
	wantRow := "POST /api/rules/{id}/activate receipt=" + prefix + " eligible_for_enforcement=true newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=2 tests_failed=0"
	if row := f.lastSimulationAudit(t); row != wantRow {
		t.Fatalf("issued audit row = %q, want %q", row, wantRow)
	}
}

func TestSimulationRuleImpactReceiptConflict(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	if _, e := f.a.db.Exec(ctx, "INSERT INTO mcp_simulations(token_hash,agent_id,candidate_hash,config_version,expires_at,summary,dependency,dependency_digest) SELECT 'quota-'||i, $1, 'candidate', 0, now()+interval '5 minutes', '{}'::jsonb, '{}'::jsonb, 'digest' FROM generate_series(1,100) i", f.keyID); e != nil {
		t.Fatal(e)
	}
	_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, impactActivate(f, impactPayloads()...))
	got := impactRefusalOf(t, e)
	if got.message != "configuration changed or simulation quota reached; simulate again later" || got.status != 409 || got.problem.Code != codeConflict || got.problem.Field != "simulation_id" || got.problem.Hint != "simulate again after the configuration settles; a key holds at most 100 unexpired receipts" {
		t.Fatalf("quota refusal = %+v", got)
	}
	var count int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM mcp_simulations WHERE agent_id=$1", f.keyID).Scan(&count); e != nil || count != 100 {
		t.Fatalf("stored receipts = %d (%v), want the 100 pre-filled", count, e)
	}
	wantRow := "POST /api/rules/{id}/activate receipt=none eligible_for_enforcement=true newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=2 tests_failed=0 error=409"
	if row := f.lastSimulationAudit(t); row != wantRow {
		t.Fatalf("quota audit row = %q, want %q", row, wantRow)
	}
}

func TestSimulationRuleImpactRevokedKey(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	if _, e := f.a.db.Exec(ctx, "UPDATE agent_keys SET revoked_at=now() WHERE id=$1", f.keyID); e != nil {
		t.Fatal(e)
	}
	_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, impactActivate(f, impactPayloads()...))
	got := impactRefusalOf(t, e)
	if got.message != "agent key is no longer active" || got.status != 403 || got.problem.Code != codePermission || got.problem.Field != "simulation_id" || got.problem.Hint != "the key expired or was revoked; use an active key" {
		t.Fatalf("revoked key refusal = %+v", got)
	}
	var count int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM mcp_simulations WHERE agent_id=$1", f.keyID).Scan(&count); e != nil || count != 0 {
		t.Fatalf("stored receipts = %d (%v), want none", count, e)
	}
	wantRow := "POST /api/rules/{id}/activate receipt=none eligible_for_enforcement=true newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=2 tests_failed=0 error=403"
	if row := f.lastSimulationAudit(t); row != wantRow {
		t.Fatalf("revoked key audit row = %q, want %q", row, wantRow)
	}
}

func TestSimulationRuleImpactAuditStoreUnavailable(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, impactActivate(f))
	var api apiError
	if !errors.As(e, &api) || api.status != 503 || api.message != "audit store unavailable" {
		t.Fatalf("canceled-context error = %v, want 503 audit store unavailable", e)
	}
}

func TestSimulationRuleImpactInternalErrorAudit(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	if _, e := f.a.db.Exec(ctx, "ALTER TABLE config_version RENAME TO config_version_hidden"); e != nil {
		t.Fatal(e)
	}
	_, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, impactActivate(f))
	if e == nil {
		t.Fatal("simulation succeeded without config_version")
	}
	var refusal *refusalError
	if errors.As(e, &refusal) {
		t.Fatalf("database error reported as a refusal: %v", e)
	}
	wantRow := "POST /api/rules/{id}/activate receipt=none eligible_for_enforcement=false newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=0 tests_failed=0 error=internal"
	if row := f.lastSimulationAudit(t); row != wantRow {
		t.Fatalf("internal error audit row = %q, want %q", row, wantRow)
	}
}

func TestSimulationRuleImpactPanicLeavesAuditRow(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/rules/{id}/activate", func(http.ResponseWriter, *http.Request) {
		panic("candidate handler panic")
	})
	// A candidate handler that panics unwinds the run: the panic still
	// reaches the caller and the run leaves its audit row on the way out.
	func() {
		defer func() {
			if recovered := recover(); recovered != "candidate handler panic" {
				t.Errorf("recovered %v, want the candidate handler's panic", recovered)
			}
		}()
		if _, e := f.a.simulateRuleImpact(ctx, f.principal, mux, impactActivate(f)); e != nil {
			t.Errorf("panicking run returned error: %v", e)
		}
	}()
	wantRow := "POST /api/rules/{id}/activate receipt=none eligible_for_enforcement=false newly_blocked=0 newly_unblocked=0 unknown=0 tests_passed=0 tests_failed=0"
	if row := f.lastSimulationAudit(t); row != wantRow {
		t.Fatalf("panic audit row = %q, want %q", row, wantRow)
	}
}
