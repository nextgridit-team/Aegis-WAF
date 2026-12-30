package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// refusalBody is the refusal answer both the management API and MCP tool
// errors use (#873).
type refusalBody struct {
	Error    string        `json:"error"`
	Code     string        `json:"code"`
	Field    string        `json:"field"`
	Received any           `json:"received"`
	Limit    *refusalLimit `json:"limit"`
	Allowed  []string      `json:"allowed"`
	Hint     string        `json:"hint"`
	Problems []refusalBody `json:"problems"`
}

func decodeRefusalBody(t *testing.T, raw string) refusalBody {
	t.Helper()
	var body refusalBody
	if e := json.Unmarshal([]byte(raw), &body); e != nil {
		t.Fatalf("refusal is not a JSON object: %v: %.400s", e, raw)
	}
	return body
}

func TestRefusalPayloadCarriesEveryProblem(t *testing.T) {
	e := refused("use lookback 1–1440 minutes", refusalProblem{Code: codeOutOfRange, Field: "lookback_minutes", Received: 2000, Limit: rangeLimit(1, 1440), Hint: "set lookback_minutes between 1 and 1440"}, refusalProblem{Code: codeTooMany, Field: "test_payloads", Received: 21, Limit: maxLimit(20, "tests"), Hint: "send at most 20 test payloads"})
	var ae apiError
	if !errors.As(e, &ae) {
		t.Fatal("refusal no longer matches apiError")
	}
	if ae.status != http.StatusBadRequest || ae.message != "use lookback 1–1440 minutes" {
		t.Fatalf("apiError view lost: %+v", ae)
	}
	raw, err := json.Marshal(newRefusal("use lookback 1–1440 minutes", refusalProblem{Code: codeOutOfRange, Field: "lookback_minutes", Received: 2000, Limit: rangeLimit(1, 1440), Hint: "set lookback_minutes between 1 and 1440"}, refusalProblem{Code: codeTooMany, Field: "test_payloads", Received: 21, Limit: maxLimit(20, "tests"), Hint: "send at most 20 test payloads"}).payload())
	if err != nil {
		t.Fatal(err)
	}
	body := decodeRefusalBody(t, string(raw))
	if body.Error == "" || body.Code != codeOutOfRange || body.Field != "lookback_minutes" || body.Limit == nil || body.Limit.Maximum != float64(1440) || body.Hint == "" {
		t.Fatalf("top-level problem lost: %+v", body)
	}
	if len(body.Problems) != 2 || body.Problems[1].Code != codeTooMany || body.Problems[1].Field != "test_payloads" || body.Problems[1].Limit.Maximum != float64(20) {
		t.Fatalf("second problem lost: %+v", body.Problems)
	}
}

func TestUnknownFieldHintsInputNesting(t *testing.T) {
	raw := json.RawMessage(`{"site_id":7,"bogus":true}`)
	unknown := unknownObjectFields(raw, stringSet([]string{"input"}))
	if len(unknown) != 2 || unknown[0] != "site_id" || unknown[1] != "bogus" {
		t.Fatalf("unknown fields = %v", unknown)
	}
	problems := unknownFieldProblems(unknown, []string{"input"}, []string{"site_id", "client_ip"})
	if problems[0].Field != "site_id" || !strings.Contains(problems[0].Hint, `belongs inside "input"`) {
		t.Fatalf("site_id hint = %+v", problems[0])
	}
	if problems[1].Field != "bogus" || strings.Contains(problems[1].Hint, "belongs inside") {
		t.Fatalf("bogus hint = %+v", problems[1])
	}
	if msg := unknownFieldMessage(unknown); msg != `unknown field "site_id", unknown field "bogus"` {
		t.Fatalf("message = %q", msg)
	}
}

func TestDecodeSimulationInputReportsEveryUnknownField(t *testing.T) {
	raw := json.RawMessage(`{"method":"PUT","path":"/api/policies/1","input":{},"lookback":5,"test_payloads":[{"host":"a.test","hostname":"x.test","response":{"status":200,"code":1},"identity":{"subject":"s","role":"admin"}}]}`)
	_, e := decodeSimulationInput(raw)
	if e == nil {
		t.Fatal("unknown simulation fields accepted")
	}
	refusedErr := invalidSimulationInput(e)
	var re *refusalError
	if !errors.As(refusedErr, &re) {
		t.Fatalf("not a structured refusal: %v", refusedErr)
	}
	problems := re.payload().Problems
	if len(problems) != 4 {
		t.Fatalf("problems = %+v", problems)
	}
	wantFields := []string{"lookback", "test_payloads[0].hostname", "test_payloads[0].response.code", "test_payloads[0].identity.role"}
	for i, want := range wantFields {
		if problems[i].Field != want || problems[i].Code != codeUnknownField || len(problems[i].Allowed) == 0 {
			t.Fatalf("problem %d = %+v want field %s", i, problems[i], want)
		}
	}
	if !strings.Contains(re.message, `unknown field "lookback"`) || !strings.Contains(re.message, `unknown field "hostname" in test_payloads[0]`) {
		t.Fatalf("message = %q", re.message)
	}
}

func TestSimulationLimitProblemsNameEachBound(t *testing.T) {
	input := simulationInput{LookbackMinutes: 2000, MaxEvents: 501, TestPayloads: make(simulationPayloadList, maxSimulationTestPayloads+1), Input: json.RawMessage(`"` + strings.Repeat("x", 1<<20+1) + `"`)}
	problems := simulationLimitProblems(input)
	if len(problems) != 4 {
		t.Fatalf("problems = %+v", problems)
	}
	want := map[string]string{"lookback_minutes": codeOutOfRange, "max_events": codeOutOfRange, "test_payloads": codeTooMany, "input": codeTooLarge}
	for _, p := range problems {
		if want[p.Field] != p.Code || p.Limit == nil || p.Hint == "" || p.Received == nil {
			t.Fatalf("problem = %+v", p)
		}
	}
	base := fmt.Sprintf("use lookback 1–1440 minutes, at most 500 log rows, %d tests and 1 MiB input", maxSimulationTestPayloads)
	message := refusalDetailMessage(base, problems)
	if !strings.HasPrefix(message, base+": ") || !strings.Contains(message, "lookback_minutes 2000 is outside 1–1440") || !strings.Contains(message, "max_events 501 is outside 1–500") {
		t.Fatalf("message = %q", message)
	}
}

func TestSimulationAcceptsOneHundredTestPayloads(t *testing.T) {
	t.Parallel()
	accepted := simulationInput{LookbackMinutes: 60, MaxEvents: 200, TestPayloads: make(simulationPayloadList, 100), Input: json.RawMessage(`{}`)}
	for _, problem := range simulationLimitProblems(accepted) {
		if problem.Field == "test_payloads" {
			t.Fatalf("100 test payloads refused: %+v", problem)
		}
	}
	refusedInput := accepted
	refusedInput.TestPayloads = make(simulationPayloadList, 101)
	problems := simulationLimitProblems(refusedInput)
	if len(problems) != 1 || problems[0].Field != "test_payloads" || problems[0].Code != codeTooMany || problems[0].Limit == nil || problems[0].Limit.Maximum != 100 {
		t.Fatalf("101 test payloads problems = %+v", problems)
	}
}

func TestSimulationPayloadProblemsCarryIndexAndBounds(t *testing.T) {
	payloads := []simulationPayload{{
		Name:     strings.Repeat("n", maxSimulationTestNameBytes+1),
		Path:     "relative",
		ClientIP: "not-an-ip",
		Body:     strings.Repeat("b", maxInspectionBytes+1),
		Expected: "maybe",
	}}
	problems := simulationPayloadProblemsAcross(payloads)
	fields := map[string]string{}
	for _, p := range problems {
		fields[p.Field] = p.Code
	}
	for wantField, wantCode := range map[string]string{
		"test_payloads[0].name":      codeTooLarge,
		"test_payloads[0].body":      codeTooLarge,
		"test_payloads[0].path":      codeInvalidValue,
		"test_payloads[0].client_ip": codeInvalidValue,
		"test_payloads[0].expected":  codeInvalidValue,
	} {
		if fields[wantField] != wantCode {
			t.Fatalf("fields = %+v want %s=%s", fields, wantField, wantCode)
		}
	}
}

func TestCandidateRefusalCarriesInnerDetail(t *testing.T) {
	inner, marshalErr := json.Marshal(refusalBody{Error: "policy mode must be off, observe or block", Code: codeInvalidValue, Field: "spec.mode", Received: "x", Limit: &refusalLimit{Minimum: 1, Maximum: 3}, Allowed: []string{"off", "observe", "block"}, Hint: "set spec.mode to off, observe or block"})
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	out := &agentOutput{header: http.Header{}, status: http.StatusBadRequest}
	out.Write(inner)
	e := candidateRefusal(out, "PUT /api/policies/{id}")
	var re *refusalError
	if !errors.As(e, &re) {
		t.Fatalf("not a refusal: %v", e)
	}
	body := re.payload()
	if body.Code != codeInvalidValue || body.Field != "spec.mode" || body.Received != "x" || body.Hint == "" || len(body.Problems) != 0 {
		t.Fatalf("inner detail lost: %+v", body)
	}
	if body.Error != "candidate validation failed: policy mode must be off, observe or block" {
		t.Fatalf("message = %q", body.Error)
	}
	plain := &agentOutput{header: http.Header{}, status: http.StatusBadRequest}
	plain.WriteString(`{"error":"legacy sentence"}`)
	var fallbackErr *refusalError
	if !errors.As(candidateRefusal(plain, "PUT /api/policies/{id}"), &fallbackErr) {
		t.Fatal("plain candidate refusal is not structured")
	}
	fallback := fallbackErr.payload()
	if fallback.Code != codeCandidateInvalid || fallback.Field != "input" || fallback.Error != "candidate validation failed: legacy sentence" {
		t.Fatalf("fallback = %+v", fallback)
	}
}

func TestSignatureRuleRefusalNamesSetAndPackSwitch(t *testing.T) {
	set := signatureSet{ID: "crs-test"}
	off, on := managedSignatureOptions{DetectionPack: false}, managedSignatureOptions{DetectionPack: true}
	e := signatureRuleRefusal(set, off, "spec.managed_signatures.scoped_exclusions[0].rule_ids[0]", 600001, "scoped")
	var re *refusalError
	if !errors.As(e, &re) {
		t.Fatalf("not a refusal: %v", e)
	}
	body := re.payload()
	if body.Code != codeNotInSet || body.Field != "spec.managed_signatures.scoped_exclusions[0].rule_ids[0]" || fmt.Sprint(body.Received) != "600001" {
		t.Fatalf("body = %+v", body)
	}
	if !strings.HasPrefix(body.Error, "scoped exception rule is not in this set: rule 600001 in exception 1 is not in signature set crs-test") {
		t.Fatalf("message = %q", body.Error)
	}
	if !strings.Contains(body.Hint, "detection_pack is off") {
		t.Fatalf("pack-off hint = %q", body.Hint)
	}
	var onErr *refusalError
	if !errors.As(signatureRuleRefusal(set, on, "spec.managed_signatures.excluded_rule_ids[0]", 600001, "excluded"), &onErr) {
		t.Fatal("pack-on refusal is not structured")
	}
	onBody := onErr.payload()
	if strings.Contains(onBody.Hint, "detection_pack is off") || !strings.Contains(onBody.Hint, "detection pack") {
		t.Fatalf("pack-on hint = %q", onBody.Hint)
	}
}

// refusalFixture seeds one owner, one application and one agent key with every
// working scope so the refusal surface can be exercised through the real
// management API and MCP server.
func refusalFixture(t *testing.T) (*App, testAPI, boundaryClient, int64) {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	a.simulationTimeout = 30 * time.Second
	a.simulationEngines = a.engines
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	api := testAPI{t, client, srv.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "refusal long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "refusal long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	peer := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Refusal peer", "value": "127.0.0.1"}, 200))
	secret := boundaryKey(t, api, map[string]any{"name": "Refusal key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": []string{"read", "evidence", "draft", "enforce", "configuration"}})
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Refusal app", "hostnames": []string{"refusal.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	return a, api, boundaryKeySession(t, srv, secret), site
}

func TestMCPToolArgumentRefusalsCarryCodeFieldAndHint(t *testing.T) {
	_, _, session, site := refusalFixture(t)
	text, isErr := session.call("list_access_logs", map[string]any{"site_id": site})
	if !isErr {
		t.Fatalf("list_access_logs accepted a top-level site_id: %s", text)
	}
	body := decodeRefusalBody(t, text)
	if body.Code != codeUnknownField || body.Field != "site_id" || !strings.Contains(body.Hint, `belongs inside "input"`) {
		t.Fatalf("site_id refusal = %+v", body)
	}
	if !strings.Contains(body.Error, `invalid tool arguments: unknown field "site_id"`) {
		t.Fatalf("legacy sentence lost: %q", body.Error)
	}

	text, isErr = session.call("simulate_rule_impact", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/protection-settings/%d", site), "input": map[string]any{}, "lookback_minutes": 2000, "max_events": 501})
	if !isErr {
		t.Fatalf("simulate accepted out-of-range limits: %s", text)
	}
	limits := decodeRefusalBody(t, text)
	if limits.Code != codeOutOfRange || limits.Field != "lookback_minutes" || len(limits.Problems) != 2 {
		t.Fatalf("limit refusal = %+v", limits)
	}
	if limits.Limit == nil || limits.Limit.Minimum != float64(1) || limits.Limit.Maximum != float64(1440) {
		t.Fatalf("limit bounds = %+v", limits.Limit)
	}
	fields := []string{limits.Problems[0].Field, limits.Problems[1].Field}
	if fields[0] != "lookback_minutes" || fields[1] != "max_events" || limits.Problems[1].Limit.Maximum != float64(500) {
		t.Fatalf("second limit = %+v", limits.Problems)
	}

	text, isErr = session.call("simulate_rule_impact", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/protection-settings/%d", site), "input": map[string]any{}, "test_payloads": []any{map[string]any{"host": "refusal.test", "hostname": "bad.test"}}})
	if !isErr {
		t.Fatalf("simulate accepted an unknown payload field: %s", text)
	}
	unknown := decodeRefusalBody(t, text)
	if unknown.Code != codeUnknownField || unknown.Field != "test_payloads[0].hostname" || len(unknown.Allowed) == 0 {
		t.Fatalf("payload refusal = %+v", unknown)
	}
}

func TestPolicyRefusalsCarryStableCodesThroughSaveAndSimulation(t *testing.T) {
	a, api, session, site := refusalFixture(t)
	_ = a
	rows := readSummaryPolicies(t, api, "/api/policies")
	var policyID, revision int64
	var spec map[string]any
	packOff := false
	for _, row := range rows {
		if e := json.Unmarshal(row.Spec, &spec); e != nil {
			t.Fatal(e)
		}
		managed, ok := spec["managed_signatures"].(map[string]any)
		if !ok || managed["mode"] == "off" || managed["mode"] == nil || managed["set_id"] == "" {
			continue
		}
		enabled := false
		if value, ok := managed["detection_pack"].(bool); ok {
			enabled = value
		}
		if policyID == 0 || !enabled {
			policyID, revision, packOff = row.ID, row.Revision, !enabled
		}
		if !enabled {
			break
		}
	}
	if policyID == 0 {
		t.Fatal("no policy with managed signatures is seeded")
	}
	edit := map[string]any{"revision": revision, "edit": map[string]any{"kind": "add_scoped_exclusion", "scoped_exclusion": map[string]any{"rule_ids": []int{600001}, "path_prefix": "/search"}}}
	raw := api.call("POST", fmt.Sprintf("/api/policies/%d/edits", policyID), edit, 400)
	body := decodeRefusalBody(t, string(raw))
	if body.Code != codeNotInSet || body.Field != "spec.managed_signatures.scoped_exclusions[0].rule_ids[0]" || body.Received != float64(600001) {
		t.Fatalf("save refusal = %+v", body)
	}
	if !strings.Contains(body.Hint, "detection pack") || !strings.Contains(body.Error, "scoped exception rule is not in this set") {
		t.Fatalf("save hint/message = %+v", body)
	}
	if packOff && !strings.Contains(body.Hint, "detection_pack is off") {
		t.Fatalf("pack-off hint = %q", body.Hint)
	}

	text, isErr := session.call("simulate_rule_impact", map[string]any{"method": "POST", "path": fmt.Sprintf("/api/policies/%d/edits", policyID), "input": edit})
	if !isErr {
		t.Fatalf("simulation accepted the bad scoped exclusion: %s", text)
	}
	simulated := decodeRefusalBody(t, text)
	if simulated.Code != body.Code || simulated.Field != body.Field || simulated.Hint != body.Hint || !strings.Contains(simulated.Error, "candidate validation failed:") {
		t.Fatalf("simulation pass-through = %+v want inner %+v", simulated, body)
	}

	valueEdit := map[string]any{"revision": revision, "edit": map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold", "value": 500}}
	raw = api.call("POST", fmt.Sprintf("/api/policies/%d/edits", policyID), valueEdit, 400)
	valueBody := decodeRefusalBody(t, string(raw))
	if valueBody.Code != codeOutOfRange || valueBody.Field != "edit.value" || valueBody.Received != float64(500) || valueBody.Limit == nil || valueBody.Limit.Maximum != float64(100) {
		t.Fatalf("value refusal = %+v", valueBody)
	}

	// A live mutation without a receipt and with an unknown receipt keep the
	// receipt gate and name the simulation_id field.
	text, isErr = session.call("management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/protection-settings/%d", site), "input": defaultProtection()})
	if !isErr {
		t.Fatalf("mutation without a receipt was accepted: %s", text)
	}
	missing := decodeRefusalBody(t, text)
	if missing.Code != codeReceiptMissing || missing.Field != "simulation_id" || !strings.Contains(missing.Error, "run simulate_rule_impact on this exact operation first") {
		t.Fatalf("receipt-required refusal = %+v", missing)
	}
	text, isErr = session.call("management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/protection-settings/%d", site), "input": defaultProtection(), "simulation_id": "not-a-receipt"})
	if !isErr {
		t.Fatalf("mutation with an unknown receipt was accepted: %s", text)
	}
	stale := decodeRefusalBody(t, text)
	if stale.Code != codeReceiptStale || stale.Field != "simulation_id" {
		t.Fatalf("receipt-stale refusal = %+v", stale)
	}
}

func TestSimulationWithheldReceiptAndCoverageFields(t *testing.T) {
	a, api, session, site := refusalFixture(t)
	ctx := context.Background()
	settings := defaultProtection()
	api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), settings, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	target := map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/protection-settings/%d", site), "input": settings}

	// No traffic and no tests: nothing evaluable, no receipt, no expires_at.
	text, isErr := session.call("simulate_rule_impact", target)
	if isErr {
		t.Fatalf("empty simulation failed: %s", text)
	}
	var empty map[string]any
	if e := json.Unmarshal([]byte(text), &empty); e != nil {
		t.Fatal(e)
	}
	if _, present := empty["expires_at"]; present {
		t.Fatalf("expires_at present without a receipt: %s", text)
	}
	if _, present := empty["simulation_id"]; present {
		t.Fatalf("simulation_id present without a receipt: %s", text)
	}
	withheld, ok := empty["receipt_withheld"].(map[string]any)
	if !ok || withheld["code"] != codeReceiptWithheld {
		t.Fatalf("receipt_withheld = %v in %s", empty["receipt_withheld"], text)
	}

	// One judged sample with a failed expectation withholds with failed_tests
	// and the test index.
	if _, e := a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) VALUES(now(),$1,'GET',200,0,'198.51.100.7',false)", site); e != nil {
		t.Fatal(e)
	}
	failed := map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/protection-settings/%d", site), "input": settings, "test_payloads": []any{map[string]any{"name": "home page", "host": "refusal.test", "path": "/", "expected": "block"}}}
	text, isErr = session.call("simulate_rule_impact", failed)
	if isErr {
		t.Fatalf("failed-test simulation errored: %s", text)
	}
	var failedSummary simulationSummary
	if e := json.Unmarshal([]byte(text), &failedSummary); e != nil {
		t.Fatal(e)
	}
	if failedSummary.ReceiptWithheld == nil || failedSummary.ReceiptWithheld.Code != codeReceiptFailedTest || len(failedSummary.ReceiptWithheld.FailedTestIndexes) != 1 || failedSummary.ReceiptWithheld.FailedTestIndexes[0] != 0 {
		t.Fatalf("failed receipt_withheld = %+v", failedSummary.ReceiptWithheld)
	}
	if len(failedSummary.Harness) != 1 || failedSummary.Harness[0].Name != "home page" || failedSummary.Harness[0].Expected != "block" || failedSummary.Harness[0].Outcome == "block" {
		t.Fatalf("failed test result did not echo name, expected and outcome: %+v", failedSummary.Harness)
	}

	// A block-mode application makes metadata-only samples unknown; with no
	// tests the result reports judged share, reason counts and a warning.
	blocked := defaultProtection()
	blocked.Mode = "block"
	api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), blocked, 200)
	if _, e := a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) VALUES(now(),$1,'GET',200,0,'198.51.100.8',false)", site); e != nil {
		t.Fatal(e)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	low := map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/protection-settings/%d", site), "input": blocked}
	text, isErr = session.call("simulate_rule_impact", low)
	if isErr {
		t.Fatalf("low-coverage simulation errored: %s", text)
	}
	var lowSummary simulationSummary
	if e := json.Unmarshal([]byte(text), &lowSummary); e != nil {
		t.Fatal(e)
	}
	if lowSummary.Sampled != 2 || lowSummary.Unknown != 2 || lowSummary.Judged != 0 || lowSummary.JudgedShare == nil || *lowSummary.JudgedShare != 0 {
		t.Fatalf("coverage fields = %+v", lowSummary)
	}
	if len(lowSummary.UnknownReasons) != 1 || lowSummary.UnknownReasons[0].Reason != unknownReasonLiveState || lowSummary.UnknownReasons[0].Count != 2 {
		t.Fatalf("unknown reasons = %+v", lowSummary.UnknownReasons)
	}
	if !strings.Contains(strings.Join(lowSummary.Warnings, " "), "Most sampled requests could not be judged (2 of 2 unknown)") {
		t.Fatalf("low coverage warning missing: %v", lowSummary.Warnings)
	}
	// Sending a test payload suppresses the no-tests warning.
	low["test_payloads"] = []any{map[string]any{"host": "refusal.test", "path": "/"}}
	text, isErr = session.call("simulate_rule_impact", low)
	if isErr {
		t.Fatalf("tested simulation errored: %s", text)
	}
	var testedSummary simulationSummary
	if e := json.Unmarshal([]byte(text), &testedSummary); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(strings.Join(testedSummary.Warnings, " "), "Most sampled requests could not be judged") {
		t.Fatalf("warning kept with tests sent: %v", testedSummary.Warnings)
	}
}

// saveRefusalCase is one invalid management save the refusal contract test
// sends: the method, path and body, the expected status, and the stable code
// and field path the answer must carry.
type saveRefusalCase struct {
	Method   string
	Path     string
	Body     any
	Status   int
	Code     string
	Field    string
	Received string
}

func TestGuardedSaveHandlersCarryStableRefusalCodes(t *testing.T) {
	_, api, _, site := refusalFixture(t)
	var objects []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/address-objects", nil, 200), &objects); e != nil {
		t.Fatal(e)
	}
	var keyedObject int64
	for _, object := range objects {
		if object.Name == "Refusal peer" {
			keyedObject = object.ID
		}
	}
	if keyedObject == 0 {
		t.Fatal("fixture address object not listed")
	}
	protected := defaultProtection()
	protected.Mode = "bogus"
	var rate map[string]any
	if e := json.Unmarshal(api.call("GET", "/api/rate-state", nil, 200), &rate); e != nil {
		t.Fatal(e)
	}
	validRule := map[string]any{"schema_version": 1, "name": "Rule", "scope": map[string]any{"site_id": site}, "all": []any{map[string]any{"field": "path", "op": "prefix", "value": "/"}}, "action": "observe", "ttl_seconds": 60}
	badRule := map[string]any{"schema_version": 1, "name": "Rule", "scope": map[string]any{"site_id": site}, "all": []any{}, "action": "observe", "ttl_seconds": 60}
	cases := []saveRefusalCase{
		{"PUT", fmt.Sprintf("/api/protection-settings/%d", site), protected, 400, codeInvalidValue, "mode", ""},
		{"POST", "/api/sites", map[string]any{"name": "", "hostnames": []string{"save.test"}, "upstream": "http://127.0.0.1:9"}, 400, codeMissingField, "name", ""},
		{"POST", "/api/sites", map[string]any{"name": "Save app", "hostnames": []string{"bad_host"}, "upstream": "http://127.0.0.1:9"}, 400, codeInvalidValue, "hostnames[0]", ""},
		{"POST", "/api/sites", map[string]any{"name": "Save app", "hostnames": []string{"save.test"}, "upstream": "ftp://127.0.0.1:9"}, 400, codeInvalidValue, "upstream", ""},
		{"POST", "/api/address-objects", map[string]string{"name": "Bad", "value": "not-an-ip"}, 400, codeInvalidValue, "value", ""},
		{"DELETE", fmt.Sprintf("/api/address-objects/%d", keyedObject), nil, 409, codeConflict, "allowed_addresses", fmt.Sprintf("[%d]", keyedObject)},
		{"POST", "/api/rule-feeds", map[string]any{"name": "Feed", "url": "http://example.com/feed.json", "site_id": site}, 400, codeInvalidValue, "url", ""},
		{"PUT", fmt.Sprintf("/api/application-access/%d", site), map[string]any{"session_minutes": 1, "revision": 0}, 400, codeOutOfRange, "session_minutes", ""},
		{"PUT", fmt.Sprintf("/api/application-declarations/%d", site), map[string]any{"revision": 99, "declarations": []any{}}, 409, codeConflict, "revision", ""},
		{"PUT", fmt.Sprintf("/api/application-declarations/%d", site), map[string]any{"revision": 0, "declarations": []any{map[string]any{"path_prefix": "/x", "location": "bogus"}}}, 400, codeInvalidValue, "declarations.location", ""},
		{"POST", "/api/temporary-blocks", map[string]any{"site_id": site, "ttl_seconds": 10, "reason": "test block"}, 400, codeOutOfRange, "ttl_seconds", ""},
		{"POST", "/api/emergency-rules", map[string]any{"site_id": site, "rule_id": 0, "ttl_seconds": 600, "reason": "test rule"}, 400, codeMissingField, "rule_id", ""},
		{"PUT", "/api/rules/999999", validRule, 404, codeNotFound, "id", ""},
		{"PUT", "/api/rules/999999", badRule, 400, codeInvalidValue, "all", ""},
		{"PUT", "/api/rate-state", map[string]any{"backend": "bogus", "revision": rate["revision"]}, 400, codeInvalidValue, "backend", ""},
		{"POST", fmt.Sprintf("/api/sites/%d/api-contract", site), map[string]any{"document": map[string]any{}}, 400, codeInvalidValue, "document", ""},
	}
	for _, c := range cases {
		got := decodeRefusalBody(t, string(api.call(c.Method, c.Path, c.Body, c.Status)))
		if got.Code != c.Code || got.Field != c.Field {
			t.Fatalf("%s %s refusal = %+v want code=%s field=%s", c.Method, c.Path, got, c.Code, c.Field)
		}
		if c.Received != "" && fmt.Sprint(got.Received) != c.Received {
			t.Fatalf("%s %s received = %v want %s", c.Method, c.Path, got.Received, c.Received)
		}
		if got.Hint == "" || got.Error == "" {
			t.Fatalf("%s %s refusal missing hint or sentence: %+v", c.Method, c.Path, got)
		}
	}
}
