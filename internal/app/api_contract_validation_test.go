package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// End-to-end stage 2 test: import a real-world-shaped contract over the
// management API, refresh the snapshot (the import bumps config_version), drive
// public traffic through the real request path, and verify violations are
// logged on the access row with endpoint/field/rule while the response status
// and forwarded body never change.

func contractValidationFixture(t *testing.T) (*App, testAPI, int64, chan string) {
	t.Helper()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	received := make(chan string, 32)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, e := io.ReadAll(r.Body)
		if e != nil {
			t.Errorf("upstream read failed: %v", e)
		}
		received <- string(body)
		w.WriteHeader(200)
		if _, e = io.WriteString(w, "upstream-ok"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0,
		"name": "Contract validation app", "hostnames": []string{"contract.test"},
		"upstream": up.URL, "enabled": true, "redirect_https": false, "traffic_profile": "api",
	}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	return a, owner, site, received
}

func contractSpecDocument(t *testing.T) any {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("..", "..", "tests", "api-contract", "spec.json"))
	if e != nil {
		t.Fatal(e)
	}
	var document any
	if e = json.Unmarshal(raw, &document); e != nil {
		t.Fatal(e)
	}
	return document
}

type contractProbeRequest struct {
	method, target, body string
	headers              map[string]string
}

func contractProbe(t *testing.T, a *App, probe contractProbeRequest) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), probe.method, "http://contract.test"+probe.target, strings.NewReader(probe.body))
	if probe.body == "" {
		r.Body = nil
		r.ContentLength = 0
	}
	r.RemoteAddr = "198.51.100.20:3000"
	for key, value := range probe.headers {
		r.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return w, event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
	}
	return nil, accessEvent{}
}

func contractFindViolation(violations []contractViolation, rule, field string) bool {
	for _, violation := range violations {
		if violation.Rule == rule && (field == "" || violation.Field == field) {
			return true
		}
	}
	return false
}

func TestAPIContractValidationObserveEndToEnd(t *testing.T) {
	t.Parallel()
	a, owner, site, received := contractValidationFixture(t)

	// Before an import the application has no validator: no violations.
	w, event := contractProbe(t, a, contractProbeRequest{method: "GET", target: "/internal/keys", body: "", headers: nil})
	if w.Code != 200 || len(event.violations) != 0 || containsSignal(event.signals, "api_contract_violation") {
		t.Fatalf("no-contract request changed or violated: %d %+v %v", w.Code, event.violations, event.signals)
	}
	<-received

	var before int64
	if e := a.db.QueryRow(context.Background(), "SELECT version FROM config_version WHERE id").Scan(&before); e != nil {
		t.Fatal(e)
	}
	document := contractSpecDocument(t)
	contractImport(t, owner, site, document)
	var after int64
	if e := a.db.QueryRow(context.Background(), "SELECT version FROM config_version WHERE id").Scan(&after); e != nil || after <= before {
		t.Fatalf("import did not bump config version: %d -> %d (%v)", before, after, e)
	}
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if a.active.Load().contracts[site] == nil {
		t.Fatal("refresh did not compile the imported contract")
	}

	// A conforming request records no violation and reaches the upstream.
	headers := map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=admin&limit=25", body: "", headers: headers})
	if w.Code != 200 || w.Body.String() != "upstream-ok" || len(event.violations) != 0 || containsSignal(event.signals, "api_contract_violation") {
		t.Fatalf("conforming request violated or blocked: %d %q %+v %v", w.Code, w.Body.String(), event.violations, event.signals)
	}
	<-received

	// A contract violation is logged with endpoint, field and rule, while the
	// response is unchanged and the request still reaches the upstream.
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=superuser&limit=500", body: "", headers: nil})
	if w.Code != 200 || w.Body.String() != "upstream-ok" {
		t.Fatalf("violating request response changed: %d %q", w.Code, w.Body.String())
	}
	if event.blocked || !containsSignal(event.signals, "api_contract_violation") || containsSignal(event.signals, "api_contract_anomaly") {
		t.Fatalf("violation signals wrong: blocked=%v signals=%v", event.blocked, event.signals)
	}
	for _, want := range []struct{ rule, field string }{{"required", "header.X-Request-ID"}, {"enum", "query.role"}, {"maximum", "query.limit"}} {
		if !contractFindViolation(event.violations, want.rule, want.field) {
			t.Fatalf("missing violation %s/%s: %s", want.rule, want.field, contractViolationSummary(event.violations))
		}
	}
	if event.violations[0].Endpoint != "GET /users" {
		t.Fatalf("violation endpoint wrong: %+v", event.violations[0])
	}
	<-received

	// The request body is validated and still forwarded byte-for-byte.
	bodyHeaders := map[string]string{"Content-Type": "application/json", "X-Request-ID": "123e4567-e89b-12d3-a456-426614174010"}
	originalBody := `{"email":"not-an-email","name":"Ada","role":"owner","age":200}`
	w, event = contractProbe(t, a, contractProbeRequest{method: "POST", target: "/users?dryRun=true", body: originalBody, headers: bodyHeaders})
	if w.Code != 200 {
		t.Fatalf("invalid body response changed: %d", w.Code)
	}
	if forwarded := <-received; forwarded != originalBody {
		t.Fatalf("forwarded body changed: %q want %q", forwarded, originalBody)
	}
	for _, want := range []struct{ rule, field string }{{"format", "body.email"}, {"enum", "body.role"}, {"maximum", "body.age"}} {
		if !contractFindViolation(event.violations, want.rule, want.field) {
			t.Fatalf("missing body violation %s/%s: %s", want.rule, want.field, contractViolationSummary(event.violations))
		}
	}

	// An undeclared method reports the matched path template; an undeclared
	// path reports the bounded observed path.
	w, event = contractProbe(t, a, contractProbeRequest{method: "DELETE", target: "/users/42", body: "", headers: headers})
	if w.Code != 200 {
		t.Fatalf("undeclared method response changed: %d", w.Code)
	}
	<-received
	if len(event.violations) != 1 || event.violations[0].Endpoint != "DELETE /users/{userId}" || event.violations[0].Rule != "undeclared_endpoint" {
		t.Fatalf("undeclared method violations wrong: %s", contractViolationSummary(event.violations))
	}
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/internal/keys", body: "", headers: nil})
	if w.Code != 200 {
		t.Fatalf("undeclared path response changed: %d", w.Code)
	}
	<-received
	if len(event.violations) != 1 || event.violations[0].Endpoint != "GET /internal/keys" || event.violations[0].Rule != "undeclared_endpoint" {
		t.Fatalf("undeclared path violations wrong: %s", contractViolationSummary(event.violations))
	}

	// A bound hit is recorded as an anomaly and also leaves the response alone.
	longQuery := "/search?q=" + strings.Repeat("a", contractValidateQueryBytes)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: longQuery})
	if w.Code != 200 || !containsSignal(event.signals, "api_contract_anomaly") {
		t.Fatalf("anomaly response/signal wrong: %d %v", w.Code, event.signals)
	}
	<-received
	if len(event.violations) != 1 || event.violations[0].Rule != "anomaly" || !strings.Contains(event.violations[0].Detail, "query length") {
		t.Fatalf("anomaly violation wrong: %s", contractViolationSummary(event.violations))
	}

	// Persist one violating row through the normal batch writer and read the
	// new jsonb column back.
	violating := event
	violating.requestID = "contract-store-check"
	violating.at = time.Now()
	if e := a.storeAccessBatch(context.Background(), []accessEvent{violating}); e != nil {
		t.Fatal(e)
	}
	var stored []byte
	if e := a.db.QueryRow(context.Background(), "SELECT api_contract_violations FROM access_logs WHERE request_id=$1", "contract-store-check").Scan(&stored); e != nil {
		t.Fatal(e)
	}
	var persisted []contractViolation
	if e := json.Unmarshal(stored, &persisted); e != nil || len(persisted) != 1 || persisted[0].Rule != "anomaly" {
		t.Fatalf("stored violations wrong: %s %v", stored, e)
	}
}

func TestAPIContractValidationImportReplacesValidator(t *testing.T) {
	t.Parallel()
	a, owner, site, received := contractValidationFixture(t)
	contractImport(t, owner, site, contractSpecDocument(t))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	w, event := contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=admin&limit=25", body: "", headers: map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}})
	if w.Code != 200 || len(event.violations) != 0 {
		t.Fatalf("first contract request failed: %d %s", w.Code, contractViolationSummary(event.violations))
	}
	<-received
	replacement := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{
			"/v2/only": map[string]any{"get": map[string]any{"responses": map[string]any{}}},
		},
	}
	contractImport(t, owner, site, replacement)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=admin&limit=25", body: "", headers: map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}})
	if w.Code != 200 {
		t.Fatalf("replacement contract response changed: %d", w.Code)
	}
	<-received
	if len(event.violations) != 1 || event.violations[0].Rule != "undeclared_endpoint" || event.violations[0].Endpoint != "GET /users" {
		t.Fatalf("replacement contract not active: %s", contractViolationSummary(event.violations))
	}
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/v2/only", body: "", headers: nil})
	if w.Code != 200 || len(event.violations) != 0 {
		t.Fatalf("new contract endpoint violated: %d %s", w.Code, contractViolationSummary(event.violations))
	}
	<-received
}

func TestAPIContractValidationUnsupportedKeywordAnomaly(t *testing.T) {
	t.Parallel()
	a, owner, site, received := contractValidationFixture(t)
	document := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/things": map[string]any{"post": map[string]any{
			"requestBody": map[string]any{"required": true, "content": map[string]any{
				"application/json": map[string]any{"schema": map[string]any{
					"type": "object", "patternProperties": map[string]any{"^x": map[string]any{"type": "string"}},
				}},
			}},
			"responses": map[string]any{},
		}}},
	}
	contractImport(t, owner, site, document)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	w, event := contractProbe(t, a, contractProbeRequest{method: "POST", target: "/things", body: `{"x1":"ok"}`, headers: map[string]string{"Content-Type": "application/json"}})
	if w.Code != 200 {
		t.Fatalf("unsupported keyword response changed: %d", w.Code)
	}
	<-received
	if !containsSignal(event.signals, "api_contract_anomaly") || len(event.violations) != 1 || event.violations[0].Rule != "unsupported_keyword" {
		t.Fatalf("unsupported keyword not an anomaly: %v %s", event.signals, contractViolationSummary(event.violations))
	}
}
