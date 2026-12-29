package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Optional API contract enforcement tests (#593 stage 2): opt-in switches per
// application, endpoint-scoped exceptions, both violation classes, the
// held-out efficacy set and application-scoped visibility.

func enforcementRead(t *testing.T, c testAPI, site int64) contractEnforcementRecord {
	t.Helper()
	var record contractEnforcementRecord
	contractDecode(t, c.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", site), nil, 200), &record)
	return record
}

func enforcementSettings(schema, undeclared string, exceptions ...contractEnforcementException) contractEnforcementSettings {
	if exceptions == nil {
		exceptions = []contractEnforcementException{}
	}
	return contractEnforcementSettings{SchemaViolations: schema, UndeclaredEndpoints: undeclared, Exceptions: exceptions}
}

func enforcementPut(t *testing.T, c testAPI, site int64, revision int64, settings contractEnforcementSettings) {
	t.Helper()
	body := map[string]any{"revision": revision, "schema_violations": settings.SchemaViolations, "undeclared_endpoints": settings.UndeclaredEndpoints, "exceptions": settings.Exceptions}
	c.call("PUT", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", site), body, 200)
}

func enforcementFixture(t *testing.T) (*App, testAPI, int64, chan string) {
	t.Helper()
	a, owner, site, received := contractValidationFixture(t)
	contractImport(t, owner, site, contractSpecDocument(t))
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	return a, owner, site, received
}

func enforcementSave(t *testing.T, a *App, owner testAPI, site int64, settings contractEnforcementSettings) {
	t.Helper()
	current := enforcementRead(t, owner, site)
	enforcementPut(t, owner, site, current.Revision, settings)
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
}

func enforcementReceiveUpstream(t *testing.T, received chan string) string {
	t.Helper()
	select {
	case body := <-received:
		return body
	case <-time.After(2 * time.Second):
		t.Fatal("allowed request did not reach the upstream")
		return ""
	}
}

func enforcementAssertNoUpstream(t *testing.T, received chan string) {
	t.Helper()
	select {
	case body := <-received:
		t.Fatalf("blocked request reached the upstream with %q", body)
	default:
	}
}

func TestAPIContractEnforcementSettingsAPI(t *testing.T) {
	t.Parallel()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	site := contractSite(t, owner, "Enforcement settings app")

	defaults := enforcementRead(t, owner, site)
	if defaults.SiteID != site || defaults.Revision != 0 || defaults.SchemaViolations != contractEnforcementObserve || defaults.UndeclaredEndpoints != contractEnforcementObserve || len(defaults.Exceptions) != 0 || defaults.Exceptions == nil {
		t.Fatalf("enforcement defaults wrong: %+v", defaults)
	}
	owner.call("GET", "/api/sites/999999/api-contract/enforcement", nil, 404)
	owner.call("PUT", "/api/sites/999999/api-contract/enforcement", map[string]any{"revision": 0}, 404)

	invalid := []struct {
		name string
		body map[string]any
		want string
	}{
		{"schema mode", map[string]any{"schema_violations": "enforce"}, "schema_violations"},
		{"undeclared mode", map[string]any{"undeclared_endpoints": "yes"}, "undeclared_endpoints"},
		{"both path forms", map[string]any{"exceptions": []any{map[string]any{"method": "GET", "path": "/x", "path_prefix": "/x/"}}}, "exactly one"},
		{"no path form", map[string]any{"exceptions": []any{map[string]any{"method": "GET"}}}, "exactly one"},
		{"bad method", map[string]any{"exceptions": []any{map[string]any{"method": "GET /x", "path": "/x"}}}, "method"},
		{"bad path", map[string]any{"exceptions": []any{map[string]any{"method": "GET", "path": "x"}}}, "path"},
		{"bad rule", map[string]any{"exceptions": []any{map[string]any{"method": "GET", "path": "/x", "rules": []string{"1bad"}}}}, "rules"},
		{"bad action", map[string]any{"exceptions": []any{map[string]any{"method": "GET", "path": "/x", "action": "enforce"}}}, "exceptions.action"},
	}
	for _, c := range invalid {
		t.Run(c.name, func(t *testing.T) {
			data := owner.call("PUT", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", site), c.body, 400)
			if !strings.Contains(string(data), c.want) {
				t.Fatalf("error %q does not name %q", data, c.want)
			}
		})
	}
	manyRules := make([]string, contractEnforcementRuleLimit+1)
	for i := range manyRules {
		manyRules[i] = fmt.Sprintf("rule%d", i)
	}
	owner.call("PUT", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", site), map[string]any{
		"exceptions": []any{map[string]any{"method": "GET", "path": "/x", "rules": manyRules}},
	}, 400)
	manyExceptions := make([]any, contractEnforcementExceptionLimit+1)
	for i := range manyExceptions {
		manyExceptions[i] = map[string]any{"method": "GET", "path": fmt.Sprintf("/x/%d", i)}
	}
	owner.call("PUT", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", site), map[string]any{"exceptions": manyExceptions}, 400)

	owner.call("PUT", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", site), map[string]any{
		"revision": 0, "schema_violations": "block", "undeclared_endpoints": "observe",
		"exceptions": []any{
			map[string]any{"method": "get", "path": "/users", "rules": []string{"required", "required"}},
			map[string]any{"method": "GET", "path": "/users", "rules": []string{"required"}, "action": "observe"},
		},
	}, 200)
	record := enforcementRead(t, owner, site)
	if record.Revision != 1 || record.SchemaViolations != "block" || record.UndeclaredEndpoints != "observe" || len(record.Exceptions) != 1 {
		t.Fatalf("saved enforcement settings wrong: %+v", record)
	}
	exception := record.Exceptions[0]
	if exception.Method != "GET" || exception.Path != "/users" || exception.Action != "observe" || len(exception.Rules) != 1 || exception.Rules[0] != "required" {
		t.Fatalf("exception not normalized: %+v", exception)
	}
	if n := adminAuditCount(t, a, "api_contract.enforcement_updated"); n != 1 {
		t.Fatalf("audit count = %d, want 1", n)
	}
	owner.call("PUT", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", site), map[string]any{"revision": 0}, 409)
	owner.call("PUT", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", site), map[string]any{"revision": 1, "schema_violations": "observe", "undeclared_endpoints": "block"}, 200)
	if record = enforcementRead(t, owner, site); record.Revision != 2 || record.SchemaViolations != contractEnforcementObserve || record.UndeclaredEndpoints != contractEnforcementBlock {
		t.Fatalf("second save wrong: %+v", record)
	}
}

func TestAPIContractEnforcementBlocksByClass(t *testing.T) {
	t.Parallel()
	a, owner, site, received := enforcementFixture(t)
	uuid := map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}

	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementObserve))
	w, event := contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=superuser&limit=25", headers: uuid})
	if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") || !contractFindViolation(event.violations, "enum", "query.role") {
		t.Fatalf("schema violation not blocked: %d blocked=%v signals=%v %s", w.Code, event.blocked, event.signals, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/internal/keys"})
	if w.Code != http.StatusOK || event.blocked || !contractFindViolation(event.violations, "undeclared_endpoint", "") {
		t.Fatalf("undeclared endpoint blocked while observed: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementReceiveUpstream(t, received)

	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementObserve, contractEnforcementBlock))
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=superuser", headers: uuid})
	if w.Code != http.StatusOK || event.blocked || len(event.violations) == 0 {
		t.Fatalf("schema violation blocked while observed: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementReceiveUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "DELETE", target: "/users/42", headers: uuid})
	if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") || !contractFindViolation(event.violations, "undeclared_endpoint", "") {
		t.Fatalf("undeclared method not blocked: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)

	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementBlock))
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=admin&limit=25", headers: uuid})
	if w.Code != http.StatusOK || event.blocked || len(event.violations) != 0 {
		t.Fatalf("conforming request blocked: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementReceiveUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/internal/keys"})
	if w.Code != http.StatusForbidden || !event.blocked || event.contractMethod != "GET" || event.contractPath != "/internal/keys" || event.contractDeclared {
		t.Fatalf("undeclared path block identity wrong: %d blocked=%v method=%q path=%q", w.Code, event.blocked, event.contractMethod, event.contractPath)
	}
	enforcementAssertNoUpstream(t, received)
}

func TestAPIContractEnforcementBlocksAnomalyFailClosed(t *testing.T) {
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
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementObserve))
	w, event := contractProbe(t, a, contractProbeRequest{method: "POST", target: "/things", body: `{"x1":"ok"}`, headers: map[string]string{"Content-Type": "application/json"}})
	if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_anomaly") || !containsSignal(event.signals, "api_contract_blocked") || !contractFindViolation(event.violations, "unsupported_keyword", "body") {
		t.Fatalf("anomaly not blocked fail-closed: %d blocked=%v signals=%v %s", w.Code, event.blocked, event.signals, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)
}

func TestAPIContractEnforcementScopedExceptions(t *testing.T) {
	t.Parallel()
	a, owner, site, received := enforcementFixture(t)
	uuid := map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}
	exceptions := []contractEnforcementException{
		{Method: "GET", Path: "/users", Rules: []string{"enum"}},
		{Method: "*", Path: "/search", Rules: []string{"required"}},
		{Method: "GET", PathPrefix: "/legacy/", Rules: []string{"undeclared_endpoint"}},
		{Method: "GET", Path: "/users/42"},
	}
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementBlock, exceptions...))

	w, event := contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=superuser", headers: uuid})
	if w.Code != http.StatusOK || event.blocked || !contractFindViolation(event.violations, "enum", "query.role") {
		t.Fatalf("exempt enum rule blocked: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementReceiveUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=superuser"})
	if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") {
		t.Fatalf("non-exempt rule not blocked: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/search"})
	if w.Code != http.StatusOK || event.blocked || !contractFindViolation(event.violations, "required", "query.q") {
		t.Fatalf("wildcard method required exemption failed: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementReceiveUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/search?q=abc&page=bad"})
	if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") {
		t.Fatalf("non-exempt search violation not blocked: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/legacy/report"})
	if w.Code != http.StatusOK || event.blocked || !contractFindViolation(event.violations, "undeclared_endpoint", "") {
		t.Fatalf("prefix undeclared exemption failed: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementReceiveUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "POST", target: "/legacy/report"})
	if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") {
		t.Fatalf("prefix exemption leaked to another method: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users/42"})
	if w.Code != http.StatusForbidden || !event.blocked || event.violations[0].Endpoint != "GET /users/{userId}" {
		t.Fatalf("raw path exception matched a template endpoint: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)

	// An endpoint-scoped block entry enforces a rule whose application class
	// is observed, and only at that method/path/rule.
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementObserve, contractEnforcementObserve,
		contractEnforcementException{Method: "GET", Path: "/users", Rules: []string{"enum"}, Action: contractEnforcementBlock}))
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=superuser", headers: uuid})
	if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") {
		t.Fatalf("endpoint block override did not block: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users"})
	if w.Code != http.StatusOK || event.blocked || !contractFindViolation(event.violations, "required", "header.X-Request-ID") {
		t.Fatalf("endpoint block override leaked to another rule: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementReceiveUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/internal/keys"})
	if w.Code != http.StatusOK || event.blocked {
		t.Fatalf("observe application blocked an unlisted endpoint: %d blocked=%v", w.Code, event.blocked)
	}
	enforcementReceiveUpstream(t, received)
}

func TestAPIContractEnforcementEfficacyFixture(t *testing.T) {
	t.Parallel()
	a, owner, site, received := enforcementFixture(t)
	_, set := loadContractFixture(t)
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementBlock))
	for _, c := range set.Legit {
		w, event := contractProbe(t, a, contractProbeRequest{method: c.Method, target: c.Path, body: c.Body, headers: c.Headers})
		if w.Code != http.StatusOK || event.blocked || len(event.violations) != 0 {
			t.Fatalf("legitimate %s refused: %d blocked=%v %s", c.ID, w.Code, event.blocked, contractViolationSummary(event.violations))
		}
		if body := enforcementReceiveUpstream(t, received); body != c.Body {
			t.Fatalf("legitimate %s forwarded %q want %q", c.ID, body, c.Body)
		}
	}
	for _, c := range set.Attacks {
		w, event := contractProbe(t, a, contractProbeRequest{method: c.Method, target: c.Path, body: c.Body, headers: c.Headers})
		if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") {
			t.Fatalf("attack %s not refused: %d blocked=%v %s", c.ID, w.Code, event.blocked, contractViolationSummary(event.violations))
		}
		if !contractHasCaseViolation(event.violations, c) {
			t.Fatalf("attack %s refused without its named violation %s: %s", c.ID, c.ExpectRule, contractViolationSummary(event.violations))
		}
		enforcementAssertNoUpstream(t, received)
	}
}

func TestAPIContractEnforcementScopedVisibility(t *testing.T) {
	t.Parallel()
	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	siteA := contractSite(t, owner, "Enforcement in scope")
	siteB := contractSite(t, owner, "Enforcement out of scope")
	enforcementPut(t, owner, siteA, 0, enforcementSettings(contractEnforcementBlock, contractEnforcementBlock))

	owner.call("POST", "/api/administrators", map[string]any{"username": "scoped", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteA}}, 201)
	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "scoped", adminOperatorPW))
	if record := enforcementRead(t, scoped, siteA); record.SchemaViolations != contractEnforcementBlock {
		t.Fatalf("scoped administrator read wrong settings: %+v", record)
	}
	if data := scoped.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", siteB), nil, 403); !strings.Contains(string(data), "scope") {
		t.Fatalf("scope refusal does not name the scope: %s", data)
	}
	scoped.call("PUT", fmt.Sprintf("/api/sites/%d/api-contract/enforcement", siteB), map[string]any{"revision": 0}, 403)

	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	object := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Enforcement key", "value": "127.0.0.1"}, 200))
	base := map[string]any{"name": "Enforcement key", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}}
	secret := boundaryKey(t, owner, boundaryInput(base, map[string]any{"scopes": []string{"read"}, "application_scope": []int64{siteA}}))
	bc := boundaryKeySession(t, s, secret)
	body := bc.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/sites/%d/api-contract/enforcement", siteA)})
	var record contractEnforcementRecord
	if e := json.Unmarshal([]byte(body), &record); e != nil || record.SchemaViolations != contractEnforcementBlock || record.SiteID != siteA {
		t.Fatalf("scoped key read wrong settings: %s (%v)", body, e)
	}
	if text, isErr := bc.call("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/sites/%d/api-contract/enforcement", siteB)}); !isErr || !strings.Contains(text, "scope") {
		t.Fatalf("scoped key read another application's enforcement: %q", text)
	}
}

func TestAPIContractEnforcementExplanation(t *testing.T) {
	t.Parallel()
	a, owner, site, _ := enforcementFixture(t)
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementBlock))
	uuid := map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}
	explain := func(body map[string]any) requestExplanation {
		t.Helper()
		var explained requestExplanation
		if e := json.Unmarshal(owner.call("POST", "/api/request-explanations", body, 200), &explained); e != nil {
			t.Fatal(e)
		}
		return explained
	}
	blocked := explain(map[string]any{"request": map[string]any{"site_id": site, "host": "contract.test", "method": "GET", "path": "/users?role=superuser", "client_ip": "198.51.100.20", "headers": uuid}})
	if blocked.Decision != "block" || blocked.Layer != "api_contract" || blocked.Status != http.StatusForbidden || !hasExplanationLayer(blocked, "api_contract", "block") {
		t.Fatalf("contract refusal explanation wrong: %+v", blocked)
	}
	allowed := explain(map[string]any{"request": map[string]any{"site_id": site, "host": "contract.test", "method": "GET", "path": "/users?role=admin", "client_ip": "198.51.100.20", "headers": uuid}})
	if allowed.Decision != "allow" || hasExplanationLayer(allowed, "api_contract", "block") {
		t.Fatalf("conforming request explanation wrong: %+v", allowed)
	}
	var recordedID int64
	if e := a.db.QueryRow(t.Context(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host) VALUES(now(),$1,'GET',200,1,'198.51.100.20','contract.test') RETURNING id", site).Scan(&recordedID); e != nil {
		t.Fatal(e)
	}
	recorded := explain(map[string]any{"id": recordedID})
	if !hasExplanationLayer(recorded, "api_contract", "unknown") || !hasExplanationUnknown(recorded, "api_contract") {
		t.Fatalf("recorded request under enforcement did not name the unknown layer: %+v", recorded)
	}
}

func TestContractEnforcementMatching(t *testing.T) {
	t.Parallel()
	settings := contractEnforcementSettings{
		SchemaViolations: contractEnforcementBlock,
		Exceptions: []contractEnforcementException{
			{Method: "GET", Path: "/users", Rules: []string{"required"}, Action: contractEnforcementObserve},
			{Method: "*", Path: "/open", Action: contractEnforcementObserve},
			{Method: "GET", PathPrefix: "/legacy/", Action: contractEnforcementObserve},
			{Method: "GET", Path: "/blocked", Rules: []string{"enum"}, Action: contractEnforcementBlock},
		},
	}
	cases := []struct {
		method, path, rule string
		want               bool
	}{
		{"GET", "/users", "required", false},
		{"GET", "/users", "enum", true},
		{"POST", "/users", "required", true},
		{"GET", "/open", "type", false},
		{"POST", "/open", "type", false},
		{"GET", "/legacy/a/b", "undeclared_endpoint", false},
		{"GET", "/blocked", "enum", true},
		{"GET", "/blocked", "type", true},
	}
	for _, c := range cases {
		if got := settings.violationBlocked(c.method, c.path, c.rule); got != c.want {
			t.Errorf("violationBlocked(%s %s %s) = %v, want %v", c.method, c.path, c.rule, got, c.want)
		}
	}
	observe := contractEnforcementSettings{SchemaViolations: contractEnforcementObserve}
	if observe.violationBlocked("GET", "/blocked", "enum") {
		t.Fatal("observe class blocked without an exception")
	}
	conflict := contractEnforcementSettings{SchemaViolations: contractEnforcementBlock, Exceptions: []contractEnforcementException{
		{Method: "GET", Path: "/users", Action: contractEnforcementBlock},
		{Method: "GET", Path: "/users", Action: contractEnforcementObserve},
	}}
	if conflict.violationBlocked("GET", "/users", "required") {
		t.Fatal("observe exception did not win over a conflicting block exception")
	}
	endpointOnly := contractEnforcementSettings{SchemaViolations: contractEnforcementObserve, UndeclaredEndpoints: contractEnforcementObserve, Exceptions: []contractEnforcementException{
		{Method: "GET", Path: "/users", Rules: []string{"enum"}, Action: contractEnforcementBlock},
	}}
	if !endpointOnly.blocksAnything() || !endpointOnly.violationBlocked("GET", "/users", "enum") || endpointOnly.violationBlocked("GET", "/users", "required") {
		t.Fatal("endpoint-scoped block exception did not enforce only its rule")
	}
}

func TestAPIContractEnforcementSnapshotCacheRoundTrip(t *testing.T) {
	t.Parallel()
	a := &App{cfg: Config{Key: make([]byte, 32), KeyID: "test", DatabaseURL: "test", SnapshotCacheMaxAge: time.Hour}}
	settings := contractEnforcementSettings{
		SchemaViolations:    contractEnforcementBlock,
		UndeclaredEndpoints: contractEnforcementObserve,
		Exceptions:          []contractEnforcementException{{Method: "GET", Path: "/users", Rules: []string{"required"}, Action: contractEnforcementObserve}},
	}
	sealed, e := a.archiveSnapshot(&snapshot{version: 1, contractEnforcement: map[int64]contractEnforcementSettings{7: settings}}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	restored, e := a.decodeSnapshot(sealed, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	got, ok := restored.contractEnforcement[7]
	if !ok || got.SchemaViolations != settings.SchemaViolations || got.UndeclaredEndpoints != settings.UndeclaredEndpoints || !sameContractEnforcementException(got.Exceptions[0], settings.Exceptions[0]) {
		t.Fatalf("cached enforcement settings lost: %+v", restored.contractEnforcement)
	}
	invalid, e := a.archiveSnapshot(&snapshot{version: 1, contractEnforcement: map[int64]contractEnforcementSettings{7: {SchemaViolations: "bogus"}}}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.decodeSnapshot(invalid, time.Now()); e == nil {
		t.Fatal("invalid cached enforcement settings were accepted")
	}
}
