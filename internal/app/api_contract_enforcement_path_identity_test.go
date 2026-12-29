package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Enforcement request-path identity tests (#593 stage 2): a blocking
// application only enforces on the endpoint identity a normalizing upstream
// routes, and an observe-only application keeps its recorded identity.

func TestContractRequestPathCanonical(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path      string
		canonical bool
	}{
		{"/", true},
		{"/users", true},
		{"/users/", true},
		{"/users/42", true},
		{"/users/a.b", true},
		{"//users", false},
		{"/./users", false},
		{"/users/./42", false},
		{"/users/../users", false},
		{"/users//42", false},
		{"/users/.", false},
		{"/users/..", false},
		{"", false},
	}
	for _, c := range cases {
		if got := contractPathCanonical(c.path); got != c.canonical {
			t.Errorf("contractPathCanonical(%q) = %v, want %v", c.path, got, c.canonical)
		}
	}
}

func contractPathUpstreamFixture(t *testing.T) (*App, testAPI, int64, chan string) {
	t.Helper()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	received := make(chan string, 32)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.URL.RequestURI()
		w.WriteHeader(200)
		if _, e := io.WriteString(w, "upstream-ok"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0,
		"name": "Contract path identity app", "hostnames": []string{"contract.test"},
		"upstream": up.URL, "enabled": true, "redirect_https": false, "traffic_profile": "api",
	}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	return a, owner, site, received
}

func TestAPIContractEnforcementRequestPathIdentity(t *testing.T) {
	t.Parallel()
	a, owner, site, received := contractPathUpstreamFixture(t)
	contractImport(t, owner, site, contractSpecDocument(t))
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	uuid := map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}

	// A blocking application refuses non-canonical path spellings whether they
	// would reach a declared endpoint or an undeclared one, and the upstream
	// never receives them.
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementObserve))
	for _, target := range []string{"/./users?role=superuser", "//users?role=superuser", "/users/../users?role=superuser", "/users/./42", "/users/../internal/keys"} {
		w, event := contractProbe(t, a, contractProbeRequest{method: "GET", target: target, headers: uuid})
		if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") || !containsSignal(event.signals, "api_contract_anomaly") {
			t.Fatalf("non-canonical %q not blocked: %d blocked=%v signals=%v %s", target, w.Code, event.blocked, event.signals, contractViolationSummary(event.violations))
		}
		if !contractFindViolation(event.violations, "anomaly", "path") {
			t.Fatalf("non-canonical %q missing path anomaly: %s", target, contractViolationSummary(event.violations))
		}
		enforcementAssertNoUpstream(t, received)
	}
	w, event := contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=admin&limit=25", headers: uuid})
	if w.Code != http.StatusOK || event.blocked || len(event.violations) != 0 {
		t.Fatalf("canonical conforming request refused: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	if uri := enforcementReceiveUpstream(t, received); uri != "/users?role=admin&limit=25" {
		t.Fatalf("canonical request forwarded %q", uri)
	}

	// A per-endpoint block exception still enforces its rule on the canonical
	// path and the non-canonical spellings of it block fail-closed.
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementObserve, contractEnforcementObserve,
		contractEnforcementException{Method: "GET", Path: "/users", Rules: []string{"enum"}, Action: contractEnforcementBlock}))
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users?role=superuser", headers: uuid})
	if w.Code != http.StatusForbidden || !event.blocked || !contractFindViolation(event.violations, "enum", "query.role") || contractFindViolation(event.violations, "anomaly", "path") {
		t.Fatalf("canonical endpoint block wrong: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)
	for _, target := range []string{"/./users?role=superuser", "/users/../users?role=superuser", "//users?role=superuser", "/users/."} {
		w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: target, headers: uuid})
		if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "api_contract_blocked") || !contractFindViolation(event.violations, "anomaly", "path") {
			t.Fatalf("non-canonical %q bypassed endpoint block: %d blocked=%v %s", target, w.Code, event.blocked, contractViolationSummary(event.violations))
		}
		enforcementAssertNoUpstream(t, received)
	}

	// A prefix exemption observes canonical traffic under its prefix but does
	// not cover a non-canonical spelling of another endpoint.
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementBlock,
		contractEnforcementException{Method: "GET", PathPrefix: "/users/", Action: contractEnforcementObserve}))
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users/../internal/keys"})
	if w.Code != http.StatusForbidden || !event.blocked || !contractFindViolation(event.violations, "anomaly", "path") {
		t.Fatalf("non-canonical path under exempt prefix not blocked: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	enforcementAssertNoUpstream(t, received)
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/users/42"})
	if w.Code != http.StatusOK || event.blocked || !contractFindViolation(event.violations, "required", "header.X-Request-ID") {
		t.Fatalf("canonical prefix exemption stopped working: %d blocked=%v %s", w.Code, event.blocked, contractViolationSummary(event.violations))
	}
	if uri := enforcementReceiveUpstream(t, received); uri != "/users/42" {
		t.Fatalf("exempt canonical request forwarded %q", uri)
	}

	// An observe-only application keeps its stage-1 recorded identity and
	// forwards the request unchanged.
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementObserve, contractEnforcementObserve))
	w, event = contractProbe(t, a, contractProbeRequest{method: "GET", target: "/./users?role=superuser", headers: uuid})
	if w.Code != http.StatusOK || event.blocked || containsSignal(event.signals, "api_contract_blocked") || containsSignal(event.signals, "api_contract_anomaly") {
		t.Fatalf("observe-only application changed: %d blocked=%v signals=%v", w.Code, event.blocked, event.signals)
	}
	if !contractFindViolation(event.violations, "undeclared_endpoint", "") || event.contractPath != "/./users" {
		t.Fatalf("observe-only identity changed: path=%q %s", event.contractPath, contractViolationSummary(event.violations))
	}
	if uri := enforcementReceiveUpstream(t, received); uri != "/./users?role=superuser" {
		t.Fatalf("observe-only request forwarded %q", uri)
	}
}

func TestAPIContractEnforcementRequestPathIdentityExplanation(t *testing.T) {
	t.Parallel()
	a, owner, site, _ := enforcementFixture(t)
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementBlock, contractEnforcementObserve))
	var explained requestExplanation
	if e := json.Unmarshal(owner.call("POST", "/api/request-explanations", map[string]any{
		"request": map[string]any{"site_id": site, "host": "contract.test", "method": "GET", "path": "/./users?role=superuser", "client_ip": "198.51.100.20", "headers": map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}},
	}, 200), &explained); e != nil {
		t.Fatal(e)
	}
	if explained.Decision != "block" || explained.Layer != "api_contract" || explained.Status != http.StatusForbidden || !hasExplanationLayer(explained, "api_contract", "block") {
		t.Fatalf("contract path refusal explanation wrong: %+v", explained)
	}
	enforcementSave(t, a, owner, site, enforcementSettings(contractEnforcementObserve, contractEnforcementObserve))
	if e := json.Unmarshal(owner.call("POST", "/api/request-explanations", map[string]any{
		"request": map[string]any{"site_id": site, "host": "contract.test", "method": "GET", "path": "/./users?role=superuser", "client_ip": "198.51.100.20", "headers": map[string]string{"X-Request-ID": "123e4567-e89b-12d3-a456-426614174000"}},
	}, 200), &explained); e != nil {
		t.Fatal(e)
	}
	if explained.Decision != "allow" || hasExplanationLayer(explained, "api_contract", "block") {
		t.Fatalf("observe-only path explanation wrong: %+v", explained)
	}
}
