package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A caller limited to some applications writes inside them only, whichever
// way a request names the application it touches: the plain field, a
// repeated field, or another spelling of it, and a stored revision that
// names one. These tests pin that boundary for administrators and for
// agent keys on every write route that names an application in its body or
// restores one, and they keep the in-scope paths working.

// scopeBodyFix is one workspace with a scoped operator, a scoped agent key
// and two applications to write between.
type scopeBodyFix struct {
	a              *App
	owner, limited testAPI
	key            boundaryClient
	siteA, siteB   int64
	siteAHost      string
}

func scopeBodyFixture(t *testing.T) scopeBodyFix {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	s := httptest.NewTLSServer(a.Management())
	t.Cleanup(s.Close)
	client := func() testAPI {
		c := adminClient(t, s)
		c.client.Transport = s.Client().Transport
		return c
	}
	owner := client()
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	site := func(name string) int64 {
		return mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": name, "hostnames": []string{strings.ToLower(name) + ".test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	}
	f := scopeBodyFix{a: a, owner: owner, siteA: site("BoundaryAlpha"), siteB: site("BoundaryBeta")}
	f.siteAHost = "boundaryalpha.test"
	owner.call("POST", "/api/administrators", map[string]any{"username": "boundary-limited", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{f.siteA}}, 201)
	f.limited = client()
	f.limited.csrf = adminScopeCSRF(t, adminLogin(t, f.limited, "boundary-limited", adminOperatorPW))
	peer := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Boundary peer", "value": "127.0.0.1"}, 200))
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, owner, map[string]any{"name": "Boundary key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": []string{"read", "evidence", "draft", "enforce", "configuration"}, "application_scope": []int64{f.siteA}})
	f.key = boundaryKeySession(t, s, secret)
	return f
}

// scopeBodyCall sends one raw JSON body, for requests that repeat or
// respell a field name and cannot be built with a Go map, and returns the
// status code with the response body.
func scopeBodyCall(t *testing.T, c testAPI, method, path, body string) (int, string) {
	t.Helper()
	r, e := http.NewRequestWithContext(context.Background(), method, c.base+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Requested-With", "aegis-waf")
	r.Header.Set("X-CSRF-Token", c.csrf)
	r.Header.Set("Origin", c.base)
	w, e := c.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Body.Close()
	data, e := io.ReadAll(w.Body)
	if e != nil {
		t.Fatal(e)
	}
	return w.StatusCode, string(data)
}

// scopeBodyRuleSite reads the application a rule belongs to.
func scopeBodyRuleSite(t *testing.T, a *App, id int64) int64 {
	t.Helper()
	var site int64
	if e := a.db.QueryRow(context.Background(), "SELECT site_id FROM rules WHERE id=$1", id).Scan(&site); e != nil {
		t.Fatal(e)
	}
	return site
}

// scopeBodyRuleJSON renders one rule body with the scope object spelled as
// given.
func scopeBodyRuleJSON(scope string) string {
	return `{"schema_version":1,"name":"Boundary probe",` + scope + `,"all":[{"field":"path","key":"","op":"equals","value":"/boundary"}],"action":"observe","ttl_seconds":600}`
}

func TestScopedAdministratorWriteAuthorizesEveryBodyApplication(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	A, B := f.siteA, f.siteB

	// A rule creation naming the other application is refused, however
	// the application field is spelled or repeated.
	for name, scope := range map[string]string{
		"plain":           fmt.Sprintf(`"scope":{"site_id":%d}`, B),
		"repeated key":    fmt.Sprintf(`"scope":{"site_id":%d},"Scope":{"site_id":%d}`, A, B),
		"respelled key":   fmt.Sprintf(`"scope":{"site_id":%d},"ſcope":{"site_id":%d}`, A, B),
		"repeated field":  fmt.Sprintf(`"scope":{"site_id":%d,"SITE_ID":%d}`, A, B),
		"respelled field": fmt.Sprintf(`"scope":{"site_id":%d,"ſite_id":%d}`, A, B),
	} {
		code, body := scopeBodyCall(t, f.limited, "POST", "/api/rules", scopeBodyRuleJSON(scope))
		if code != 403 {
			t.Fatalf("%s: rule creation got %d, want 403: %s", name, code, body)
		}
	}
	// The own application keeps working, including repeated spellings.
	if code, body := scopeBodyCall(t, f.limited, "POST", "/api/rules", scopeBodyRuleJSON(fmt.Sprintf(`"scope":{"site_id":%d,"SITE_ID":%d}`, A, A))); code != 200 {
		t.Fatalf("in-scope rule creation got %d, want 200: %s", code, body)
	}

	// A feed creation naming the other application is refused the same
	// way; the own application keeps working.
	for name, keys := range map[string]string{
		"plain":           fmt.Sprintf(`"site_id":%d`, B),
		"repeated field":  fmt.Sprintf(`"site_id":%d,"SITE_ID":%d`, A, B),
		"respelled field": fmt.Sprintf(`"site_id":%d,"ſite_id":%d`, A, B),
	} {
		code, body := scopeBodyCall(t, f.limited, "POST", "/api/rule-feeds", `{"name":"`+name+`","url":"https://example.com/`+strings.ReplaceAll(name, " ", "")+`.json",`+keys+`}`)
		if code != 403 {
			t.Fatalf("%s: feed creation got %d, want 403: %s", name, code, body)
		}
	}
	f.limited.call("POST", "/api/rule-feeds", map[string]any{"name": "Boundary own", "url": "https://example.com/boundary-own.json", "site_id": A}, 201)

	// A rule update naming the other application is refused, however the
	// field is spelled, and the rule stays on the own application.
	ownRule := probeRule("path", "", "equals", "/boundary")
	ownRule.Scope.SiteID = A
	own := mustID(t, f.limited.call("POST", "/api/rules", ownRule, 200))
	if code, body := scopeBodyCall(t, f.limited, "PUT", fmt.Sprintf("/api/rules/%d", own), scopeBodyRuleJSON(fmt.Sprintf(`"scope":{"site_id":%d,"ſite_id":%d}`, A, B))); code != 403 {
		t.Fatalf("rule update got %d, want 403: %s", code, body)
	}
	if site := scopeBodyRuleSite(t, f.a, own); site != A {
		t.Fatalf("rule moved to application %d after a refused update", site)
	}
	// An in-scope move between spellings of the own application works.
	if code, body := scopeBodyCall(t, f.limited, "PUT", fmt.Sprintf("/api/rules/%d", own), scopeBodyRuleJSON(fmt.Sprintf(`"scope":{"site_id":%d,"SITE_ID":%d}`, A, A))); code != 200 {
		t.Fatalf("in-scope rule update got %d, want 200: %s", code, body)
	}

	// A rollback that restores a revision naming the other application is
	// refused; one that stays inside the scope keeps working.
	other := probeRule("path", "", "equals", "/boundary")
	other.Scope.SiteID = B
	moved := mustID(t, f.owner.call("POST", "/api/rules", other, 200))
	other.Scope.SiteID = A
	f.owner.call("PUT", fmt.Sprintf("/api/rules/%d", moved), other, 200)
	f.limited.call("POST", fmt.Sprintf("/api/rules/%d/rollback", moved), map[string]any{}, 403)
	if site := scopeBodyRuleSite(t, f.a, moved); site != A {
		t.Fatalf("rule rolled back to application %d after a refused rollback", site)
	}
	f.limited.call("POST", fmt.Sprintf("/api/rules/%d/rollback", own), map[string]any{}, 200)
}

func TestScopedAdministratorPolicyWriteAuthorizesBodyApplications(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	A, B := f.siteA, f.siteB

	// A policy creation naming the other application is refused, including
	// through a repeated spelling of the assignment field.
	blocked := adminTestPolicy("Boundary blocked")
	blocked.Applications = []policyAssignment{{SiteID: B}}
	f.limited.call("POST", "/api/policies", blocked, 403)
	body := fmt.Sprintf(`{"spec":{"name":"Boundary respelled","mode":"observe","requests_per_second":20,"burst":60,"site_requests_per_second":1000,"site_burst":2000,"groups":[]},"applications":[{"site_id":%d}],"Applications":[{"site_id":%d}]}`, A, B)
	if code, body := scopeBodyCall(t, f.limited, "POST", "/api/policies", body); code != 403 {
		t.Fatalf("respelled policy creation got %d, want 403: %s", code, body)
	}

	// An in-scope policy keeps working, and an update that replaces its
	// assignments with the other application is refused.
	created := adminTestPolicy("Boundary own")
	created.Applications = []policyAssignment{{SiteID: A}}
	id := mustID(t, f.limited.call("POST", "/api/policies", created, 200))
	var revision int64
	if e := f.a.db.QueryRow(context.Background(), "SELECT revision FROM policies WHERE id=$1", id).Scan(&revision); e != nil {
		t.Fatal(e)
	}
	reassigned := created
	reassigned.Applications = []policyAssignment{{SiteID: B}}
	reassigned.Revision = revision
	f.limited.call("PUT", fmt.Sprintf("/api/policies/%d", id), reassigned, 403)
	kept := created
	kept.Revision = revision
	f.limited.call("PUT", fmt.Sprintf("/api/policies/%d", id), kept, 200)
}

func TestScopedAgentKeyWriteAuthorizesEveryBodyApplication(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	A, B := f.siteA, f.siteB
	spec := func(scope map[string]any) map[string]any {
		return map[string]any{"schema_version": 1, "name": "Boundary probe", "scope": scope, "all": []any{map[string]any{"field": "path", "key": "", "op": "equals", "value": "/boundary"}}, "action": "observe", "ttl_seconds": 600}
	}

	// A rule creation naming the other application is refused, however the
	// application field is spelled or repeated; the own application works.
	// (Through the tool's object arguments the repeated field keeps the
	// Go map's key order, so the respelled long-s form is the one that
	// lands last.)
	f.key.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/rules", "input": spec(map[string]any{"site_id": A, "ſite_id": B})}, "application scope")
	f.key.mustCall("management_operation", map[string]any{"method": "POST", "path": "/api/rules", "input": spec(map[string]any{"site_id": A, "SITE_ID": A})})

	// A feed creation naming the other application is refused the same
	// way, and the own application works.
	f.key.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/rule-feeds", "input": map[string]any{"name": "Boundary key feed", "url": "https://example.com/boundary-key.json", "site_id": A, "ſite_id": B}}, "application scope")
	f.key.mustCall("management_operation", map[string]any{"method": "POST", "path": "/api/rule-feeds", "input": map[string]any{"name": "Boundary key own", "url": "https://example.com/boundary-key-own.json", "site_id": A}})

	// A rule update naming the other application is refused before any
	// receipt can authorize it, and the rule stays on the own application.
	inScope := probeRule("path", "", "equals", "/boundary")
	inScope.Scope.SiteID = A
	own := mustID(t, f.owner.call("POST", "/api/rules", inScope, 200))
	update := map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/rules/%d", own), "input": spec(map[string]any{"site_id": B})}
	f.key.mustRefuse("simulate_rule_impact", boundaryInput(update, map[string]any{"test_payloads": []any{map[string]any{"host": f.siteAHost, "path": "/quiet", "expected": "allow"}}}), "application scope")
	if site := scopeBodyRuleSite(t, f.a, own); site != A {
		t.Fatalf("rule moved to application %d after a refused key update", site)
	}

	// A rollback that restores a revision naming the other application is
	// refused before any receipt can authorize it.
	other := probeRule("path", "", "equals", "/boundary")
	other.Scope.SiteID = B
	moved := mustID(t, f.owner.call("POST", "/api/rules", other, 200))
	other.Scope.SiteID = A
	f.owner.call("PUT", fmt.Sprintf("/api/rules/%d", moved), other, 200)
	rollback := map[string]any{"method": "POST", "path": fmt.Sprintf("/api/rules/%d/rollback", moved), "input": map[string]any{}}
	f.key.mustRefuse("simulate_rule_impact", boundaryInput(rollback, map[string]any{"test_payloads": []any{map[string]any{"host": f.siteAHost, "path": "/quiet", "expected": "allow"}}}), "application scope")
}

func TestSimulationStaysInsideKeyApplications(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	A, B := f.siteA, f.siteB
	ctx := context.Background()

	// Recent traffic on both applications.
	for range 2 {
		if _, e := f.a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) VALUES(now(),$1,'GET',200,1,'198.51.100.1',false)", A); e != nil {
			t.Fatal(e)
		}
	}
	for range 3 {
		if _, e := f.a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) VALUES(now(),$1,'GET',200,1,'198.51.100.2',false)", B); e != nil {
			t.Fatal(e)
		}
	}
	// A stacked client scope on the other application, so the report has
	// an entry that must stay out of a scoped key's summary.
	for _, name := range []string{"Boundary stacked one", "Boundary stacked two"} {
		stacked := adminTestPolicy(name)
		stacked.Applications = []policyAssignment{{SiteID: B}}
		f.owner.call("POST", "/api/policies", stacked, 200)
	}

	rule := probeRule("path", "", "equals", "/boundary")
	rule.Scope.SiteID = A
	id := mustID(t, f.owner.call("POST", "/api/rules", rule, 200))
	simPeer := mustID(t, f.owner.call("POST", "/api/address-objects", map[string]string{"name": "Boundary simulator peer", "value": "127.0.0.1"}, 200))
	var key struct {
		ID int64 `json:"id"`
	}
	if e := json.Unmarshal(f.owner.call("POST", "/api/agent-keys", map[string]any{"name": "Boundary simulator", "allowed_addresses": addressSelection{ObjectIDs: []int64{simPeer}}, "scopes": []string{"read", "enforce"}, "application_scope": []int64{A}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	principal := agentPrincipal{ID: key.ID, Scopes: []string{"read", "enforce"}, ApplicationScope: []int64{A}}
	mux := http.NewServeMux()
	ruleAPI(f.a, mux)
	policyAPI(f.a, mux)
	dashboardAPI(f.a, mux)
	addressAPI(f.a, mux)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	input, e := json.Marshal(rule)
	if e != nil {
		t.Fatal(e)
	}
	summary, e := f.a.simulateRuleImpact(ctx, principal, mux, simulationInput{Method: "PUT", Path: fmt.Sprintf("/api/rules/%d", id), Input: input, TestPayloads: []simulationPayload{{Host: f.siteAHost, Path: "/quiet"}, {Host: "boundarybeta.test", Path: "/quiet"}}})
	if e != nil {
		t.Fatal(e)
	}
	// The counts rest on the key's own applications only.
	if summary.Sampled != 2 {
		t.Fatalf("sampled_requests = %d, want 2", summary.Sampled)
	}
	// A test payload naming another application's host is not evaluated.
	if len(summary.Harness) != 2 || summary.Harness[0].Evaluable != true || summary.Harness[1].Evaluable != false {
		t.Fatalf("harness = %+v, want the own host evaluable and the other host not", summary.Harness)
	}
	// The composed-scope report names the key's own applications only.
	for _, composed := range summary.ComposedScopes {
		if composed.Site == B {
			t.Fatalf("composed scope reported application %d, want only %d", B, A)
		}
	}
}
