package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
)

// A simulation compiles its candidate engine in the simulation harness only:
// the gateway's live engine cache must stay untouched, so a candidate can
// never replace, evict or be used as a live engine.
func TestSimulationDoesNotFillGatewayEngineCache(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "simulation cache isolation password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "simulation cache isolation password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	api.call("POST", "/api/signature-sets", map[string]string{"id": set.ID}, 200)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	t.Cleanup(upstream.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "Cache isolation app", "hostnames": []string{"cache-isolation.test"},
		"upstream": upstream.URL, "enabled": true, "redirect_https": false, "protection": defaultProtection(),
	}, 200))
	input := policyInput{Spec: policySpecInput{
		Name: "Cache isolation policy", Mode: "block", FloodEnabled: true,
		RequestsPerSecond: 1000, Burst: 1000, SiteRequestsPerSecond: 10000, SiteBurst: 10000,
		Groups: []policyGroupInput{},
		ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1,
			Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{}},
	}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}, Priority: 10000}}}
	policy := mustID(t, api.call("POST", "/api/policies", input, 200))
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Simulation cache peer", "value": "127.0.0.1"}, 200))
	var key struct {
		ID int64 `json:"id"`
	}
	if e = json.Unmarshal(api.call("POST", "/api/agent-keys", map[string]any{
		"name": "Simulation cache key", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}},
		"scopes": []string{"read", "enforce", "configuration"},
	}, 201), &key); e != nil {
		t.Fatal(e)
	}
	if e = a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	var views []policyView
	if e = json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &views); e != nil {
		t.Fatal(e)
	}
	var view policyView
	for _, candidate := range views {
		if candidate.ID == policy {
			view = candidate
		}
	}
	if view.ID == 0 {
		t.Fatal("created policy not listed")
	}
	body, e := json.Marshal(policySaveInput{Spec: view.Spec, Applications: view.Applications, Revision: view.Revision})
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	ruleAPI(a, mux)
	dashboardAPI(a, mux)
	policyAPI(a, mux)
	addressAPI(a, mux)
	principal := agentPrincipal{ID: key.ID, Scopes: []string{"read", "enforce", "configuration"}}
	before := a.engines.stats()
	summary, e := a.simulateRuleImpact(context.Background(), principal, mux, simulationInput{
		Method: "PUT", Path: fmt.Sprintf("/api/policies/%d", policy), Input: body,
		TestPayloads: []simulationPayload{{Host: "cache-isolation.test", Path: "/", Expected: "allow"}},
	})
	if e != nil {
		t.Fatal(e)
	}
	if !summary.Eligible || summary.ID == "" {
		t.Fatalf("simulation did not evaluate the candidate: %+v", summary)
	}
	after := a.engines.stats()
	if after.Compiles != before.Compiles || after.Engines != before.Engines || after.Bytes != before.Bytes {
		t.Fatalf("simulation changed the live engine cache: before=%+v after=%+v", before, after)
	}
}
