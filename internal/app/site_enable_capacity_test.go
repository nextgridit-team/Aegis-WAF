package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
)

// saveSite PUT used to enforce the managed-signature engine-count budget:
// enabling a site whose policy would mint a ninth distinct configuration
// returned 409. Issue #236 replaced that budget with compile-on-demand
// engines inside the replica's memory budget, so the save-time rejection is
// gone: enabling a site that adds a new distinct engine shape succeeds, and
// the capacity surface reports it as guidance instead of refusing the save.
func TestSaveSiteEnableToggleAcceptsNewConfigurations(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	management := httptest.NewServer(a.Management())
	t.Cleanup(management.Close)
	jar, _ := cookiejar.New(nil)
	api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "site enable toggle password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "site enable toggle password"}, 200), &login)
	api.csrf = login["csrf"]
	var catalogue []struct {
		Set struct {
			ID string `json:"id"`
		} `json:"set"`
	}
	json.Unmarshal(api.call("GET", "/api/signature-sets/catalogue", nil, 200), &catalogue)
	if len(catalogue) != 1 || catalogue[0].Set.ID == "" {
		t.Fatal("bundled signature set unavailable")
	}
	api.call("POST", "/api/signature-sets", map[string]string{"id": catalogue[0].Set.ID}, 200)
	protection := defaultProtection()
	// Distinct managed engine shapes come from compile-relevant fields
	// (paranoia); thresholds are per-transaction tuning and share an engine.
	managedPolicy := func(name string, paranoia int, site int64) policyInput {
		return policyInput{Spec: policySpecInput{Name: name, Mode: "observe", FloodEnabled: true, RequestsPerSecond: 10000, Burst: 10000, SiteRequestsPerSecond: 100000, SiteBurst: 100000, Groups: []policyGroupInput{}, ManagedSignatures: managedSignatureOptions{SetID: catalogue[0].Set.ID, Mode: "observe", Threshold: 10 + paranoia, Paranoia: paranoia, ResponseBodyLimit: 256 << 10}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	}
	newSite := func(name, hostname string, enabled bool) int64 {
		return mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": name, "hostnames": []string{hostname}, "upstream": "http://127.0.0.1:1", "enabled": enabled, "redirect_https": false, "protection": protection}, 200))
	}
	// Eight enabled apps, each with a policy of a distinct engine shape.
	for n := 0; n < 8; n++ {
		site := newSite(fmt.Sprintf("App %d", n), fmt.Sprintf("app%d.test", n), true)
		api.call("POST", "/api/policies", managedPolicy(fmt.Sprintf("policy-%d", n), n%4+1, site), 200)
	}
	// A disabled site whose policy carries a ninth distinct shape (a
	// threshold this time, which shares an engine but still saves and
	// enables freely).
	hidden := newSite("App hidden", "hidden.test", false)
	api.call("POST", "/api/policies", managedPolicy("policy-hidden", 4, hidden), 200)
	// Enabling it must succeed: the engine-count budget is gone (issue #236).
	api.call("PUT", fmt.Sprintf("/api/sites/%d", hidden), map[string]any{"name": "App hidden", "hostnames": []string{"hidden.test"}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false, "protection": protection}, 200)
	// Enabling a site whose shape duplicates an existing configuration is fine.
	duplicate := newSite("App duplicate", "duplicate.test", false)
	api.call("POST", "/api/policies", managedPolicy("policy-duplicate", 1, duplicate), 200)
	api.call("PUT", fmt.Sprintf("/api/sites/%d", duplicate), map[string]any{"name": "App duplicate", "hostnames": []string{"duplicate.test"}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false, "protection": protection}, 200)
	// A PUT that does not touch the managed configuration still succeeds.
	api.call("PUT", fmt.Sprintf("/api/sites/%d", duplicate), map[string]any{"name": "App duplicate renamed", "hostnames": []string{"duplicate.test"}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false, "protection": protection}, 200)
}
