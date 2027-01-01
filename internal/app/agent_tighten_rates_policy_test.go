package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A tighten-only key may lower the client, application and endpoint rate
// budgets and turn flood protection on through the ordinary policy save and
// named edit paths, while a raised budget, a removed or raised endpoint
// override, a disabled flood control and a near-zero budget stay refused
// (issue #1177).
func TestAgentTightenPolicyRateLimitsAndFlood(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	create := policyInput{Spec: policySpecInput{
		Name: "Rate tighten target", Mode: "block", FloodEnabled: false,
		RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		EndpointRates: []endpointRateRuleInput{{PathPattern: "/login", Match: "prefix", RequestsPerSecond: 10, Burst: 20, Scope: "per-client"}},
		Groups:        []policyGroupInput{},
	}, Applications: []policyAssignment{{SiteID: f.site, SourceCIDRs: []string{}}}}
	id := mustID(t, f.owner.call("POST", "/api/policies", create, 200))

	// An unchanged save is accepted.
	if text, refused := f.keySave(t, id, echoSave(f.policyViewOf(t, id))); refused {
		t.Fatalf("unchanged save refused: %.300s", text)
	}

	// Named flood-limit edits pass through the same classifier: lowering is
	// accepted, raising and a near-zero value are refused.
	runKeyEdit := func(edit map[string]any) (string, bool) {
		t.Helper()
		path := fmt.Sprintf("/api/policies/%d/edits", id)
		body := map[string]any{"revision": f.policyViewOf(t, id).Revision, "edit": edit}
		text, isErr := f.key.call("simulate_rule_impact", map[string]any{
			"method": "POST", "path": path, "input": body,
			"test_payloads": []any{map[string]any{"host": "tighten-policy.test", "path": "/x", "expected": "allow"}},
		})
		if isErr {
			return text, true
		}
		var summary simulationSummary
		if e := json.Unmarshal([]byte(text), &summary); e != nil || summary.ID == "" {
			t.Fatalf("simulation receipt: %v %s", e, text)
		}
		return f.key.call("management_operation", map[string]any{"method": "POST", "path": path, "input": body, "simulation_id": summary.ID})
	}
	if text, refused := runKeyEdit(map[string]any{"kind": "set_flood_limits", "requests_per_second": 10}); refused {
		t.Fatalf("lowering client rate named edit refused: %.300s", text)
	}
	if got := f.specString(t, id, "requests_per_second"); got != "10" {
		t.Fatalf("stored client rate = %q, want 10", got)
	}
	if text, refused := runKeyEdit(map[string]any{"kind": "set_flood_limits", "requests_per_second": 11}); !refused || !strings.Contains(text, "cannot raise the client rate limit") {
		t.Fatalf("raising client rate named edit: refused=%v %.300s", refused, text)
	}
	if text, refused := runKeyEdit(map[string]any{"kind": "set_flood_limits", "requests_per_second": 4}); !refused || !strings.Contains(text, "below 5") {
		t.Fatalf("near-zero client rate named edit: refused=%v %.300s", refused, text)
	}

	// A full save may lower every budget to its floor, turn flood protection
	// on and lower the endpoint override.
	tighten := echoSave(f.policyViewOf(t, id))
	tighten.Spec.FloodEnabled = true
	tighten.Spec.RequestsPerSecond, tighten.Spec.Burst = tightenFloorClientRate, tightenFloorClientBurst
	tighten.Spec.SiteRequestsPerSecond, tighten.Spec.SiteBurst = tightenFloorSiteRate, tightenFloorSiteBurst
	tighten.Spec.EndpointRates[0].RequestsPerSecond, tighten.Spec.EndpointRates[0].Burst = 1, 1
	if text, refused := f.keySave(t, id, tighten); refused {
		t.Fatalf("tightening save refused: %.300s", text)
	}
	for path, want := range map[string]string{
		"flood_enabled": "true", "requests_per_second": "5", "burst": "10",
		"site_requests_per_second": "50", "site_burst": "100",
		"endpoint_rates,0,requests_per_second": "1", "endpoint_rates,0,burst": "1",
	} {
		if got := f.specString(t, id, path); got != want {
			t.Fatalf("stored %s = %q, want %q", path, got, want)
		}
	}

	// An appended path-scoped override (the login-page style) is accepted.
	appended := echoSave(f.policyViewOf(t, id))
	appended.Spec.EndpointRates = append(appended.Spec.EndpointRates, endpointRateRule{PathPattern: "/admin", Match: "prefix", RequestsPerSecond: 1, Burst: 1, Scope: "per-client"})
	if text, refused := f.keySave(t, id, appended); refused {
		t.Fatalf("appended endpoint override refused: %.300s", text)
	}
	if got := f.specString(t, id, "endpoint_rates,1,path_pattern"); got != "/admin" {
		t.Fatalf("appended endpoint pattern = %q", got)
	}

	refuse := func(name string, mutate func(*policySpec), want string) {
		t.Helper()
		input := echoSave(f.policyViewOf(t, id))
		mutate(&input.Spec)
		if text, refused := f.keySave(t, id, input); !refused || !strings.Contains(text, want) {
			t.Fatalf("%s: refused=%v want %q got %.300s", name, refused, want, text)
		}
	}
	refuse("raised client rate", func(s *policySpec) { s.RequestsPerSecond = 6 }, "cannot raise the client rate limit")
	refuse("raised client burst", func(s *policySpec) { s.Burst = 11 }, "cannot raise the client burst allowance")
	refuse("raised application rate", func(s *policySpec) { s.SiteRequestsPerSecond = 51 }, "cannot raise the application rate limit")
	refuse("disabled flood protection", func(s *policySpec) { s.FloodEnabled = false }, "cannot disable flood protection")
	refuse("removed endpoint override", func(s *policySpec) { s.EndpointRates = s.EndpointRates[:1] }, "cannot remove endpoint rate overrides")
	refuse("raised endpoint budget", func(s *policySpec) { s.EndpointRates[0].RequestsPerSecond, s.EndpointRates[0].Burst = 2, 2 }, "cannot raise the endpoint rate override")
	refuse("reordered endpoint overrides", func(s *policySpec) {
		s.EndpointRates[0], s.EndpointRates[1] = s.EndpointRates[1], s.EndpointRates[0]
	}, "cannot remove or reorder")
	refuse("near-zero application rate", func(s *policySpec) { s.SiteRequestsPerSecond = 49 }, "below 50")
	refuse("near-zero root override", func(s *policySpec) {
		s.EndpointRates = append(s.EndpointRates, endpointRateRule{PathPattern: "/", Match: "prefix", RequestsPerSecond: 1, Burst: 1, Scope: "per-client"})
	}, "below 5")

	// The refused saves left the stored policy untouched.
	if got := f.specString(t, id, "requests_per_second"); got != "5" {
		t.Fatalf("refused save changed client rate to %q", got)
	}
}
