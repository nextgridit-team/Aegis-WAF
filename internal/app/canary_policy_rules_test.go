package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// The policy-rules dimension of the canary shadow (#356) compiles the pending
// revision's rules the way a binding compiles the active policy's: an
// unchanged rule must record no sample, whether it carries a deception action
// or a technology-scoped community guard an application's own labels enforce.

// canaryResponse sends one benign request through a replica and reports the
// status and body.
func canaryResponse(replica *App, path string) (int, string) {
	response := httptest.NewRecorder()
	replica.Public(response, canaryBenignRequest(path))
	return response.Code, response.Body.String()
}

// canaryPolicyRuleRecords drains the canary recorder's buffer and returns the
// policy-rules samples the request path offered. It is read before the
// recorder's drain goroutine starts, so the result is exactly what was
// recorded.
func canaryPolicyRuleRecords(a *App) []canaryRecord {
	records := []canaryRecord{}
	for {
		select {
		case record := <-a.canaryRecorder.ch:
			if record.dimension == canaryDimensionPolicyRules {
				records = append(records, record)
			}
		default:
			return records
		}
	}
}

// canaryDecoyPolicySpec saves the fixture policy with one decoy rule matching
// /search and the decoy settings that execute it, returning the saved spec.
func canaryDecoyPolicySpec(t *testing.T, api testAPI, site int64, input map[string]any) map[string]any {
	t.Helper()
	rule := probeRule("path", "", "equals", "/search")
	rule.Name = "Canary deception guard"
	rule.Scope.SiteID = site
	rule.Action = "decoy"
	rule.TTLSeconds = 600
	ruleID := mustID(t, api.call("POST", "/api/rules", rule, 200))
	fixture, ok := input["spec"].(map[string]any)
	if !ok {
		t.Fatal("fixture spec malformed")
	}
	spec := map[string]any{}
	for k, v := range fixture {
		spec[k] = v
	}
	spec["groups"] = []any{map[string]any{"name": "Deception guard", "rule_ids": []int64{ruleID}}}
	spec["deception_actions"] = map[string]any{"decoy_bytes": 512}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", input["policy_id"]), map[string]any{"spec": spec, "revision": input["revision"], "applications": input["applications"]}, 200)
	return spec
}

// TestCanaryPolicyRulesUnchangedDeceptionRecordsNoSample proves an unchanged
// deception rule records no policy-rules sample: the active binding keeps a
// decoy rule as a decoy (it answers the client, it does not block), so the
// shadow compiling the same rule must reach the same decision.
func TestCanaryPolicyRulesUnchangedDeceptionRecordsNoSample(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	input["policy_id"] = policyID
	spec := canaryDecoyPolicySpec(t, api, site, input)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body := canaryResponse(a, "/search?q=weather"); code != http.StatusOK || !strings.Contains(body, "served from cache") {
		t.Fatalf("baseline: the decoy rule must answer /search with a decoy response: status=%d body=%q", code, body)
	}
	body := map[string]any{"spec": spec, "revision": json.Number("2"), "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 3; i++ {
		if code, _ := canaryResponse(a, "/search?q=weather"); code != http.StatusOK {
			t.Fatalf("canary changed the active deception decision: status=%d", code)
		}
	}
	if records := canaryPolicyRuleRecords(a); len(records) != 0 {
		t.Fatalf("an unchanged decoy rule recorded policy-rules samples: %+v", records)
	}
}

// TestCanaryPolicyRulesPredictsDecoyPromotion proves the comparison still
// records a real difference involving a deception action and predicts
// promotion: blocking the route now and decoying it in the pending revision
// records would_allow_more, and the promoted revision answers with the decoy.
func TestCanaryPolicyRulesPredictsDecoyPromotion(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	input["policy_id"] = policyID
	spec, guardID := canaryPolicyRuleBody(t, api, site, input)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if !canaryBlockedRequest(a, "/search?q=weather") {
		t.Fatal("baseline: the policy rule must block /search")
	}
	rule := probeRule("path", "", "equals", "/search")
	rule.Name = "Canary decoy guard"
	rule.Scope.SiteID = site
	rule.Action = "decoy"
	rule.TTLSeconds = 600
	decoyID := mustID(t, api.call("POST", "/api/rules", rule, 200))
	pending := map[string]any{}
	for k, v := range spec {
		pending[k] = v
	}
	pending["groups"] = []any{map[string]any{"name": "Decoy guard", "rule_ids": []int64{decoyID}}}
	pending["deception_actions"] = map[string]any{"decoy_bytes": 512}
	body := map[string]any{"spec": pending, "revision": json.Number("2"), "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	a.startCanaryRecorder(ctx)
	for i := 0; i < 3; i++ {
		if !canaryBlockedRequest(a, "/search?q=weather") {
			t.Fatal("canary changed the active block decision")
		}
	}
	var state canaryState
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var e error
		state, e = a.readCanaryState(ctx, policyID)
		if e == nil && state.PolicyRulesWouldAllowMore >= 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if state.PolicyRulesWouldAllowMore < 3 || state.PolicyRulesWouldBlockMore != 0 {
		t.Fatalf("decoy promotion prediction wrong: %+v", state)
	}
	if len(state.Samples) == 0 || !slices.Equal(state.Samples[0].CurrentRuleIDs, []int64{guardID}) || !slices.Equal(state.Samples[0].CanaryRuleIDs, []int64{decoyID}) {
		t.Fatalf("sample does not name the block rule %d and the decoy rule %d: %+v", guardID, decoyID, state.Samples)
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/promote", policyID), nil, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body := canaryResponse(a, "/search?q=weather"); code != http.StatusOK || !strings.Contains(body, "served from cache") {
		t.Fatalf("promoted decoy rule did not answer as predicted: status=%d body=%q", code, body)
	}
}

// canaryCatalogueIDs lists every catalogue rule a policy can select.
func canaryCatalogueIDs(t *testing.T, a *App) []int64 {
	t.Helper()
	rows, e := a.db.Query(context.Background(), "SELECT id FROM rule_catalog ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if e := rows.Scan(&id); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if e := rows.Err(); e != nil {
		t.Fatal(e)
	}
	return ids
}

// canaryTechnologyStatus sends one multipart request through a replica to the
// labelled application, carrying the Content-Type the PHP multipart guard is
// scoped to, and reports the response status.
func canaryTechnologyStatus(replica *App) int {
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://php-app.test/", nil)
	request.Header.Set("User-Agent", "browser")
	request.Header.Set("Content-Type", "multipart/form-data; boundary=test")
	response := httptest.NewRecorder()
	replica.Public(response, request)
	return response.Code
}

// canaryTechnologyPolicy creates an application carrying its own php
// technology label and a block-mode policy enabling the whole catalogue with
// no technology selection, so the label decides the technology-scoped guard.
func canaryTechnologyPolicy(t *testing.T, a *App, api testAPI, upstream string) (int64, map[string]any) {
	t.Helper()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{
		"name": "PHP app", "hostnames": []string{"php-app.test"}, "technologies": []string{"php"},
		"upstream": upstream, "enabled": true, "redirect_https": false, "initial_policy_id": 0,
	}, 200))
	spec := map[string]any{
		"name": "Site technology canary policy", "mode": "block",
		"requests_per_second": 20, "burst": 60,
		"site_requests_per_second": 1000, "site_burst": 2000,
		"groups":                []map[string]any{},
		"community_mitigations": map[string]any{"enabled": true, "rule_ids": canaryCatalogueIDs(t, a)},
	}
	policyID := mustID(t, api.call("POST", "/api/policies", map[string]any{"spec": spec, "applications": []map[string]any{{"site_id": site, "source_cidrs": []string{}}}, "revision": 0}, 200))
	return policyID, spec
}

// TestCanaryPolicyRulesComparesSiteTechnologyLabels proves the shadow
// compiles technology-scoped community guards with the application's own
// labels, as the active binding does: an unchanged revision on an application
// labelled php records no policy-rules sample, while a pending revision that
// drops the community selection records would_allow_more and allows the
// request once promoted.
func TestCanaryPolicyRulesComparesSiteTechnologyLabels(t *testing.T) {
	t.Parallel()
	a, _, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "ok"); e != nil {
			t.Errorf("fixture write failed: %v", e)
		}
	}))
	t.Cleanup(upstream.Close)
	policyID, spec := canaryTechnologyPolicy(t, a, api, upstream.URL)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code := canaryTechnologyStatus(a); code != http.StatusForbidden {
		t.Fatalf("baseline: the labelled application's guard must block, got %d", code)
	}
	body := map[string]any{"spec": spec, "revision": json.Number("1"), "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 3; i++ {
		if code := canaryTechnologyStatus(a); code != http.StatusForbidden {
			t.Fatalf("canary changed the active technology guard decision: status=%d", code)
		}
	}
	if records := canaryPolicyRuleRecords(a); len(records) != 0 {
		t.Fatalf("an unchanged technology-scoped guard recorded policy-rules samples: %+v", records)
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/cancel", policyID), nil, 200)
	pending := map[string]any{}
	for k, v := range spec {
		pending[k] = v
	}
	pending["community_mitigations"] = map[string]any{"enabled": false}
	body = map[string]any{"spec": pending, "revision": json.Number("1"), "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 3; i++ {
		if code := canaryTechnologyStatus(a); code != http.StatusForbidden {
			t.Fatalf("the pending revision changed the active answer: status=%d", code)
		}
	}
	records := canaryPolicyRuleRecords(a)
	if len(records) != 3 {
		t.Fatalf("the dropped community selection recorded %d policy-rules samples, want 3", len(records))
	}
	for _, record := range records {
		if !record.currentBlocked || record.canaryBlocked {
			t.Fatalf("sample direction wrong: %+v", record)
		}
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/promote", policyID), nil, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code := canaryTechnologyStatus(a); code != http.StatusOK {
		t.Fatalf("the promoted edit did not allow the multipart request as the sample predicted: status=%d", code)
	}
}

// TestPolicyCanarySnapshotCacheRestoresSiteRules proves the cached shadow
// keeps the per-application rule sets it compiled for applications carrying
// their own technology labels, so a replica restored from the sealed snapshot
// compares technology-scoped guards the same way after a restart.
func TestPolicyCanarySnapshotCacheRestoresSiteRules(t *testing.T) {
	t.Parallel()
	now := time.Now()
	a := canaryCacheTestApp(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		t.Fatal(e)
	}
	cache := canaryCacheWith(now, set, options, managedEngineKey(validated))
	rules := []cachedRule{{ID: 41, Spec: probeRule("path", "", "equals", "/search"), PolicyID: 7, PolicyRevision: 2}}
	shadow := cache.Canaries[7]
	shadow.Rules = rules
	shadow.SiteRules = map[int64][]cachedRule{3: rules, 4: rules}
	shadow.RulesReady = true
	cache.Canaries[7] = shadow
	restored, e := a.decodeSnapshot(canaryCacheSnapshot(t, a, cache), now)
	if e != nil {
		t.Fatalf("a cached canary carrying per-application rules must restore: %s", e)
	}
	got := restored.canaries[7]
	if got == nil || !got.RulesReady || len(got.Rules) != 1 || got.Rules[0].ID != 41 {
		t.Fatalf("restored shadow lost its base rules: %+v", got)
	}
	if len(got.SiteRules) != 2 {
		t.Fatalf("restored shadow lost its per-application rules: %+v", got.SiteRules)
	}
	for _, site := range []int64{3, 4} {
		siteRules := got.SiteRules[site]
		if len(siteRules) != 1 || siteRules[0].ID != 41 {
			t.Fatalf("restored shadow lost the rules for application %d: %+v", site, got.SiteRules)
		}
	}
}
