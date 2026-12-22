package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// canaryFixture builds the standard canary test bed: two replicas behind one
// database, an API client, a site with a header-triggered rule, and a policy
// in block mode that carries the rule. Requests carrying X-Canary-Probe are
// blocked by the active revision.
func canaryFixture(t *testing.T) (*App, *App, testAPI, int64, map[string]any, *atomic.Int64) {
	t.Helper()
	a, b, api, site, forwarded := captchaFixture(t)
	ctx := context.Background()
	managed := map[string]any{"mode": "block", "paranoia_level": 1, "inbound_threshold": 5, "body_limit_bytes": 1048576, "response_body_limit_bytes": 4096}
	// The bundled signature set the baseline policy already loaded; the
	// managed decision needs a selected set.
	var baseline []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &baseline); e != nil {
		t.Fatal(e)
	}
	for _, p := range baseline {
		if len(p.Spec.ManagedSignatures.SetID) > 0 {
			managed["set_id"] = p.Spec.ManagedSignatures.SetID
			break
		}
	}
	if managed["set_id"] == nil {
		t.Fatal("no signature set loaded for the managed decision")
	}
	input := map[string]any{
		"spec": map[string]any{
			"name": "Canary policy", "mode": "block",
			"requests_per_second": 20, "burst": 60,
			"site_requests_per_second": 1000, "site_burst": 2000,
			"managed_signatures":       managed,
			"groups":                   []map[string]any{},
		},
		"applications": []map[string]any{{"site_id": site, "source_cidrs": []string{}}},
		"revision":     0,
	}
	policyID := mustID(t, api.call("POST", "/api/policies", input, 200))
	input["revision"] = json.Number("1")
	for _, replica := range []*App{a, b} {
		if e := replica.refresh(ctx); e != nil {
			t.Fatal(e)
		}
	}
	return a, b, api, policyID, input, forwarded
}

func canaryProbeRequest() *http.Request {
	request := httptest.NewRequest("GET", "http://bot.test/search?q=1%27%20OR%20%271%27%3D%271", nil)
	request.Header.Set("User-Agent", "browser")
	return request
}

// canaryBlocked sends the probe through a replica and reports whether the
// gateway blocked it.
func canaryBlocked(replica *App) bool {
	response := httptest.NewRecorder()
	replica.Public(response, canaryProbeRequest())
	return response.Code == http.StatusForbidden
}

// TestPolicyCanaryNeverChangesResponses proves the core safety property: with
// an open canary whose pending revision would allow the probe, every
// response during the window keeps the active revision's decision.
func TestPolicyCanaryNeverChangesResponses(t *testing.T) {
	t.Parallel()
	a, _, api, policyID, input, _ := canaryFixture(t)
	ctx := context.Background()
	if !canaryBlocked(a) {
		t.Fatal("baseline: the active policy must block the probe")
	}
	// The pending revision drops the rule group: it would allow the probe.
	pending := canaryPendingWithExclusion(t, api, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if a.active.Load().canaries[policyID] == nil {
		t.Fatal("canary did not load into the snapshot")
	}
	for i := 0; i < 5; i++ {
		if !canaryBlocked(a) {
			t.Fatalf("canary changed a response on probe %d", i)
		}
	}
	// The active revision is untouched.
	var revision int64
	if e := a.db.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", policyID).Scan(&revision); e != nil || revision != 1 {
		t.Fatalf("active revision moved during the canary: %d %v", revision, e)
	}
}

// TestPolicyCanaryWouldChangeMatchesPromotion proves the sample predicts the
// promoted behaviour: the requests recorded as would_allow_more pass once
// the canary is promoted, and the counts line up.
func TestPolicyCanaryWouldChangeMatchesPromotion(t *testing.T) {
	t.Parallel()
	a, _, api, policyID, input, _ := canaryFixture(t)
	ctx := context.Background()
	if !canaryBlocked(a) {
		t.Fatal("baseline: the active policy must block the probe")
	}
	pending := canaryPendingWithExclusion(t, api, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	probes := 3
	for i := 0; i < probes; i++ {
		if !canaryBlocked(a) {
			t.Fatal("canary changed a response during the window")
		}
	}
	// The recorder drains asynchronously; wait for the samples to land.
	a.startCanaryRecorder(ctx)
	deadline := time.Now().Add(5 * time.Second)
	var state canaryState
	for time.Now().Before(deadline) {
		state, _ = a.readCanaryState(ctx, policyID)
		if state.WouldAllowMore >= int64(probes) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if state.WouldAllowMore < int64(probes) {
		t.Fatalf("would_change samples missing: %+v", state)
	}
	if state.WouldBlockMore != 0 {
		t.Fatalf("canary invented blocks: %+v", state)
	}
	for _, sample := range state.Samples {
		if !sample.CurrentBlocked || sample.CanaryBlocked {
			t.Fatalf("sample direction wrong: %+v", sample)
		}
	}
	// Promote: the recorded differences become real.
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/promote", policyID), nil, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if canaryBlocked(a) {
		t.Fatal("promoted canary did not apply the pending revision")
	}
	var revision int64
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", policyID).Scan(&revision, &raw); e != nil {
		t.Fatal(e)
	}
	if revision != 2 {
		t.Fatalf("promotion did not apply the pending revision exactly: revision %d", revision)
	}
	var stored policySpec
	if e := json.Unmarshal(raw, &stored); e != nil {
		t.Fatal(e)
	}
	if len(stored.ManagedSignatures.ScopedExclusions) != 1 || stored.ManagedSignatures.ScopedExclusions[0].PathPrefix != "/search" {
		t.Fatalf("promoted spec is not the pending spec: %+v", stored.ManagedSignatures.ScopedExclusions)
	}
	var status string
	if e := a.db.QueryRow(ctx, "SELECT status FROM policy_canaries WHERE policy_id=$1", policyID).Scan(&status); e != nil || status != "promoted" {
		t.Fatalf("canary row not promoted: %s %v", status, e)
	}
}

// TestPolicyCanaryAutoPromoteAndGuard proves promotion happens only by an
// explicit step or by auto_promote at window end, never early.
func TestPolicyCanaryAutoPromoteAndGuard(t *testing.T) {
	t.Parallel()
	a, _, api, policyID, input, _ := canaryFixture(t)
	ctx := context.Background()
	pending := canaryPendingWithExclusion(t, api, input)
	// No auto_promote: the window end passes, nothing promotes.
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("1")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	a.promoteDueCanaries(ctx)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if !canaryBlocked(a) {
		t.Fatal("canary without auto_promote promoted itself")
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/cancel", policyID), nil, 200)
	// With auto_promote and the window ended: the due check promotes.
	body["auto_promote"] = true
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if _, e := a.db.Exec(ctx, "UPDATE policy_canaries SET window_end=now()-interval '1 second' WHERE policy_id=$1 AND status='canary'", policyID); e != nil {
		t.Fatal(e)
	}
	a.promoteDueCanaries(ctx)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if canaryBlocked(a) {
		t.Fatal("auto-promotion did not apply after the window ended")
	}
	var decidedBy string
	if e := a.db.QueryRow(ctx, "SELECT decided_by FROM policy_canaries WHERE policy_id=$1 AND status='promoted'", policyID).Scan(&decidedBy); e != nil || decidedBy != "auto" {
		t.Fatalf("auto promotion not attributed: %q %v", decidedBy, e)
	}
	// A premature auto promotion is refused.
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), map[string]any{"spec": pending, "revision": json.Number("3"), "canary_window_minutes": json.Number("60"), "auto_promote": true}, 201)
	tx, e := a.db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e := a.promoteCanary(ctx, tx, policyID, "auto"); e == nil || !strings.Contains(e.Error(), "window") {
		tx.Rollback(ctx)
		t.Fatalf("premature auto promotion accepted: %v", e)
	}
	tx.Rollback(ctx)
}

// canaryPendingWithExclusion derives the pending spec from the active one: a
// scoped exclusion on /search waiving the rules that fire on the probe, so
// the pending revision would allow what the active one blocks.
func canaryPendingWithExclusion(t *testing.T, api testAPI, input map[string]any) map[string]any {
	t.Helper()
	spec := input["spec"].(map[string]any)
	pending := map[string]any{}
	for k, v := range spec {
		pending[k] = v
	}
	managed := map[string]any{}
	for k, v := range spec["managed_signatures"].(map[string]any) {
		managed[k] = v
	}
	managed["scoped_exclusions"] = []map[string]any{{
		"rule_ids":    []int{942100},
		"path_prefix": "/search",
	}}
	pending["managed_signatures"] = managed
	return pending
}
