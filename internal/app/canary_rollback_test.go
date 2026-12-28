package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// The automatic rollback trigger (issue #356): baseline routes, the 403 and
// 5xx rate comparison during the canary window and the post-promotion watch,
// the exact prior-revision restore, the audit event, the change-feed notice,
// and the policy-rules would_change comparison.

// canaryTestSite reads the application a canary fixture policy is assigned to.
func canaryTestSite(t *testing.T, input map[string]any) int64 {
	t.Helper()
	apps, ok := input["applications"].([]map[string]any)
	if !ok || len(apps) == 0 {
		t.Fatal("fixture applications malformed")
	}
	site, ok := apps[0]["site_id"].(int64)
	if !ok || site < 1 {
		t.Fatal("fixture site id malformed")
	}
	return site
}

// canaryRowBatch is one batch of synthetic access rows for a route.
type canaryRowBatch struct {
	site          int64
	when          string
	route         string
	status, count int
}

// canaryTrafficRows inserts a batch's access rows at a SQL time expression
// (for example "now()" or "now()-interval '30 minutes'").
func canaryTrafficRows(t *testing.T, a *App, batch canaryRowBatch) {
	t.Helper()
	query := "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,path_class) VALUES(" + batch.when + ",$1,'GET',$2,10,'198.51.100.7',$3)"
	for i := 0; i < batch.count; i++ {
		if _, e := a.db.Exec(context.Background(), query, batch.site, batch.status, batch.route); e != nil {
			t.Fatal(e)
		}
	}
}

// canaryRollbackRow reads a policy's canary row status and rollback fields.
func canaryRollbackRow(t *testing.T, a *App, policyID int64) (status, trigger, decidedBy string, detail canaryRollbackDetail) {
	t.Helper()
	var raw []byte
	if e := a.db.QueryRow(context.Background(), "SELECT status,rollback_trigger,decided_by,rollback_detail FROM policy_canaries WHERE policy_id=$1 ORDER BY started_at DESC LIMIT 1", policyID).Scan(&status, &trigger, &decidedBy, &raw); e != nil {
		t.Fatalf("canary row read: %v", e)
	}
	if len(raw) > 0 && trigger != "" {
		if e := json.Unmarshal(raw, &detail); e != nil {
			t.Fatalf("rollback detail malformed: %v", e)
		}
	}
	return status, trigger, decidedBy, detail
}

// canaryAuditDetail reads the newest rollback audit event's actor and detail.
func canaryAuditDetail(t *testing.T, a *App) (actor, resource string, detail canaryRollbackDetail) {
	t.Helper()
	var raw []byte
	e := a.db.QueryRow(context.Background(), "SELECT actor,resource,detail FROM audit_events WHERE action='policy.canary_rolled_back' ORDER BY id DESC LIMIT 1").Scan(&actor, &resource, &raw)
	if e != nil {
		t.Fatalf("rollback audit event missing: %v", e)
	}
	if e := json.Unmarshal(raw, &detail); e != nil {
		t.Fatalf("audit detail malformed: %v", e)
	}
	return actor, resource, detail
}

// canaryBaselineRows seeds 20 normal requests on /search in the hour before
// the canary starts, which makes /search a baseline route.
func canaryBaselineRows(t *testing.T, a *App, site int64) {
	t.Helper()
	canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()-interval '30 minutes'", route: "/search", status: 200, count: 20})
}

// TestCanaryRollbackTriggersOn403RateDuringWindow proves an open canary whose
// baseline route's 403 rate rises past the multiple closes as rolled_back,
// writes the audit event with trigger, rates, routes and revisions, and
// appears in the change feed and canary state.
func TestCanaryRollbackTriggersOn403RateDuringWindow(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	canaryBaselineRows(t, a, site)
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	created := api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	var submitted struct {
		PendingRevision     int64   `json:"pending_revision"`
		RollbackMultiple    float64 `json:"rollback_multiple"`
		RollbackWatchMinute int     `json:"rollback_watch_minutes"`
	}
	if e := json.Unmarshal(created, &submitted); e != nil || submitted.PendingRevision == 0 || submitted.RollbackMultiple != canaryDefaultRollbackMultiple || submitted.RollbackWatchMinute != canaryDefaultWatchMinutes {
		t.Fatalf("canary submit answer wrong: %s", created)
	}
	var baseline []byte
	if e := a.db.QueryRow(ctx, "SELECT baseline FROM policy_canaries WHERE policy_id=$1 AND status='canary'", policyID).Scan(&baseline); e != nil || len(baseline) == 0 {
		t.Fatalf("baseline not captured: %v %s", e, baseline)
	}
	canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()", route: "/search", status: 403, count: 10})
	a.rollbackTriggeredCanaries(ctx)
	status, trigger, decidedBy, detail := canaryRollbackRow(t, a, policyID)
	if status != "rolled_back" || trigger != canaryTrigger403 || decidedBy != "auto" {
		t.Fatalf("canary not rolled back: status=%s trigger=%s decided_by=%s", status, trigger, decidedBy)
	}
	if detail.Multiple != canaryDefaultRollbackMultiple || detail.PriorRevision != 1 || detail.PendingRevision != submitted.PendingRevision || !detail.Restored || detail.RestoredRevision != 1 {
		t.Fatalf("rollback detail wrong: %+v", detail)
	}
	if len(detail.Routes) != 1 || detail.Routes[0].Route != "/search" || detail.Routes[0].SiteID != site || detail.Routes[0].BaselineRate != 0 || detail.Routes[0].CurrentRate != 1 || detail.Routes[0].BaselineRequests != 20 || detail.Routes[0].CurrentRequests != 10 || detail.Routes[0].Errors != 10 {
		t.Fatalf("rollback routes wrong: %+v", detail.Routes)
	}
	actor, resource, audited := canaryAuditDetail(t, a)
	if actor != "auto" || resource != strconv.FormatInt(policyID, 10) || audited.Trigger != canaryTrigger403 || len(audited.Routes) != 1 || audited.Routes[0].Route != "/search" || audited.PriorRevision != 1 || audited.PendingRevision != submitted.PendingRevision {
		t.Fatalf("rollback audit wrong: actor=%s resource=%s detail=%+v", actor, resource, audited)
	}
	var revision int64
	if e := a.db.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", policyID).Scan(&revision); e != nil || revision != 1 {
		t.Fatalf("active revision moved during the canary rollback: %d %v", revision, e)
	}
	var state canaryState
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/canary", policyID), nil, 200), &state); e != nil {
		t.Fatal(e)
	}
	if state.Status != "rolled_back" || state.Rollback == nil || state.Rollback.Trigger != canaryTrigger403 || state.RollbackBaseline != "ready" || len(state.Rollback.Routes) != 1 || state.Rollback.Routes[0].Route != "/search" {
		t.Fatalf("canary state lost the rollback: %+v", state)
	}
	page := decodeChanges(t, api.call("GET", "/api/changes?minutes=5", nil, 200))
	found := false
	for _, entry := range page.Changes {
		if entry.Type == changesTypeConfig && entry.Action == "policy.canary_rolled_back" && entry.SiteID == site && entry.Resource == strconv.FormatInt(policyID, 10) {
			found = true
		}
	}
	if !found {
		t.Fatalf("rolled-back edit missing from the change feed: %+v", page.Changes)
	}
}

// TestCanaryRollbackRestoresPromotedRevisionExactly proves a promoted edit
// rolled back by the trigger leaves the policy at the prior revision with the
// prior spec byte for byte, for a 5xx rise during the post-promotion watch.
func TestCanaryRollbackRestoresPromotedRevisionExactly(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	canaryBaselineRows(t, a, site)
	var priorRaw []byte
	if e := a.db.QueryRow(ctx, "SELECT spec FROM policy_revisions WHERE policy_id=$1 AND revision=1", policyID).Scan(&priorRaw); e != nil {
		t.Fatalf("prior revision missing: %v", e)
	}
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15"), "rollback_watch_minutes": json.Number("30")}
	submitted := decodeChangesSubmit(t, api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201))
	if submitted.PendingRevision != 2 {
		t.Fatalf("pending revision = %d, want 2", submitted.PendingRevision)
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/promote", policyID), nil, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()", route: "/search", status: 502, count: 10})
	a.rollbackTriggeredCanaries(ctx)
	status, trigger, _, detail := canaryRollbackRow(t, a, policyID)
	if status != "rolled_back" || trigger != canaryTrigger5xx {
		t.Fatalf("promoted canary not rolled back on 5xx: status=%s trigger=%s", status, trigger)
	}
	if !detail.Restored || detail.RestoredRevision != 1 || detail.PriorRevision != 1 || detail.PendingRevision != 2 {
		t.Fatalf("rollback did not restore the prior revision: %+v", detail)
	}
	if len(detail.Routes) != 1 || detail.Routes[0].Route != "/search" || detail.Routes[0].CurrentRate != 1 || detail.Routes[0].CurrentRequests != 10 {
		t.Fatalf("rollback routes wrong: %+v", detail.Routes)
	}
	var revision int64
	var restoredRaw []byte
	if e := a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", policyID).Scan(&revision, &restoredRaw); e != nil {
		t.Fatal(e)
	}
	if revision != 1 {
		t.Fatalf("policy revision after rollback = %d, want 1", revision)
	}
	if string(restoredRaw) != string(priorRaw) {
		t.Fatalf("restored spec differs from the prior revision:\n got %.300s\nwant %.300s", restoredRaw, priorRaw)
	}
	var pendingRows int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM policy_revisions WHERE policy_id=$1 AND revision=2", policyID).Scan(&pendingRows); e != nil || pendingRows != 0 {
		t.Fatalf("reverted pending revision still in history: %d %v", pendingRows, e)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	// Storage reflects the exact prior revision again: the stored revision
	// and spec equal the prior revision row's.
	var priorRevisionRaw []byte
	if e := a.db.QueryRow(ctx, "SELECT spec FROM policy_revisions WHERE policy_id=$1 AND revision=1", policyID).Scan(&priorRevisionRaw); e != nil || string(priorRevisionRaw) != string(restoredRaw) {
		t.Fatalf("stored revision does not match revision 1: %v", e)
	}
	// The proposal difference numbers the next canary the same way the
	// submit does: past the reverted pending revision's number.
	if next, e := a.proposalCanaryNextRevision(ctx, policyID, 1); e != nil || next != 3 {
		t.Fatalf("proposal next revision = %d, want 3 (%v)", next, e)
	}
	// The restored policy saves again like any other.
	restoredSpec := map[string]any{}
	if e := json.Unmarshal(restoredRaw, &restoredSpec); e != nil {
		t.Fatal(e)
	}
	restoredSpec["description"] = "after rollback"
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policyID), map[string]any{"spec": restoredSpec, "revision": json.Number("1"), "applications": input["applications"]}, 200)
	// A new canary continues past the reverted pending revision's number.
	submit := api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), map[string]any{"spec": restoredSpec, "revision": json.Number("2"), "canary_window_minutes": json.Number("15")}, 201)
	if answer := decodeChangesSubmit(t, submit); answer.PendingRevision != 3 {
		t.Fatalf("next canary pending revision = %d, want 3", answer.PendingRevision)
	}
	// The restored policy answers the way the prior revision did: the probe
	// is blocked again by the active policy's managed signatures.
	if !canaryBlocked(a) {
		t.Fatal("rolled-back policy does not behave like the prior revision")
	}
}

// canarySubmitAnswer is the submit response's relevant fields.
type canarySubmitAnswer struct {
	PendingRevision     int64   `json:"pending_revision"`
	RollbackMultiple    float64 `json:"rollback_multiple"`
	RollbackWatchMinute int     `json:"rollback_watch_minutes"`
}

func decodeChangesSubmit(t *testing.T, data []byte) canarySubmitAnswer {
	t.Helper()
	var answer canarySubmitAnswer
	if e := json.Unmarshal(data, &answer); e != nil {
		t.Fatalf("canary submit answer malformed: %v: %.300s", e, data)
	}
	return answer
}

// TestCanaryRollbackHonoursConfiguredMultiple proves the configured multiple
// decides whether a rise trips the trigger: the same doubling of the 403
// rate stays under a 3x multiple and trips a 1.5x one.
func TestCanaryRollbackHonoursConfiguredMultiple(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		multiple string
		want     string
	}{
		{"three times", "3", "canary"},
		{"one and a half times", "1.5", "rolled_back"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, api, policyID, input := canaryFixture(t)
			ctx := context.Background()
			site := canaryTestSite(t, input)
			// Baseline: 10 of 20 requests already answered 403 (rate 0.5).
			canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()-interval '30 minutes'", route: "/search", status: 403, count: 10})
			canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()-interval '30 minutes'", route: "/search", status: 200, count: 10})
			pending := canaryPendingWithExclusion(t, input)
			body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15"), "rollback_multiple": json.Number(tc.multiple)}
			api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
			// Current: 10 of 10 requests 403 (rate 1.0).
			canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()", route: "/search", status: 403, count: 10})
			a.rollbackTriggeredCanaries(ctx)
			status, trigger, _, _ := canaryRollbackRow(t, a, policyID)
			if status != tc.want {
				t.Fatalf("multiple %s: status=%s trigger=%s want %s", tc.multiple, status, trigger, tc.want)
			}
			if tc.want == "rolled_back" && trigger != canaryTrigger403 {
				t.Fatalf("multiple %s: trigger=%s want %s", tc.multiple, trigger, canaryTrigger403)
			}
		})
	}
}

// TestCanaryRollbackSkipsTinySamples proves fewer than canaryTriggerMinRequests
// current requests cannot make a rate, so a single 403 never rolls an edit back.
func TestCanaryRollbackSkipsTinySamples(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	canaryBaselineRows(t, a, site)
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()", route: "/search", status: 403, count: canaryTriggerMinRequests - 1})
	a.rollbackTriggeredCanaries(ctx)
	if status, _, _, _ := canaryRollbackRow(t, a, policyID); status != "canary" {
		t.Fatalf("tiny sample tripped the trigger: %s", status)
	}
}

// TestCanaryRollbackWatchEndsAfterWindow proves the promoted watch stops at
// watch_until: a rise after the watch never touches the promoted policy.
func TestCanaryRollbackWatchEndsAfterWindow(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	canaryBaselineRows(t, a, site)
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15"), "rollback_watch_minutes": json.Number("1")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/promote", policyID), nil, 200)
	var watch int64
	if e := a.db.QueryRow(ctx, "SELECT rollback_watch_minutes FROM policy_canaries WHERE policy_id=$1 AND status='promoted'", policyID).Scan(&watch); e != nil || watch != 1 {
		t.Fatalf("watch minutes not recorded: %d %v", watch, e)
	}
	if _, e := a.db.Exec(ctx, "UPDATE policy_canaries SET watch_until=now()-interval '1 minute' WHERE policy_id=$1 AND status='promoted'", policyID); e != nil {
		t.Fatal(e)
	}
	canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()", route: "/search", status: 403, count: 10})
	a.rollbackTriggeredCanaries(ctx)
	if status, _, _, _ := canaryRollbackRow(t, a, policyID); status != "promoted" {
		t.Fatalf("trigger fired after the watch ended: %s", status)
	}
	var revision int64
	if e := a.db.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", policyID).Scan(&revision); e != nil || revision != 2 {
		t.Fatalf("promoted revision changed after the watch: %d %v", revision, e)
	}
}

// TestCanaryRollbackKeepsNewerEdit proves the trigger never overwrites an
// edit saved after the promotion: the canary closes as rolled_back, the
// newer revision stays and the detail says it was not restored.
func TestCanaryRollbackKeepsNewerEdit(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	canaryBaselineRows(t, a, site)
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/promote", policyID), nil, 200)
	newer := map[string]any{}
	for k, v := range pending {
		newer[k] = v
	}
	newer["description"] = "saved after the promotion"
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policyID), map[string]any{"spec": newer, "revision": json.Number("2"), "applications": input["applications"]}, 200)
	var newerRaw []byte
	if e := a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1 AND revision=3", policyID).Scan(&newerRaw); e != nil {
		t.Fatalf("newer save did not land: %v", e)
	}
	canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()", route: "/search", status: 403, count: 10})
	a.rollbackTriggeredCanaries(ctx)
	status, _, _, detail := canaryRollbackRow(t, a, policyID)
	if status != "rolled_back" || detail.Restored || detail.RestoredRevision != 3 {
		t.Fatalf("newer edit was clobbered or rollback missing: status=%s detail=%+v", status, detail)
	}
	var revision int64
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", policyID).Scan(&revision, &raw); e != nil || revision != 3 || string(raw) != string(newerRaw) {
		t.Fatalf("newer edit changed: revision=%d err=%v", revision, e)
	}
}

// TestCanaryRollbackMissingBaselineIsReported proves a failed baseline capture
// leaves the canary open, records the failure and reports the trigger
// unavailable in the state endpoint instead of silently watching nothing.
func TestCanaryRollbackMissingBaselineIsReported(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if _, e := a.db.Exec(ctx, "UPDATE policy_canaries SET baseline=NULL,baseline_error='traffic query timed out' WHERE policy_id=$1 AND status='canary'", policyID); e != nil {
		t.Fatal(e)
	}
	canaryTrafficRows(t, a, canaryRowBatch{site: site, when: "now()", route: "/search", status: 403, count: 10})
	a.rollbackTriggeredCanaries(ctx)
	if status, _, _, _ := canaryRollbackRow(t, a, policyID); status != "canary" {
		t.Fatalf("canary without a baseline rolled back: %s", status)
	}
	var state canaryState
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/canary", policyID), nil, 200), &state); e != nil {
		t.Fatal(e)
	}
	if state.RollbackBaseline != "unavailable" || state.RollbackBaselineError != "traffic query timed out" {
		t.Fatalf("baseline failure not reported: %+v", state)
	}
}

// canaryPolicyRuleBody seeds a policy rule blocking /search on the fixture
// policy and returns the saved policy spec.
func canaryPolicyRuleBody(t *testing.T, api testAPI, site int64, input map[string]any) (map[string]any, int64) {
	t.Helper()
	rule := probeRule("path", "", "equals", "/search")
	rule.Name = "Canary policy-rules guard"
	rule.Scope.SiteID = site
	rule.Action = "block"
	rule.TTLSeconds = 600
	ruleID := mustID(t, api.call("POST", "/api/rules", rule, 200))
	fixtureSpec, ok := input["spec"].(map[string]any)
	if !ok {
		t.Fatal("fixture spec malformed")
	}
	spec := map[string]any{}
	for k, v := range fixtureSpec {
		spec[k] = v
	}
	spec["groups"] = []any{map[string]any{"name": "Search guard", "rule_ids": []int64{ruleID}}}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", input["policy_id"]), map[string]any{"spec": spec, "revision": input["revision"], "applications": input["applications"]}, 200)
	return spec, ruleID
}

func canaryBenignRequest(path string) *http.Request {
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://bot.test"+path, nil)
	request.Header.Set("User-Agent", "browser")
	return request
}

func canaryAllowed(replica *App, path string) bool {
	response := httptest.NewRecorder()
	replica.Public(response, canaryBenignRequest(path))
	return response.Code == http.StatusOK
}

// TestCanaryPolicyRulesWouldChange proves the shadow compares the pending
// revision's policy rules with the active ones: removing the group that
// blocks /search records a policy_rules would_allow_more sample, the managed
// counters stay untouched, and the promoted edit allows the request as
// predicted.
func TestCanaryPolicyRulesWouldChange(t *testing.T) {
	t.Parallel()
	a, api, policyID, input := canaryFixture(t)
	ctx := context.Background()
	site := canaryTestSite(t, input)
	input["policy_id"] = policyID
	spec, _ := canaryPolicyRuleBody(t, api, site, input)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if canaryAllowed(a, "/search?q=weather") {
		t.Fatal("baseline: the policy rule must block /search")
	}
	pending := map[string]any{}
	for k, v := range spec {
		pending[k] = v
	}
	pending["groups"] = []any{}
	body := map[string]any{"spec": pending, "revision": json.Number("2"), "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, 201)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	a.startCanaryRecorder(ctx)
	for i := 0; i < 3; i++ {
		if !canaryBlockedRequest(a, "/search?q=weather") {
			t.Fatal("canary changed the active policy rule decision")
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
		t.Fatalf("policy-rules would_change samples missing: %+v", state)
	}
	if state.WouldAllowMore != 0 || state.WouldBlockMore != 0 {
		t.Fatalf("policy-rules sample leaked into the managed counters: %+v", state)
	}
	policyRuleSamples := 0
	for _, sample := range state.Samples {
		if sample.Dimension != canaryDimensionPolicyRules {
			t.Fatal("managed sample dimension wrong:", sample.Dimension)
		}
		policyRuleSamples++
	}
	if policyRuleSamples == 0 {
		t.Fatal("policy-rules sample missing from the state samples")
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary/promote", policyID), nil, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if !canaryAllowed(a, "/search?q=weather") {
		t.Fatal("promoted edit did not allow /search as the sample predicted")
	}
}

// canaryBlockedRequest sends one request through a replica and reports a 403.
func canaryBlockedRequest(replica *App, path string) bool {
	response := httptest.NewRecorder()
	replica.Public(response, canaryBenignRequest(path))
	return response.Code == http.StatusForbidden
}

// TestCanaryRollbackTriggerThresholds pins the pure trigger comparison: the
// multiple, a rate exactly at the multiple, zero baselines, tiny samples,
// choosing the larger excess between the two triggers and bounding the routes
// named in the detail.
func TestCanaryRollbackTriggerThresholds(t *testing.T) {
	t.Parallel()
	baseline := []canaryBaselineRoute{{SiteID: 1, Route: "/search", Requests: 20, Status403: 1}}
	current := map[canaryRouteKey]canaryRouteCounts{{SiteID: 1, Route: "/search"}: {Requests: 5, Status403: 2}}
	trigger, routes, tripped := canaryRollbackTrigger(baseline, current, 3)
	if !tripped || trigger != canaryTrigger403 || len(routes) != 1 || routes[0].Route != "/search" || routes[0].CurrentRate != 0.4 || routes[0].BaselineRate != 0.05 || routes[0].Errors != 2 {
		t.Fatalf("4x rise past a 3x multiple: trigger=%s routes=%+v tripped=%v", trigger, routes, tripped)
	}
	if _, _, tripped = canaryRollbackTrigger(baseline, current, 10); tripped {
		t.Fatal("a rate under the multiple tripped the trigger")
	}
	// Exactly at the multiple does not act; one step past it does (#884).
	atLimit := map[canaryRouteKey]canaryRouteCounts{{SiteID: 1, Route: "/search"}: {Requests: 20, Status403: 4}}
	if _, _, tripped = canaryRollbackTrigger(baseline, atLimit, 4); tripped {
		t.Fatal("a rate exactly at the multiple tripped the trigger")
	}
	pastLimit := map[canaryRouteKey]canaryRouteCounts{{SiteID: 1, Route: "/search"}: {Requests: 20, Status403: 5}}
	if _, _, tripped = canaryRollbackTrigger(baseline, pastLimit, 4); !tripped {
		t.Fatal("a rate past the multiple did not trip the trigger")
	}
	zero := []canaryBaselineRoute{{SiteID: 1, Route: "/search", Requests: 20}}
	if trigger, _, tripped = canaryRollbackTrigger(zero, current, 3); !tripped || trigger != canaryTrigger403 {
		t.Fatal("an error where the baseline had none did not trip the trigger")
	}
	tiny := map[canaryRouteKey]canaryRouteCounts{{SiteID: 1, Route: "/search"}: {Requests: canaryTriggerMinRequests - 1, Status403: canaryTriggerMinRequests - 1}}
	if _, _, tripped = canaryRollbackTrigger(zero, tiny, 3); tripped {
		t.Fatal("a sample under the minimum tripped the trigger")
	}
	both := []canaryBaselineRoute{{SiteID: 1, Route: "/a", Requests: 20, Status403: 1}, {SiteID: 1, Route: "/b", Requests: 20, Status5xx: 1}}
	bothCurrent := map[canaryRouteKey]canaryRouteCounts{
		{SiteID: 1, Route: "/a"}: {Requests: 10, Status403: 4},
		{SiteID: 1, Route: "/b"}: {Requests: 10, Status5xx: 9},
	}
	if trigger, routes, _ = canaryRollbackTrigger(both, bothCurrent, 2); trigger != canaryTrigger5xx || len(routes) != 1 || routes[0].Route != "/b" {
		t.Fatalf("the larger excess did not choose the trigger: trigger=%s routes=%+v", trigger, routes)
	}
	many := []canaryBaselineRoute{}
	manyCurrent := map[canaryRouteKey]canaryRouteCounts{}
	for i := 0; i < canaryRollbackRoutesInDetail+2; i++ {
		route := "/r" + strconv.Itoa(i)
		many = append(many, canaryBaselineRoute{SiteID: 1, Route: route, Requests: 20})
		manyCurrent[canaryRouteKey{SiteID: 1, Route: route}] = canaryRouteCounts{Requests: 5, Status403: 5}
	}
	if _, routes, tripped = canaryRollbackTrigger(many, manyCurrent, 3); !tripped || len(routes) != canaryRollbackRoutesInDetail {
		t.Fatalf("rollback detail route bound wrong: %d", len(routes))
	}
}

// TestCanaryRollbackSettingsBounds pins the submit's rollback setting
// validation: defaults, non-numeric and out-of-range values.
func TestCanaryRollbackSettingsBounds(t *testing.T) {
	t.Parallel()
	multiple, watch, e := canaryRollbackSettings("", "")
	if e != nil || multiple != canaryDefaultRollbackMultiple || watch != canaryDefaultWatchMinutes {
		t.Fatalf("defaults wrong: %v %d %v", multiple, watch, e)
	}
	for _, bad := range []json.Number{"1", "0", "-2", "101", "x"} {
		if _, _, e := canaryRollbackSettings(bad, ""); e == nil {
			t.Fatalf("rollback_multiple %q accepted", bad)
		}
	}
	for _, bad := range []json.Number{"0", "-1", "1.5", "1441", "x"} {
		if _, _, e := canaryRollbackSettings("", bad); e == nil {
			t.Fatalf("rollback_watch_minutes %q accepted", bad)
		}
	}
	if multiple, watch, e = canaryRollbackSettings("7.5", "45"); e != nil || multiple != 7.5 || watch != 45 {
		t.Fatalf("valid settings refused: %v %d %v", multiple, watch, e)
	}
}
