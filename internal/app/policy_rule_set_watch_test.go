package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type ruleSetWatchAPIView struct {
	Enabled             bool   `json:"enabled"`
	WindowMinutes       int    `json:"window_minutes"`
	MinComparedRequests int    `json:"min_compared_requests"`
	AllowedResult       string `json:"allowed_result"`
	DisabledReason      string `json:"disabled_reason"`
	State               string `json:"state"`
	Comparison          string `json:"comparison"`
	Latest              *struct {
		WatchID      int64  `json:"watch_id"`
		Status       string `json:"status"`
		FromVersion  string `json:"from_version"`
		ToVersion    string `json:"to_version"`
		Compared     int64  `json:"compared"`
		NewlyBlocked int64  `json:"newly_blocked"`
		NewlyAllowed int64  `json:"newly_allowed"`
		WouldChange  int64  `json:"would_change"`
		Dropped      int64  `json:"dropped"`
		Reason       string `json:"decision_reason"`
	} `json:"latest"`
}

type ruleSetWatchPolicyView struct {
	ID              int64                  `json:"id"`
	Revision        int64                  `json:"revision"`
	Spec            policySpec             `json:"spec"`
	RuleSetUpdate   *policyRuleSetUpdate   `json:"rule_set_update"`
	RuleSetRollback *policyRuleSetRollback `json:"rule_set_rollback"`
	RuleSetWatch    *ruleSetWatchAPIView   `json:"rule_set_watch"`
}

func readRuleSetWatchPolicy(t *testing.T, api testAPI, id int64) ruleSetWatchPolicyView {
	t.Helper()
	var view ruleSetWatchPolicyView
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d", id), nil, 200), &view); e != nil {
		t.Fatal(e)
	}
	return view
}

func putRuleSetWatch(t *testing.T, api testAPI, id, revision int64, body map[string]any) ruleSetWatchAPIView {
	t.Helper()
	body["revision"] = revision
	var view ruleSetWatchAPIView
	if e := json.Unmarshal(api.call("PUT", fmt.Sprintf("/api/policies/%d/rule-set-watch", id), body, 200), &view); e != nil {
		t.Fatal(e)
	}
	return view
}

func waitRuleSetWatchCounts(t *testing.T, a *App, policyID int64, compared, newlyBlocked int64) (int64, int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var gotCompared, gotBlocked int64
	for time.Now().Before(deadline) {
		if e := a.db.QueryRow(context.Background(), "SELECT compared,newly_blocked FROM policy_rule_set_watches WHERE policy_id=$1 AND status='watching' ORDER BY id DESC LIMIT 1", policyID).Scan(&gotCompared, &gotBlocked); e != nil {
			t.Fatal(e)
		}
		if gotCompared >= compared && gotBlocked >= newlyBlocked {
			return gotCompared, gotBlocked
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("watch counts did not reach compared=%d newly_blocked=%d (got compared=%d newly_blocked=%d)", compared, newlyBlocked, gotCompared, gotBlocked)
	return 0, 0
}

func sendWatchProbe(a *App, request *http.Request) int {
	response := httptest.NewRecorder()
	a.Public(response, request)
	return response.Code
}

// TestPolicyRuleSetWatchRefusesNewBlockedAndSurvivesTooLittleTraffic covers
// the opt-in watch lifecycle: watching starts with an audit entry, a request
// the newer set would newly block refuses the switch and reports why, and too
// little traffic keeps watching and says so.
func TestPolicyRuleSetWatchRefusesNewBlockedAndSurvivesTooLittleTraffic(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-old", "REQUEST-999-WATCH-OLD.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Watched old policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)

	policy := readRuleSetWatchPolicy(t, api, id)
	if policy.RuleSetWatch == nil || policy.RuleSetWatch.Enabled || policy.RuleSetWatch.State != "off" {
		t.Fatalf("watch setting must be off by default: %+v", policy.RuleSetWatch)
	}
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 30, "min_compared_requests": 2, "allowed_result": "clean",
	})
	if !view.Enabled || view.WindowMinutes != 30 || view.MinComparedRequests != 2 || view.AllowedResult != "clean" || view.State != "watching" {
		t.Fatalf("watch start response wrong: %+v", view)
	}
	if view.Latest == nil || view.Latest.Status != "watching" || view.Latest.ToVersion != "v4.32.0" {
		t.Fatalf("watch run missing: %+v", view.Latest)
	}
	if view.Comparison != "active" {
		t.Fatalf("watch comparison = %q, want active", view.Comparison)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_started"); n != 1 {
		t.Fatalf("policy.rule_set_watch_started audit rows = %d, want 1", n)
	}
	afterStart := readRuleSetWatchPolicy(t, api, id)
	if afterStart.RuleSetWatch == nil || afterStart.RuleSetWatch.State != "watching" {
		t.Fatalf("policy read lacks watching state: %+v", afterStart.RuleSetWatch)
	}

	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if a.active.Load().ruleSetWatches[id] == nil {
		t.Fatal("watch shadow did not load into the snapshot")
	}
	for i := 0; i < 2; i++ {
		status := sendWatchProbe(a, canaryProbeRequest())
		if status == http.StatusForbidden {
			t.Fatal("watching changed the response: the old set must keep protecting")
		}
	}
	compare, blocked := waitRuleSetWatchCounts(t, a, id, 2, 2)
	if compare < 2 || blocked < 2 {
		t.Fatalf("watch did not record newly blocked requests: compared=%d newly_blocked=%d", compare, blocked)
	}
	var samples int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM policy_rule_set_watch_samples s JOIN policy_rule_set_watches w ON w.id=s.watch_id WHERE w.policy_id=$1", id).Scan(&samples); e != nil || samples < 1 {
		t.Fatalf("watch difference samples = %d, err=%v", samples, e)
	}

	// Window ends with newly blocked requests: the switch is refused and says why.
	if _, e := a.db.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()-interval '1 second' WHERE policy_id=$1 AND status='watching'", id); e != nil {
		t.Fatal(e)
	}
	a.advanceRuleSetWatches(ctx)
	kept := readRuleSetWatchPolicy(t, api, id)
	if kept.Spec.ManagedSignatures.SetID != oldSet.ID {
		t.Fatalf("policy switched despite newly blocked requests: %s", kept.Spec.ManagedSignatures.SetID)
	}
	if kept.RuleSetWatch == nil || kept.RuleSetWatch.State != "kept" || kept.RuleSetWatch.Latest == nil || !strings.Contains(kept.RuleSetWatch.Latest.Reason, "newly blocked") {
		t.Fatalf("kept watch state wrong: %+v / %+v", kept.RuleSetWatch, kept.RuleSetWatch.Latest)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_kept"); n != 1 {
		t.Fatalf("policy.rule_set_watch_kept audit rows = %d, want 1", n)
	}
	// A kept result for this target set is not retried automatically.
	startedAudits := adminAuditCount(t, a, "policy.rule_set_watch_started")
	a.advanceRuleSetWatches(ctx)
	if n := adminAuditCount(t, a, "policy.rule_set_watch_started"); n != startedAudits {
		t.Fatalf("a kept watch restarted automatically: %d -> %d", startedAudits, n)
	}

	// Turning it on again starts a fresh watch even though the same set was
	// kept before; with too little traffic it continues watching and says so.
	view = putRuleSetWatch(t, api, id, kept.Revision, map[string]any{
		"enabled": true, "window_minutes": 30, "min_compared_requests": 50, "allowed_result": "clean",
	})
	if view.State != "watching" || view.Latest == nil {
		t.Fatalf("explicit re-enable did not start a fresh watch: %+v", view)
	}
	if _, e := a.db.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()-interval '1 second' WHERE policy_id=$1 AND status='watching'", id); e != nil {
		t.Fatal(e)
	}
	a.advanceRuleSetWatches(ctx)
	continued := readRuleSetWatchPolicy(t, api, id)
	if continued.RuleSetWatch == nil || continued.RuleSetWatch.State != "watching" || continued.RuleSetWatch.Latest == nil || !strings.Contains(continued.RuleSetWatch.Latest.Reason, "Too little traffic") {
		t.Fatalf("too little traffic did not keep watching: %+v / %+v", continued.RuleSetWatch, continued.RuleSetWatch.Latest)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_continued"); n != 1 {
		t.Fatalf("policy.rule_set_watch_continued audit rows = %d, want 1", n)
	}
}

// TestPolicyRuleSetWatchSwitchesOnCleanTrafficAndRollbackTurnsItOff covers
// the clean automatic switch, the one-step return and the opt-in being off
// after going back.
func TestPolicyRuleSetWatchSwitchesOnCleanTrafficAndRollbackTurnsItOff(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-clean", "REQUEST-999-WATCH-CLEAN.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Watched clean policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}

	policy := readRuleSetWatchPolicy(t, api, id)
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 60, "min_compared_requests": 1, "allowed_result": "clean",
	})
	if view.State != "watching" {
		t.Fatalf("watch did not start: %+v", view)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	benign := httptest.NewRequestWithContext(ctx, "GET", "http://bot.test/", nil)
	benign.Header.Set("User-Agent", "browser")
	if status := sendWatchProbe(a, benign); status == http.StatusForbidden {
		t.Fatalf("benign probe blocked at baseline: status %d", status)
	}
	waitRuleSetWatchCounts(t, a, id, 1, 0)
	if _, e := a.db.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()-interval '1 second' WHERE policy_id=$1 AND status='watching'", id); e != nil {
		t.Fatal(e)
	}
	a.advanceRuleSetWatches(ctx)
	switched := readRuleSetWatchPolicy(t, api, id)
	if switched.Spec.ManagedSignatures.SetID != bundled.ID {
		t.Fatalf("clean watch did not switch to the bundled set: %s", switched.Spec.ManagedSignatures.SetID)
	}
	if switched.RuleSetWatch == nil || switched.RuleSetWatch.State != "switched" {
		t.Fatalf("switched watch state wrong: %+v", switched.RuleSetWatch)
	}
	if switched.RuleSetRollback == nil || switched.RuleSetRollback.FromVersion != "v4.30.0" || switched.RuleSetRollback.ToVersion != "v4.32.0" {
		t.Fatalf("automatic switch left no one-step return: %+v", switched.RuleSetRollback)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_switched"); n != 1 {
		t.Fatalf("policy.rule_set_watch_switched audit rows = %d, want 1", n)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_switched"); n != 1 {
		t.Fatalf("policy.rule_set_switched audit rows = %d, want 1", n)
	}

	// One step back returns to the old set and turns automatic switches off
	// until someone turns them on again.
	api.call("POST", fmt.Sprintf("/api/policies/%d/rule-set/rollback", id), map[string]any{"revision": switched.Revision}, 200)
	back := readRuleSetWatchPolicy(t, api, id)
	if back.Spec.ManagedSignatures.SetID != oldSet.ID {
		t.Fatalf("rollback did not return to the old set: %s", back.Spec.ManagedSignatures.SetID)
	}
	if back.RuleSetWatch == nil || back.RuleSetWatch.Enabled || back.RuleSetWatch.DisabledReason != "rolled_back" || back.RuleSetWatch.State != "stopped" {
		t.Fatalf("rollback did not turn the watch setting off: %+v", back.RuleSetWatch)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_disabled"); n != 1 {
		t.Fatalf("policy.rule_set_watch_disabled audit rows = %d, want 1", n)
	}
	startedBefore := adminAuditCount(t, a, "policy.rule_set_watch_started")
	a.advanceRuleSetWatches(ctx)
	if n := adminAuditCount(t, a, "policy.rule_set_watch_started"); n != startedBefore {
		t.Fatalf("automatic watch restarted after rollback: started audits %d -> %d", startedBefore, n)
	}
}

// TestPolicyRuleSetWatchCuratedRefused pins that a curated set needs its
// review before any automatic watch and switch.
func TestPolicyRuleSetWatchCuratedRefused(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-curated", "REQUEST-999-WATCH-CURATED.conf", "SecRuleRemoveById 942100\n")
	var curated signatureSet
	body := map[string]any{"name": "Old curated watch", "source_set_id": oldSet.ID, "selected_rule_ids": []int{941100}}
	if e := json.Unmarshal(api.call("POST", "/api/signature-sets", body, 200), &curated); e != nil {
		t.Fatal(e)
	}
	id := testPolicyWithOldSet(t, api, site, curated, "Curated watch policy")
	policy := readRuleSetWatchPolicy(t, api, id)
	body = map[string]any{"revision": policy.Revision, "enabled": true}
	res := api.call("PUT", fmt.Sprintf("/api/policies/%d/rule-set-watch", id), body, 409)
	if !strings.Contains(string(res), "Curated sets need a review") {
		t.Fatalf("curated watch refusal wrong: %s", res)
	}
}

// TestPolicyRuleSetWatchSettingBounds pins the setting's validation bounds.
func TestPolicyRuleSetWatchSettingBounds(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-bounds", "REQUEST-999-WATCH-BOUNDS.conf", "SecRuleRemoveById 942100\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Watch bounds policy")
	policy := readRuleSetWatchPolicy(t, api, id)
	for _, body := range []map[string]any{
		{"revision": policy.Revision, "enabled": true, "window_minutes": 0},
		{"revision": policy.Revision, "enabled": true, "window_minutes": 1441},
		{"revision": policy.Revision, "enabled": true, "min_compared_requests": 0},
		{"revision": policy.Revision, "enabled": true, "allowed_result": "anything"},
	} {
		api.call("PUT", fmt.Sprintf("/api/policies/%d/rule-set-watch", id), body, 400)
	}
	api.call("PUT", fmt.Sprintf("/api/policies/%d/rule-set-watch", id), map[string]any{
		"revision": policy.Revision + 1, "enabled": true,
	}, 409)
}

// TestPolicyRuleSetWatchKeepsWhenBlockedRequestWouldGetThrough covers the
// other refusal direction: a request blocked today that the newer set would
// let through keeps the policy on the current set and names the count.
func TestPolicyRuleSetWatchKeepsWhenBlockedRequestWouldGetThrough(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-allowed", "REQUEST-999-WATCH-ALLOWED.conf",
		"SecRule REQUEST_URI \"@contains /watch-allowed\" \"id:942997,phase:1,pass,msg:'Old set blocks this path',severity:'CRITICAL',tag:'paranoia-level/1',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'\"\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Watched blocked path policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	policy := readRuleSetWatchPolicy(t, api, id)
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 60, "min_compared_requests": 1, "allowed_result": "clean",
	})
	if view.State != "watching" {
		t.Fatalf("watch did not start: %+v", view)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	probe := httptest.NewRequestWithContext(ctx, "GET", "http://bot.test/watch-allowed", nil)
	probe.Header.Set("User-Agent", "browser")
	if status := sendWatchProbe(a, probe); status != http.StatusForbidden {
		t.Fatalf("baseline probe status = %d, want 403 from the old set", status)
	}
	deadline := time.Now().Add(10 * time.Second)
	var newlyAllowed int64
	for time.Now().Before(deadline) {
		if e := a.db.QueryRow(ctx, "SELECT newly_allowed FROM policy_rule_set_watches WHERE policy_id=$1 AND status='watching' ORDER BY id DESC LIMIT 1", id).Scan(&newlyAllowed); e != nil {
			t.Fatal(e)
		}
		if newlyAllowed >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if newlyAllowed < 1 {
		t.Fatal("watch did not record the blocked request the newer set would allow")
	}
	if _, e := a.db.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()-interval '1 second' WHERE policy_id=$1 AND status='watching'", id); e != nil {
		t.Fatal(e)
	}
	a.advanceRuleSetWatches(ctx)
	kept := readRuleSetWatchPolicy(t, api, id)
	if kept.Spec.ManagedSignatures.SetID != oldSet.ID {
		t.Fatalf("policy switched despite a blocked request getting through: %s", kept.Spec.ManagedSignatures.SetID)
	}
	if kept.RuleSetWatch == nil || kept.RuleSetWatch.State != "kept" || kept.RuleSetWatch.Latest == nil || !strings.Contains(kept.RuleSetWatch.Latest.Reason, "blocked today would get through") {
		t.Fatalf("kept state wrong: %+v / %+v", kept.RuleSetWatch, kept.RuleSetWatch.Latest)
	}
}

// TestPolicyRuleSetWatchAutoStartsWhenNewerSetAppears covers the opt-in
// staying on while no newer set is bundled: a newer bundled set starts
// watching automatically with an audit entry.
func TestPolicyRuleSetWatchAutoStartsWhenNewerSetAppears(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-auto", "REQUEST-999-WATCH-AUTO.conf", "SecRuleRemoveById 942100\n")
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	id := testPolicyWithOldSet(t, api, site, bundled, "Waiting watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	policy := readRuleSetWatchPolicy(t, api, id)
	if policy.RuleSetUpdate != nil {
		t.Fatalf("policy on the bundled set should have no update notice: %+v", policy.RuleSetUpdate)
	}
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{"enabled": true})
	if view.State != "waiting" || view.Latest != nil {
		t.Fatalf("watch with no newer set should wait: %+v", view)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_enabled"); n != 1 {
		t.Fatalf("policy.rule_set_watch_enabled audit rows = %d, want 1", n)
	}
	// Simulate a newer bundle: the policy is now on the older set.
	if _, e := a.db.Exec(ctx, "UPDATE policies SET spec=jsonb_set(spec,'{managed_signatures,set_id}',to_jsonb($2::text)) WHERE id=$1", id, oldSet.ID); e != nil {
		t.Fatal(e)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	a.advanceRuleSetWatches(ctx)
	started := readRuleSetWatchPolicy(t, api, id)
	if started.RuleSetWatch == nil || started.RuleSetWatch.State != "watching" || started.RuleSetWatch.Latest == nil {
		t.Fatalf("newer bundled set did not start watching automatically: %+v", started.RuleSetWatch)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_started"); n != 1 {
		t.Fatalf("policy.rule_set_watch_started audit rows = %d, want 1", n)
	}
}

// TestRuleSetWatchDecisionFlushesBufferedComparisons pins that a comparison
// recorded before the window ends is counted by the decision pass: the pass
// waits for the recorder, so a comparison still in the buffer cannot clear a
// switch.
func TestRuleSetWatchDecisionFlushesBufferedComparisons(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-flush", "REQUEST-999-WATCH-FLUSH.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Flushed watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	policy := readRuleSetWatchPolicy(t, api, id)
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 60, "min_compared_requests": 1, "allowed_result": "clean",
	})
	if view.State != "watching" || view.Latest == nil {
		t.Fatalf("watch did not start: %+v", view)
	}
	watchID := view.Latest.WatchID
	a.ruleSetWatchRecorder.record(ruleSetWatchRecord{watchID: watchID, policyID: id, method: "GET", path: "/flush", currentRuleIDs: []int64{}, candidateRuleIDs: []int64{}, candidateBlocked: true, changed: true})
	if _, e := a.db.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()-interval '1 second' WHERE id=$1", watchID); e != nil {
		t.Fatal(e)
	}
	a.advanceRuleSetWatches(ctx)
	kept := readRuleSetWatchPolicy(t, api, id)
	if kept.Spec.ManagedSignatures.SetID != oldSet.ID {
		t.Fatalf("policy switched while a comparison was still buffered: %s", kept.Spec.ManagedSignatures.SetID)
	}
	if kept.RuleSetWatch == nil || kept.RuleSetWatch.State != "kept" || kept.RuleSetWatch.Latest == nil || !strings.Contains(kept.RuleSetWatch.Latest.Reason, "newly blocked") {
		t.Fatalf("buffered comparison was not counted: %+v / %+v", kept.RuleSetWatch, kept.RuleSetWatch.Latest)
	}
}

// TestRuleSetWatchDecisionWaitsForUnconfirmedComparisons pins that a decision
// pass which cannot have its buffered comparisons confirmed leaves the window
// open instead of deciding on stale counters.
func TestRuleSetWatchDecisionWaitsForUnconfirmedComparisons(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-unconfirmed", "REQUEST-999-WATCH-UNCONFIRMED.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Unconfirmed watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	a.startRuleSetWatchRecorder(ctx)
	cancel()
	time.Sleep(20 * time.Millisecond)
	policy := readRuleSetWatchPolicy(t, api, id)
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 60, "min_compared_requests": 1, "allowed_result": "clean",
	})
	if view.State != "watching" || view.Latest == nil {
		t.Fatalf("watch did not start: %+v", view)
	}
	watchID := view.Latest.WatchID
	// A clean-looking row with one newly blocked comparison still buffered.
	if _, e := a.db.Exec(context.Background(), "UPDATE policy_rule_set_watches SET compared=1,newly_blocked=0,window_end=now()-interval '1 second' WHERE id=$1", watchID); e != nil {
		t.Fatal(e)
	}
	a.ruleSetWatchRecorder.record(ruleSetWatchRecord{watchID: watchID, policyID: id, method: "GET", path: "/unconfirmed", currentRuleIDs: []int64{}, candidateRuleIDs: []int64{}, candidateBlocked: true, changed: true})
	passCtx, passCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer passCancel()
	a.advanceRuleSetWatches(passCtx)
	still := readRuleSetWatchPolicy(t, api, id)
	if still.Spec.ManagedSignatures.SetID != oldSet.ID {
		t.Fatalf("decision pass switched while a comparison was unconfirmed: %s", still.Spec.ManagedSignatures.SetID)
	}
	if still.RuleSetWatch == nil || still.RuleSetWatch.State != "watching" {
		t.Fatalf("decision pass decided on stale counts: %+v", still.RuleSetWatch)
	}
}

// TestRuleSetWatchDroppedComparisonsRefuseTheSwitch pins that comparisons the
// recorder could not persist are written to the run, visible in the read, and
// refuse the switch.
func TestRuleSetWatchDroppedComparisonsRefuseTheSwitch(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-dropped", "REQUEST-999-WATCH-DROPPED.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Dropped watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	policy := readRuleSetWatchPolicy(t, api, id)
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 60, "min_compared_requests": 1, "allowed_result": "clean",
	})
	if view.State != "watching" || view.Latest == nil {
		t.Fatalf("watch did not start: %+v", view)
	}
	watchID := view.Latest.WatchID
	if _, e := a.db.Exec(ctx, "UPDATE policy_rule_set_watches SET compared=1 WHERE id=$1", watchID); e != nil {
		t.Fatal(e)
	}
	a.ruleSetWatchRecorder.countDrop(watchID)
	a.ruleSetWatchRecorder.countDrop(watchID)
	if !a.ruleSetWatchRecorder.write(ctx, a, []ruleSetWatchRecord{}) {
		t.Fatal("batch write of the dropped counts failed")
	}
	dropped := readRuleSetWatchPolicy(t, api, id)
	if dropped.RuleSetWatch == nil || dropped.RuleSetWatch.Latest == nil || dropped.RuleSetWatch.Latest.Dropped != 2 {
		t.Fatalf("dropped comparisons not reported on the run: %+v", dropped.RuleSetWatch)
	}
	if _, e := a.db.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()-interval '1 second' WHERE id=$1", watchID); e != nil {
		t.Fatal(e)
	}
	a.advanceRuleSetWatches(ctx)
	kept := readRuleSetWatchPolicy(t, api, id)
	if kept.Spec.ManagedSignatures.SetID != oldSet.ID {
		t.Fatalf("policy switched on an incomplete count: %s", kept.Spec.ManagedSignatures.SetID)
	}
	if kept.RuleSetWatch == nil || kept.RuleSetWatch.State != "kept" || kept.RuleSetWatch.Latest == nil || !strings.Contains(kept.RuleSetWatch.Latest.Reason, "2 comparisons were dropped") {
		t.Fatalf("kept watch state wrong: %+v / %+v", kept.RuleSetWatch, kept.RuleSetWatch.Latest)
	}
}

func startWatchingRuleSet(t *testing.T, api testAPI, id int64) int64 {
	t.Helper()
	policy := readRuleSetWatchPolicy(t, api, id)
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 60, "min_compared_requests": 1, "allowed_result": "clean",
	})
	if view.State != "watching" || view.Latest == nil {
		t.Fatalf("watch did not start: %+v", view)
	}
	return view.Latest.WatchID
}

func assertRuleSetWatchKeptOneDrop(t *testing.T, api testAPI, app *App, id int64, oldSetID string) {
	t.Helper()
	ctx := context.Background()
	var watchID int64
	if e := app.db.QueryRow(ctx, "SELECT id FROM policy_rule_set_watches WHERE policy_id=$1 AND status='watching' ORDER BY id DESC LIMIT 1", id).Scan(&watchID); e != nil {
		t.Fatal(e)
	}
	if _, e := app.db.Exec(ctx, "UPDATE policy_rule_set_watches SET compared=1 WHERE id=$1", watchID); e != nil {
		t.Fatal(e)
	}
	if _, e := app.db.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()-interval '1 second' WHERE id=$1", watchID); e != nil {
		t.Fatal(e)
	}
	app.advanceRuleSetWatches(ctx)
	kept := readRuleSetWatchPolicy(t, api, id)
	if kept.Spec.ManagedSignatures.SetID != oldSetID {
		t.Fatalf("policy switched while a dropped comparison was pending: %s", kept.Spec.ManagedSignatures.SetID)
	}
	if kept.RuleSetWatch == nil || kept.RuleSetWatch.State != "kept" || kept.RuleSetWatch.Latest == nil || kept.RuleSetWatch.Latest.Dropped != 1 || !strings.Contains(kept.RuleSetWatch.Latest.Reason, "1 comparison was dropped") {
		t.Fatalf("pending drop not counted by the decision: %+v / %+v", kept.RuleSetWatch, kept.RuleSetWatch.Latest)
	}
}

// TestRuleSetWatchDecisionCountsDropsFromAFailedBatch pins that a comparison
// whose batch write failed is not invisible to the decision pass: its pending
// drop count is written before the watch is decided, so the pass refuses the
// switch instead of deciding on the counts the failed batch left behind.
func TestRuleSetWatchDecisionCountsDropsFromAFailedBatch(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-failed-batch", "REQUEST-999-WATCH-FAILED.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Failed batch watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	watchID := startWatchingRuleSet(t, api, id)
	ended, cancelEnded := context.WithCancel(ctx)
	cancelEnded()
	failed := []ruleSetWatchRecord{{watchID: watchID, policyID: id, method: "GET", path: "/failed-batch", currentRuleIDs: []int64{}, candidateRuleIDs: []int64{}, candidateBlocked: true, changed: true}}
	if a.ruleSetWatchRecorder.write(ended, a, failed) {
		t.Fatal("batch write with an ended context succeeded")
	}
	assertRuleSetWatchKeptOneDrop(t, api, a, id, oldSet.ID)
}

// TestRuleSetWatchDecisionCountsBufferDrops pins that a comparison the full
// record buffer could not queue, counted as a pending drop, reaches the run
// before the decision pass reads the counters.
func TestRuleSetWatchDecisionCountsBufferDrops(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-buffer-drop", "REQUEST-999-WATCH-BUFFER.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Buffer drop watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	watchID := startWatchingRuleSet(t, api, id)
	a.ruleSetWatchRecorder.countDrop(watchID)
	assertRuleSetWatchKeptOneDrop(t, api, a, id, oldSet.ID)
}

// TestPolicyRuleSetWatchManualSwitchCancelsOpenWatch pins that switching a
// policy by hand closes its open watch and audits the stop.
func TestPolicyRuleSetWatchManualSwitchCancelsOpenWatch(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-manual", "REQUEST-999-WATCH-MANUAL.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Manual switch watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policy := readRuleSetWatchPolicy(t, api, id)
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 60, "min_compared_requests": 50, "allowed_result": "clean",
	})
	if view.State != "watching" || view.Latest == nil {
		t.Fatalf("watch did not start: %+v", view)
	}
	var switched struct {
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(api.call("POST", fmt.Sprintf("/api/policies/%d/rule-set/switch", id), map[string]any{"revision": policy.Revision}, 200), &switched); e != nil {
		t.Fatal(e)
	}
	after := readRuleSetWatchPolicy(t, api, id)
	if after.Spec.ManagedSignatures.SetID != bundled.ID {
		t.Fatalf("manual switch did not select the bundled set: %s", after.Spec.ManagedSignatures.SetID)
	}
	if after.RuleSetWatch == nil || after.RuleSetWatch.Latest == nil || after.RuleSetWatch.Latest.Status != "cancelled" || after.RuleSetWatch.Latest.Reason != "Policy switched manually" {
		t.Fatalf("manual switch left the watch open: %+v", after.RuleSetWatch)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_stopped"); n != 1 {
		t.Fatalf("policy.rule_set_watch_stopped audit rows = %d, want 1", n)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_switched"); n != 0 {
		t.Fatalf("manual switch must not audit an automatic switch: %d", n)
	}
}

// TestPolicyRuleSetWatchPolicyChangeCancelsOpenWatch pins that a watch whose
// policy no longer matches the watched source set is cancelled with an audit
// entry instead of deciding on another set's traffic.
func TestPolicyRuleSetWatchPolicyChangeCancelsOpenWatch(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-changed", "REQUEST-999-WATCH-CHANGED.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Changed watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policy := readRuleSetWatchPolicy(t, api, id)
	view := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{
		"enabled": true, "window_minutes": 60, "min_compared_requests": 1, "allowed_result": "clean",
	})
	if view.State != "watching" || view.Latest == nil {
		t.Fatalf("watch did not start: %+v", view)
	}
	if _, e := a.db.Exec(ctx, "UPDATE policies SET spec=jsonb_set(spec,'{managed_signatures,set_id}',to_jsonb($2::text)) WHERE id=$1", id, bundled.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()-interval '1 second' WHERE policy_id=$1 AND status='watching'", id); e != nil {
		t.Fatal(e)
	}
	a.advanceRuleSetWatches(ctx)
	after := readRuleSetWatchPolicy(t, api, id)
	if after.RuleSetWatch == nil || after.RuleSetWatch.Latest == nil || after.RuleSetWatch.Latest.Status != "cancelled" || after.RuleSetWatch.Latest.Reason != "Policy changed while watching" {
		t.Fatalf("changed policy did not cancel its watch: %+v", after.RuleSetWatch)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_stopped"); n != 1 {
		t.Fatalf("policy.rule_set_watch_stopped audit rows = %d, want 1", n)
	}
}

// TestPolicyRuleSetWatchRollbackLeavesDisabledSettingOff pins that returning
// to the previous set only turns an enabled watch setting off: one the
// operator already turned off stays off, with no rollback reason or audit
// entry for a rollback that disabled nothing.
func TestPolicyRuleSetWatchRollbackLeavesDisabledSettingOff(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-rollback-off", "REQUEST-999-WATCH-RB-OFF.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Rollback off watch policy")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.startRuleSetWatchRecorder(ctx)
	policy := readRuleSetWatchPolicy(t, api, id)
	var switched struct {
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(api.call("POST", fmt.Sprintf("/api/policies/%d/rule-set/switch", id), map[string]any{"revision": policy.Revision}, 200), &switched); e != nil {
		t.Fatal(e)
	}
	// On the bundled set the opt-in waits for a newer set, then is turned off
	// before anything watched: the read state goes back to off.
	policy = readRuleSetWatchPolicy(t, api, id)
	waiting := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{"enabled": true})
	if waiting.State != "waiting" || waiting.Latest != nil {
		t.Fatalf("opt-in on the bundled set should wait: %+v", waiting)
	}
	policy = readRuleSetWatchPolicy(t, api, id)
	off := putRuleSetWatch(t, api, id, policy.Revision, map[string]any{"enabled": false})
	if off.Enabled || off.State != "off" || off.DisabledReason != "" {
		t.Fatalf("turned-off setting wrong: %+v", off)
	}
	current := readRuleSetWatchPolicy(t, api, id)
	api.call("POST", fmt.Sprintf("/api/policies/%d/rule-set/rollback", id), map[string]any{"revision": current.Revision}, 200)
	after := readRuleSetWatchPolicy(t, api, id)
	if after.Spec.ManagedSignatures.SetID != oldSet.ID {
		t.Fatalf("rollback did not return to the old set: %s", after.Spec.ManagedSignatures.SetID)
	}
	if after.RuleSetWatch == nil || after.RuleSetWatch.Enabled || after.RuleSetWatch.DisabledReason != "" || after.RuleSetWatch.State != "off" {
		t.Fatalf("rollback rewrote an already-off setting: %+v", after.RuleSetWatch)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_watch_disabled"); n != 0 {
		t.Fatalf("rollback audited disabling an already-off setting: %d", n)
	}
}
