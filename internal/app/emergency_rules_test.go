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

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func emergencyPathRule(site int64, name, prefix, action string) RuleSpec {
	rule := probeRule("path", "", "prefix", prefix)
	rule.Name = name
	rule.Scope.SiteID = site
	rule.Action = action
	rule.TTLSeconds = 3600
	return rule
}

func proposeEmergencyRule(t *testing.T, api testAPI, rule RuleSpec) int64 {
	t.Helper()
	return mustID(t, api.call("POST", "/api/rules", rule, 200))
}

func attachEmergencyRule(t *testing.T, api testAPI, site, rule int64, ttl int) int64 {
	t.Helper()
	return mustID(t, api.call("POST", "/api/emergency-rules", map[string]any{"site_id": site, "rule_id": rule, "ttl_seconds": ttl, "reason": "test emergency rule"}, 200))
}

func emergencyViewList(t *testing.T, api testAPI, site int64) []emergencyRuleView {
	t.Helper()
	var rows []emergencyRuleView
	path := "/api/emergency-rules"
	if site > 0 {
		path += fmt.Sprintf("?site_id=%d", site)
	}
	if e := json.Unmarshal(api.call("GET", path, nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	return rows
}

func emergencyBlockedByRule(event accessEvent, ruleID int64) bool {
	for _, result := range event.results {
		if result.RuleID == ruleID && result.Result == "matched" && result.Action == "block" {
			return true
		}
	}
	return false
}

func baselinePolicyBytes(t *testing.T, f temporaryFixture) (int64, []byte) {
	t.Helper()
	var revision int64
	var spec []byte
	if e := f.a.db.QueryRow(context.Background(), "SELECT revision,spec FROM policies WHERE id=$1", f.baseline).Scan(&revision, &spec); e != nil {
		t.Fatal(e)
	}
	return revision, spec
}

func TestEmergencyRuleAppliesOverBaselinePolicyAndIsIsolated(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	revisionBefore, specBefore := baselinePolicyBytes(t, f)
	ruleID := proposeEmergencyRule(t, f.api, emergencyPathRule(f.siteA, "Virtual patch", "/app/rest/users/", "block"))
	entryID := attachEmergencyRule(t, f.api, f.siteA, ruleID, 900)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	attack, event := temporaryProbe(t, f.a, "bound.test", "203.0.113.50", "/app/rest/users/id:1/tokens/RPC2")
	if attack.Code != http.StatusForbidden || !event.blocked || !emergencyBlockedByRule(event, ruleID) {
		t.Fatalf("attack not blocked by emergency rule: code=%d blocked=%v results=%+v", attack.Code, event.blocked, event.results)
	}
	legit, legitEvent := temporaryProbe(t, f.a, "bound.test", "198.51.100.20", "/products")
	if legit.Code != 200 || legitEvent.blocked {
		t.Fatalf("legitimate client blocked: code=%d", legit.Code)
	}
	other, otherEvent := temporaryProbe(t, f.a, "other.test", "203.0.113.50", "/app/rest/users/id:1/tokens/RPC2")
	if other.Code != 200 || otherEvent.blocked {
		t.Fatalf("another application was affected: code=%d", other.Code)
	}
	revisionAfter, specAfter := baselinePolicyBytes(t, f)
	if revisionAfter != revisionBefore || string(specAfter) != string(specBefore) {
		t.Fatal("emergency rule changed the assigned policy revision or community selection")
	}
	rows := emergencyViewList(t, f.api, f.siteA)
	if len(rows) != 1 || rows[0].ID != entryID || rows[0].RuleID != ruleID || rows[0].RuleName != "Virtual patch" || rows[0].Status != "active" || rows[0].RemainingSeconds <= 0 || rows[0].CreatedBy != "admin" || rows[0].Warning {
		t.Fatalf("unexpected list view: %+v", rows)
	}
	if other := emergencyViewList(t, f.api, f.siteB); len(other) != 0 {
		t.Fatalf("other application saw rows: %+v", other)
	}
	if n := adminAuditCount(t, f.a, "emergency_rule.created"); n != 1 {
		t.Fatalf("created audit rows = %d", n)
	}
}

func TestEmergencyRuleLimitAndDuplicateRejection(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	attached := make([]int64, 0, maxActiveEmergencyRules)
	for i := 0; i < maxActiveEmergencyRules; i++ {
		rule := proposeEmergencyRule(t, f.api, emergencyPathRule(f.siteA, fmt.Sprintf("Guard %d", i), fmt.Sprintf("/guard/%d", i), "block"))
		attachEmergencyRule(t, f.api, f.siteA, rule, 900)
		attached = append(attached, rule)
	}
	body := f.api.call("POST", "/api/emergency-rules", map[string]any{"site_id": f.siteA, "rule_id": attached[0], "ttl_seconds": 900, "reason": "duplicate"}, 409)
	if !strings.Contains(string(body), "already an active emergency rule") {
		t.Fatalf("duplicate refusal message = %s", body)
	}
	extra := proposeEmergencyRule(t, f.api, emergencyPathRule(f.siteA, "Guard extra", "/guard/extra", "block"))
	body = f.api.call("POST", "/api/emergency-rules", map[string]any{"site_id": f.siteA, "rule_id": extra, "ttl_seconds": 900, "reason": "over limit"}, 409)
	if !strings.Contains(string(body), fmt.Sprintf("emergency rule limit reached for this application (%d active)", maxActiveEmergencyRules)) {
		t.Fatalf("limit refusal message = %s", body)
	}
	// Another application keeps its own budget.
	otherRule := proposeEmergencyRule(t, f.api, emergencyPathRule(f.siteB, "Other app guard", "/guard", "block"))
	attachEmergencyRule(t, f.api, f.siteB, otherRule, 900)
}

func TestEmergencyRuleAttachedRuleIsNotMovedRolledBackOrDeleted(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ctx := context.Background()
	spec := emergencyPathRule(f.siteB, "Cross-site virtual patch", "/patch", "block")
	ruleID := proposeEmergencyRule(t, f.api, spec)
	spec.Scope.SiteID = f.siteA
	f.api.call("PUT", fmt.Sprintf("/api/rules/%d", ruleID), spec, 200)
	entryID := attachEmergencyRule(t, f.api, f.siteA, ruleID, 900)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	moved := spec
	moved.Scope.SiteID = f.siteB
	body := f.api.call("PUT", fmt.Sprintf("/api/rules/%d", ruleID), moved, 409)
	if !strings.Contains(string(body), "rule is attached to an active emergency rule") {
		t.Fatalf("move refusal message = %s", body)
	}
	body = f.api.call("POST", fmt.Sprintf("/api/rules/%d/rollback", ruleID), map[string]any{}, 409)
	if !strings.Contains(string(body), "rule is attached to an active emergency rule") {
		t.Fatalf("rollback refusal message = %s", body)
	}
	body = f.api.call("DELETE", fmt.Sprintf("/api/rules/%d", ruleID), nil, 409)
	if !strings.Contains(string(body), "rule is attached to an active emergency rule") {
		t.Fatalf("delete refusal message = %s", body)
	}
	if site := scopeBodyRuleSite(t, f.a, ruleID); site != f.siteA {
		t.Fatalf("rule moved to application %d after refused changes", site)
	}
	if e := f.a.refresh(ctx); e != nil {
		t.Fatalf("refresh after refused changes: %v", e)
	}
	blocked, event := temporaryProbe(t, f.a, "bound.test", "198.51.100.20", "/patch/page")
	if blocked.Code != http.StatusForbidden || !emergencyBlockedByRule(event, ruleID) {
		t.Fatalf("attached emergency rule stopped blocking: code=%d results=%+v", blocked.Code, event.results)
	}
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/cancel", entryID), map[string]any{}, 200)
	f.api.call("POST", fmt.Sprintf("/api/rules/%d/rollback", ruleID), map[string]any{}, 200)
	if site := scopeBodyRuleSite(t, f.a, ruleID); site != f.siteB {
		t.Fatalf("rollback after cancel left the rule on application %d", site)
	}
	if e := f.a.refresh(ctx); e != nil {
		t.Fatalf("refresh after rollback to another application: %v", e)
	}
	f.api.call("DELETE", fmt.Sprintf("/api/rules/%d", ruleID), nil, 200)
}

func TestEmergencyRuleExtendMakePermanentAndCancel(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ruleID := proposeEmergencyRule(t, f.api, emergencyPathRule(f.siteA, "Source block", "/guarded", "block"))
	entryID := attachEmergencyRule(t, f.api, f.siteA, ruleID, 600)
	first := emergencyViewList(t, f.api, f.siteA)[0]
	if first.ExpiresAt == nil {
		t.Fatal("active entry has no expiry")
	}
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/extend", entryID), map[string]any{"ttl_seconds": 86401}, 400)
	extended := f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/extend", entryID), map[string]any{"ttl_seconds": 3600}, 200)
	var extendResult struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if e := json.Unmarshal(extended, &extendResult); e != nil || !extendResult.ExpiresAt.After(*first.ExpiresAt) {
		t.Fatalf("extend result = %s err=%v", extended, e)
	}
	if n := adminAuditCount(t, f.a, "emergency_rule.extended"); n != 1 {
		t.Fatalf("extended audit rows = %d", n)
	}
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/make-permanent", entryID), map[string]any{}, 200)
	if n := adminAuditCount(t, f.a, "emergency_rule.made_permanent"); n != 1 {
		t.Fatalf("made_permanent audit rows = %d", n)
	}
	permanent := emergencyViewList(t, f.api, f.siteA)[0]
	if permanent.Status != "permanent" || !permanent.Permanent || permanent.ExpiresAt != nil || permanent.RemainingSeconds != 0 {
		t.Fatalf("permanent view = %+v", permanent)
	}
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	blocked, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.20", "/guarded/page")
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("permanent entry not enforced: %d", blocked.Code)
	}
	body := f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/extend", entryID), map[string]any{"ttl_seconds": 600}, 409)
	if !strings.Contains(string(body), "permanent") {
		t.Fatalf("extend permanent message = %s", body)
	}
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/make-permanent", entryID), map[string]any{}, 409)
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/cancel", entryID), map[string]any{}, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	allowed, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.20", "/guarded/page")
	if allowed.Code != 200 {
		t.Fatalf("cancelled emergency rule still enforced: %d", allowed.Code)
	}
	if n := adminAuditCount(t, f.a, "emergency_rule.cancelled"); n != 1 {
		t.Fatalf("cancelled audit rows = %d", n)
	}
	if rows := emergencyViewList(t, f.api, f.siteA); len(rows) != 1 || rows[0].Status != "cancelled" {
		t.Fatalf("cancelled view = %+v", rows)
	}
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/cancel", entryID), map[string]any{}, 409)
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/extend", entryID), map[string]any{"ttl_seconds": 600}, 409)
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/make-permanent", entryID), map[string]any{}, 409)
}

func emergencyAlerts(t *testing.T, f temporaryFixture) []alertEvent {
	t.Helper()
	var alerts []alertEvent
	if e := json.Unmarshal(f.api.call("GET", "/api/alerts", nil, 200), &alerts); e != nil {
		t.Fatal(e)
	}
	return alerts
}

func TestEmergencyRuleWarningAndExpirySweep(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ctx := context.Background()
	ruleID := proposeEmergencyRule(t, f.api, emergencyPathRule(f.siteA, "Expiring patch", "/expiring", "block"))
	entryID := attachEmergencyRule(t, f.api, f.siteA, ruleID, 600)
	var before time.Time
	if e := f.a.db.QueryRow(ctx, "SELECT expires_at FROM emergency_rules WHERE id=$1", entryID).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if count, e := f.a.warnExpiringEmergencyRules(ctx); e != nil || count != 0 {
		t.Fatalf("early warning sweep = %d, %v", count, e)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE emergency_rules SET warning_at=now()-interval '1 second' WHERE id=$1", entryID); e != nil {
		t.Fatal(e)
	}
	if count, e := f.a.warnExpiringEmergencyRules(ctx); e != nil || count != 1 {
		t.Fatalf("warning sweep = %d, %v", count, e)
	}
	alerts := emergencyAlerts(t, f)
	if len(alerts) != 1 || alerts[0].Kind != "emergency_rule_expiring" || alerts[0].Severity != "warning" || alerts[0].SiteID != f.siteA || !strings.Contains(alerts[0].Details, "expires at") {
		t.Fatalf("warning alert = %+v", alerts)
	}
	if rows := emergencyViewList(t, f.api, f.siteA); len(rows) != 1 || !rows[0].Warning {
		t.Fatalf("list warning flag = %+v", rows)
	}
	if count, e := f.a.warnExpiringEmergencyRules(ctx); e != nil || count != 0 {
		t.Fatalf("duplicate warning sweep = %d, %v", count, e)
	}
	if alerts = emergencyAlerts(t, f); len(alerts) != 1 {
		t.Fatalf("warning duplicated: %+v", alerts)
	}
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/extend", entryID), map[string]any{"ttl_seconds": 600}, 200)
	var warnedAt *time.Time
	var warningAt time.Time
	if e := f.a.db.QueryRow(ctx, "SELECT warned_at,warning_at FROM emergency_rules WHERE id=$1", entryID).Scan(&warnedAt, &warningAt); e != nil {
		t.Fatal(e)
	}
	if warnedAt != nil || !warningAt.After(time.Now()) {
		t.Fatalf("extend did not reset the warning window: warned=%v warning_at=%v", warnedAt, warningAt)
	}
	if count, e := f.a.warnExpiringEmergencyRules(ctx); e != nil || count != 0 {
		t.Fatalf("post-extend warning sweep = %d, %v", count, e)
	}
	expireEmergencyEntry(t, &f, entryID)
}

func expireEmergencyEntry(t *testing.T, f *temporaryFixture, entryID int64) {
	t.Helper()
	ctx := context.Background()
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE emergency_rules SET expires_at=now()-interval '1 second' WHERE id=$1", entryID); e != nil {
		t.Fatal(e)
	}
	snapshot := f.a.active.Load()
	for n := range snapshot.emergencyRules[f.siteA] {
		if snapshot.emergencyRules[f.siteA][n].ID == entryID {
			snapshot.emergencyRules[f.siteA][n].ExpiresAt = time.Now().Add(-time.Second)
		}
	}
	stopped, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.20", "/expiring/page")
	if stopped.Code != 200 {
		t.Fatalf("expired entry matched before refresh: %d", stopped.Code)
	}
	count, e := f.a.expireEmergencyRules(ctx)
	if e != nil || count != 1 {
		t.Fatalf("expiry sweep = %d, %v", count, e)
	}
	if n := adminAuditCount(t, f.a, "emergency_rule.expired"); n != 1 {
		t.Fatalf("expired audit rows = %d", n)
	}
	if again, e := f.a.expireEmergencyRules(ctx); e != nil || again != 0 {
		t.Fatalf("second expiry sweep = %d, %v", again, e)
	}
	if rows := emergencyViewList(t, f.api, f.siteA); len(rows) != 1 || rows[0].Status != "expired" {
		t.Fatalf("expired view = %+v", rows)
	}
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/extend", entryID), map[string]any{"ttl_seconds": 600}, 409)
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/cancel", entryID), map[string]any{}, 409)
}

func TestEmergencyRuleNeverAffectsManagementAccess(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ruleID := proposeEmergencyRule(t, f.api, emergencyPathRule(f.siteA, "Block all paths", "/", "block"))
	entryID := attachEmergencyRule(t, f.api, f.siteA, ruleID, 900)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	public, _ := temporaryProbe(t, f.a, "bound.test", "127.0.0.1", "/")
	if public.Code != http.StatusForbidden {
		t.Fatalf("public application should be blocked: %d", public.Code)
	}
	for _, path := range []string{"/livez", "/api/setup", "/"} {
		req, e := http.NewRequestWithContext(context.Background(), "GET", f.server.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		e = res.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != 200 {
			t.Fatalf("management GET %s returned %d while emergency rule active", path, res.StatusCode)
		}
	}
	fresh := adminClient(t, f.server)
	if login := adminLogin(t, fresh, "admin", "temporary block test password"); login["csrf"] == nil {
		t.Fatal("management sign-in failed while emergency rule active")
	}
	f.api.call("GET", "/api/emergency-rules?site_id="+fmt.Sprint(f.siteA), nil, 200)
	f.api.call("POST", "/api/administrators", map[string]any{"username": "viewer", "password": "viewer temporary password", "role": "read_only"}, 201)
	viewer := adminClient(t, f.server)
	viewerLogin := adminLogin(t, viewer, "viewer", "viewer temporary password")
	viewerCSRF, ok := viewerLogin["csrf"].(string)
	if !ok {
		t.Fatal("viewer login missing csrf")
	}
	viewer.csrf = viewerCSRF
	viewer.call("GET", "/api/emergency-rules", nil, 200)
	viewer.call("POST", "/api/emergency-rules", map[string]any{"site_id": f.siteB, "rule_id": ruleID, "ttl_seconds": 60, "reason": "denied"}, 403)
	viewer.call("POST", fmt.Sprintf("/api/emergency-rules/%d/cancel", entryID), map[string]any{}, 403)
	f.api.call("POST", fmt.Sprintf("/api/emergency-rules/%d/cancel", entryID), map[string]any{}, 200)
}

func TestEmergencyRuleValidationWarningLeadAndMatcher(t *testing.T) {
	t.Parallel()
	valid := emergencyRuleInput{SiteID: 1, RuleID: 2, TTLSeconds: 60, Reason: "  live attack  "}
	normalized, e := normalizeEmergencyRuleInput(valid)
	if e != nil || normalized.Reason != "live attack" {
		t.Fatalf("normalize = %+v, %v", normalized, e)
	}
	for _, mutate := range []func(*emergencyRuleInput){
		func(v *emergencyRuleInput) { v.SiteID = 0 },
		func(v *emergencyRuleInput) { v.RuleID = 0 },
		func(v *emergencyRuleInput) { v.TTLSeconds = 59 },
		func(v *emergencyRuleInput) { v.TTLSeconds = 86401 },
		func(v *emergencyRuleInput) { v.Reason = "   " },
		func(v *emergencyRuleInput) { v.Reason = strings.Repeat("x", 501) },
	} {
		in := valid
		mutate(&in)
		if _, e := normalizeEmergencyRuleInput(in); e == nil {
			t.Fatalf("accepted invalid input: %+v", in)
		}
	}
	for ttl, want := range map[int]int{60: 30, 900: 450, 7200: 3600, 86400: 3600} {
		if got := emergencyRuleWarningLead(ttl); got != want {
			t.Fatalf("warning lead(%d) = %d, want %d", ttl, got, want)
		}
	}
	now := time.Now()
	timed := compiledEmergencyRule{ExpiresAt: now.Add(time.Minute)}
	if !timed.activeAt(now) || timed.activeAt(now.Add(2*time.Minute)) {
		t.Fatal("timed entry activity window wrong")
	}
	permanent := compiledEmergencyRule{Permanent: true}
	if !permanent.activeAt(now.Add(1000 * time.Hour)) {
		t.Fatal("permanent entry expired")
	}
	blocking := compiledEmergencyRule{Rule: mustCompileRule(t, emergencyPathRule(1, "Patch", "/secret", "block")), RuleID: 9, ExpiresAt: now.Add(time.Minute)}
	get := func(field, _ string) Fact {
		if field == "path" {
			return Fact{State: "present", Values: []string{"/secret/page"}}
		}
		return Fact{State: "missing"}
	}
	results, blocked := evaluateEmergencyRules([]compiledEmergencyRule{blocking}, get, now)
	if !blocked || len(results) != 1 || results[0].RuleID != 9 || results[0].Result != "matched" || results[0].Group != "emergency" {
		t.Fatalf("evaluate blocking entry = %+v blocked=%v", results, blocked)
	}
	if _, blocked := evaluateEmergencyRules([]compiledEmergencyRule{blocking}, get, now.Add(2*time.Minute)); blocked {
		t.Fatal("expired entry still blocked")
	}
	observing := blocking
	observing.Rule = mustCompileRule(t, emergencyPathRule(1, "Patch", "/secret", "observe"))
	if _, blocked := evaluateEmergencyRules([]compiledEmergencyRule{observing}, get, now); blocked {
		t.Fatal("observe entry blocked")
	}
}

func TestEmergencyRuleSnapshotCacheRestoresOverlay(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cfg := Config{Key: make([]byte, 32), KeyID: "primary", DatabaseURL: "postgres://emergency-cache-test"}
	a := &App{cfg: cfg}
	compiled := mustCompileRule(t, emergencyPathRule(2, "Cached patch", "/secret", "block"))
	compiled.ID = 11
	entry := compiledEmergencyRule{ID: 5, SiteID: 2, RuleID: 11, Rule: compiled, ExpiresAt: now.Add(time.Hour)}
	sealed, e := a.archiveSnapshot(&snapshot{version: 2, emergencyRules: map[int64][]compiledEmergencyRule{2: {entry}}}, now)
	if e != nil {
		t.Fatal(e)
	}
	restored, e := a.decodeSnapshot(sealed, now)
	if e != nil {
		t.Fatal(e)
	}
	entries := restored.emergencyRules[2]
	if len(entries) != 1 || entries[0].ID != 5 || entries[0].RuleID != 11 || entries[0].Rule.Spec.Name != "Cached patch" {
		t.Fatalf("cached emergency rule lost: %+v", entries)
	}
	get := func(field, _ string) Fact {
		if field == "path" {
			return Fact{State: "present", Values: []string{"/secret/x"}}
		}
		return Fact{State: "missing"}
	}
	if _, blocked := evaluateEmergencyRules(entries, get, now); !blocked {
		t.Fatal("restored emergency rule does not block")
	}
}

func TestEmergencyRuleExplanationMatchesLiveTraffic(t *testing.T) {
	t.Parallel()
	f := newExplainFixture(t)
	compiled := mustCompileRule(t, emergencyPathRule(1, "Emergency patch", "/emergency", "block"))
	compiled.ID = 55
	entry := compiledEmergencyRule{ID: 3, SiteID: 1, RuleID: 55, Rule: compiled, ExpiresAt: time.Now().Add(time.Hour)}
	f.snapshot.emergencyRules = map[int64][]compiledEmergencyRule{1: {entry}}
	status, event := liveExplainProbe(t, f.app, "/emergency/action", "203.0.113.9")
	if status != http.StatusForbidden || !event.blocked || !emergencyBlockedByRule(event, 55) {
		t.Fatalf("live emergency rule: %d blocked=%v results=%+v", status, event.blocked, event.results)
	}
	explained := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/emergency/action", ClientIP: "203.0.113.9"}})
	if explained.Decision != "block" || explained.Layer != "emergency_rule" || explained.Status != http.StatusForbidden || !hasExplanationLayer(explained, "emergency_rule", "block") || !hasExplanationRule(explained, 55, "Emergency patch") {
		t.Fatalf("explanation emergency rule: %+v", explained)
	}
	allowed, allowedEvent := liveExplainProbe(t, f.app, "/allowed", "203.0.113.9")
	if allowed != http.StatusOK || allowedEvent.blocked {
		t.Fatalf("live other path: %d blocked=%v", allowed, allowedEvent.blocked)
	}
	unblocked := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/allowed", ClientIP: "203.0.113.9"}})
	if unblocked.Decision != "allow" || hasExplanationLayer(unblocked, "emergency_rule", "block") {
		t.Fatalf("explanation other path: %+v", unblocked)
	}
}

func emergencyMCPClient(t *testing.T, f temporaryFixture) (*mcp.ClientSession, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	obj := mustID(t, f.api.call("POST", "/api/address-objects", map[string]string{"name": "Agent loopback", "value": "127.0.0.1"}, 200))
	var key struct {
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(f.api.call("POST", "/api/agent-keys", map[string]any{"name": "Emergency rule agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read", "draft", "enforce"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	f.api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	mcpServer := httptest.NewTLSServer(f.a.Management())
	transport := &http.Client{Transport: agentTestTransport{mcpServer.Client().Transport, key.Secret}}
	mc := mcp.NewClient(&mcp.Implementation{Name: "emergency-rule-test", Version: "1"}, nil)
	session, e := mc.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: mcpServer.URL + "/mcp", HTTPClient: transport}, nil)
	if e != nil {
		t.Fatal(e)
	}
	return session, func() {
		session.Close()
		mcpServer.Close()
		cancel()
	}
}

func TestEmergencyRuleMCPSimulationAndApply(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session, closeServer := emergencyMCPClient(t, f)
	defer closeServer()
	proposed, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "propose_rule", Arguments: map[string]any{"input": emergencyPathRule(f.siteA, "MCP virtual patch", "/app/rest/users/", "block")}})
	if e != nil || proposed.IsError {
		t.Fatalf("propose_rule failed: %v %s", e, temporaryToolError(proposed))
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if e := json.Unmarshal([]byte(temporaryToolText(t, proposed)), &created); e != nil || created.ID == 0 {
		t.Fatalf("propose_rule result: %v %s", e, temporaryToolText(t, proposed))
	}
	input := map[string]any{"site_id": f.siteA, "rule_id": created.ID, "ttl_seconds": 900, "reason": "MCP virtual patch"}
	simulation, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "simulate_rule_impact", Arguments: map[string]any{
		"method": "POST", "path": "/api/emergency-rules", "input": input,
		"test_payloads": []any{
			map[string]any{"host": "bound.test", "path": "/app/rest/users/id:1/tokens/RPC2", "client_ip": "203.0.113.50", "expected": "block"},
			map[string]any{"host": "bound.test", "path": "/products", "client_ip": "198.51.100.20", "expected": "allow"},
		},
	}})
	if e != nil || simulation.IsError {
		t.Fatalf("simulation rejected: %v %s", e, temporaryToolError(simulation))
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(temporaryToolText(t, simulation)), &summary); e != nil {
		t.Fatal(e)
	}
	if summary.ID == "" || !summary.Eligible || len(summary.Harness) != 2 || !summary.Harness[0].Passed || !summary.Harness[1].Passed {
		t.Fatalf("simulation did not prove block and allow: %+v", summary)
	}
	applied, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "management_operation", Arguments: map[string]any{"method": "POST", "path": "/api/emergency-rules", "input": input, "simulation_id": summary.ID}})
	if e != nil || applied.IsError {
		t.Fatalf("apply failed: %v %s", e, temporaryToolError(applied))
	}
	_ = f.api.call("GET", fmt.Sprintf("/api/emergency-rules?site_id=%d", f.siteA), nil, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	attack, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.50", "/app/rest/users/id:1/tokens/RPC2")
	legit, _ := temporaryProbe(t, f.a, "bound.test", "198.51.100.20", "/products")
	if attack.Code != http.StatusForbidden || legit.Code != 200 {
		t.Fatalf("applied emergency rule results: attack=%d legit=%d", attack.Code, legit.Code)
	}
	if n := adminAuditCount(t, f.a, "emergency_rule.created"); n != 1 {
		t.Fatalf("created audit rows = %d", n)
	}
}
