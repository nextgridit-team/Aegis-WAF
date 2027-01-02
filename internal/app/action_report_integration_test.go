package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// actionReportOf reads one action report through the management API.
func actionReportOf(t *testing.T, api testAPI, kind string, id int64) (actionReportResponse, []byte) {
	t.Helper()
	body := api.call("GET", fmt.Sprintf("/api/action-report?kind=%s&id=%d", kind, id), nil, 200)
	var out actionReportResponse
	if e := json.Unmarshal(body, &out); e != nil {
		t.Fatalf("action report is not JSON: %v: %.300s", e, body)
	}
	return out, body
}

// reportBlockSeed is one temporary block row with an explicit period.
type reportBlockSeed struct {
	site       int64
	cidrs      []string
	pathPrefix string
	start, end time.Time
}

// seedReportBlock inserts one temporary block row.
func seedReportBlock(t *testing.T, a *App, spec reportBlockSeed) int64 {
	t.Helper()
	var id int64
	if e := a.db.QueryRow(t.Context(), `INSERT INTO temporary_blocks(site_id,source_cidrs,path_prefix,reason,created_by,created_at,expires_at)
		VALUES($1,$2,$3,'Synthetic report block','operator',$4,$5) RETURNING id`, spec.site, spec.cidrs, spec.pathPrefix, spec.start, spec.end).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}

// reportRuleSeed is one custom rule row.
type reportRuleSeed struct {
	site    int64
	name    string
	enabled bool
	expires *time.Time
	updated time.Time
}

// seedReportRule inserts one custom rule row.
func seedReportRule(t *testing.T, a *App, spec reportRuleSeed) int64 {
	t.Helper()
	raw := fmt.Sprintf(`{"schema_version":1,"name":%q,"scope":{"site_id":%d},"all":[],"action":"block","ttl_seconds":600}`, spec.name, spec.site)
	var id int64
	if e := a.db.QueryRow(t.Context(), `INSERT INTO rules(site_id,spec,enabled,expires_at,updated_at) VALUES($1,$2::jsonb,$3,$4,$5) RETURNING id`, spec.site, raw, spec.enabled, spec.expires, spec.updated).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}

// reportAccess is one recorded request for the action report tests.
type reportAccess struct {
	site      int64
	at        time.Time
	peer      string
	pathClass string
	status    int
	blocked   bool
	signals   []string
	results   []RuleResult
}

// reportEvent builds one recorded request for the action report tests.
func reportEvent(spec reportAccess) accessEvent {
	source := "upstream"
	if spec.blocked {
		source = "waf"
	}
	return accessEvent{site: spec.site, at: spec.at, method: "GET", host: "report.example.com", status: spec.status, blocked: spec.blocked, peer: spec.peer, pathClass: spec.pathClass, signals: spec.signals, results: spec.results, responseSource: source}
}

func TestActionReportTemporaryBlockHitsOnlyAttack(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Report attack app")
	now := time.Now()
	start, end := now.Add(-10*time.Minute), now.Add(-5*time.Minute)
	blockID := seedReportBlock(t, f.a, reportBlockSeed{site: site, cidrs: []string{"203.0.113.0/24"}, pathPrefix: "/admin", start: start, end: end})
	blocked := []string{"temporary_block"}
	events := []accessEvent{
		reportEvent(reportAccess{site: site, at: now.Add(-time.Hour), peer: "198.51.100.1", pathClass: "/home", status: 200}),
		reportEvent(reportAccess{site: site, at: now.Add(-9 * time.Minute), peer: "203.0.113.5", pathClass: "/admin/{id}", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-8 * time.Minute), peer: "203.0.113.5", pathClass: "/admin/{id}", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.5", pathClass: "/admin/{id}", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-7 * time.Minute), peer: "203.0.113.6", pathClass: "/admin/{id}", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.6", pathClass: "/admin/{id}", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "198.51.100.7", pathClass: "/admin/{id}", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.5", pathClass: "/public", status: 403, blocked: true, signals: blocked}),
	}
	if e := f.a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	got, body := actionReportOf(t, f.api, actionReportKindTemporaryBlock, blockID)
	if len(body) > actionReportByteBudget {
		t.Fatalf("action report is %d bytes, want at most %d", len(body), actionReportByteBudget)
	}
	if got.Action.Status != "expired" || got.Action.EndedAt == nil || got.Action.SiteID != site || got.Action.SiteName != "Report attack app" {
		t.Fatalf("action = %+v", got.Action)
	}
	if got.Refused.Requests != 5 || got.Refused.Addresses != 2 || got.Refused.FirstAt == nil || got.Refused.LastAt == nil {
		t.Fatalf("refused = %+v", got.Refused)
	}
	if len(got.Refused.Paths) != 1 || got.Refused.Paths[0].PathClass != "/admin/{id}" || got.Refused.Paths[0].Requests != 5 || got.Refused.PathsTruncated {
		t.Fatalf("paths = %+v truncated=%v", got.Refused.Paths, got.Refused.PathsTruncated)
	}
	if len(got.Refused.Applications) != 1 || got.Refused.Applications[0].SiteID != site || got.Refused.Applications[0].Refused != 5 {
		t.Fatalf("applications = %+v", got.Refused.Applications)
	}
	if got.LooksLikeNormalVisitor.Addresses != 0 || got.CameBack.WhileActiveAddresses != 0 || got.CameBack.AfterEndAddresses != 0 {
		t.Fatalf("visitor/came-back = %+v %+v", got.LooksLikeNormalVisitor, got.CameBack)
	}
	if !got.LogsCoverage.Complete || got.Result.Decision != "keep" {
		t.Fatalf("coverage/result = %+v %+v", got.LogsCoverage, got.Result)
	}
}

func TestActionReportTemporaryBlockAlsoHitsVisitors(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Report visitors app")
	now := time.Now()
	start, end := now.Add(-10*time.Minute), now.Add(10*time.Minute)
	blockID := seedReportBlock(t, f.a, reportBlockSeed{site: site, cidrs: []string{"203.0.113.0/24"}, start: start, end: end})
	blocked := []string{"temporary_block"}
	events := []accessEvent{
		reportEvent(reportAccess{site: site, at: now.Add(-2 * time.Hour), peer: "203.0.113.9", pathClass: "/home", status: 200}),
		reportEvent(reportAccess{site: site, at: now.Add(-8 * time.Minute), peer: "203.0.113.9", pathClass: "/login", status: 403, blocked: true, signals: []string{"temporary_block", "application_session"}}),
		reportEvent(reportAccess{site: site, at: now.Add(-5 * time.Minute), peer: "203.0.113.9", pathClass: "/public", status: 200}),
		reportEvent(reportAccess{site: site, at: now.Add(-7 * time.Minute), peer: "203.0.113.10", pathClass: "/login", status: 200, signals: []string{"bot_challenge_passed"}}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.10", pathClass: "/login", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.20", pathClass: "/login", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.20", pathClass: "/login", status: 403, blocked: true, signals: blocked}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.20", pathClass: "/login", status: 403, blocked: true, signals: blocked}),
	}
	if e := f.a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	got, _ := actionReportOf(t, f.api, actionReportKindTemporaryBlock, blockID)
	if got.Action.Status != "active" || got.Action.EndedAt != nil {
		t.Fatalf("active action = %+v", got.Action)
	}
	if got.Refused.Requests != 5 || got.Refused.Addresses != 3 {
		t.Fatalf("refused = %+v", got.Refused)
	}
	visitors := got.LooksLikeNormalVisitor
	if visitors.Addresses != 2 || visitors.RefusedRequests != 2 || visitors.AnalysedAddresses != 3 || visitors.Truncated {
		t.Fatalf("visitors = %+v", visitors)
	}
	if visitors.Reasons["signed_in_session"] != 1 || visitors.Reasons["passed_challenge"] != 1 || visitors.Reasons["ordinary_use_before"] != 1 {
		t.Fatalf("visitor reasons = %+v", visitors.Reasons)
	}
	if len(visitors.Samples) != 2 {
		t.Fatalf("visitor samples = %+v", visitors.Samples)
	}
	if got.CameBack.WhileActiveAddresses != 1 || got.CameBack.AfterEndAddresses != 0 {
		t.Fatalf("came back = %+v", got.CameBack)
	}
	if len(got.CameBack.Samples) != 1 || got.CameBack.Samples[0].Address != "203.0.113.9" || !got.CameBack.Samples[0].WhileActive {
		t.Fatalf("came back samples = %+v", got.CameBack.Samples)
	}
	if got.Result.Decision != "narrow" || !strings.Contains(got.Result.Summary, "look like normal visitors") {
		t.Fatalf("result = %+v", got.Result)
	}
}

func TestActionReportTemporaryBlockHitNothing(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Report quiet app")
	now := time.Now()
	blockID := seedReportBlock(t, f.a, reportBlockSeed{site: site, cidrs: []string{"203.0.113.0/24"}, start: now.Add(-10 * time.Minute), end: now.Add(-5 * time.Minute)})
	events := []accessEvent{
		reportEvent(reportAccess{site: site, at: now.Add(-time.Hour), peer: "198.51.100.1", pathClass: "/home", status: 200}),
		reportEvent(reportAccess{site: site, at: now.Add(-7 * time.Minute), peer: "203.0.113.5", pathClass: "/public", status: 200}),
	}
	if e := f.a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	got, _ := actionReportOf(t, f.api, actionReportKindTemporaryBlock, blockID)
	if got.Refused.Requests != 0 || got.Refused.Addresses != 0 || len(got.Refused.Paths) != 0 || got.Refused.FirstAt != nil {
		t.Fatalf("refused = %+v", got.Refused)
	}
	if got.LooksLikeNormalVisitor.Addresses != 0 || got.CameBack.WhileActiveAddresses != 0 {
		t.Fatalf("visitor/came-back = %+v %+v", got.LooksLikeNormalVisitor, got.CameBack)
	}
	if got.Result.Decision != "end" || !strings.Contains(got.Result.Summary, "No request was refused") {
		t.Fatalf("result = %+v", got.Result)
	}
}

func TestActionReportEmergencyAndActivatedRules(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Report rule app")
	now := time.Now()
	start, end := now.Add(-10*time.Minute), now.Add(-5*time.Minute)
	ruleID := seedReportRule(t, f.a, reportRuleSeed{site: site, name: "Synthetic emergency rule", enabled: true, updated: start})
	var emergencyID int64
	if e := f.a.db.QueryRow(t.Context(), `INSERT INTO emergency_rules(site_id,rule_id,reason,created_by,created_at,expires_at)
		VALUES($1,$2,'Synthetic emergency rule','operator',$3,$4) RETURNING id`, site, ruleID, start, end).Scan(&emergencyID); e != nil {
		t.Fatal(e)
	}
	emergencyResults := []RuleResult{{RuleID: ruleID, Action: "block", Result: "matched", Group: "emergency"}}
	policyResults := []RuleResult{{RuleID: ruleID, Action: "block", Result: "matched", Group: "main", PolicyID: 99}}
	events := []accessEvent{
		reportEvent(reportAccess{site: site, at: now.Add(-time.Hour), peer: "198.51.100.1", pathClass: "/home", status: 200}),
		reportEvent(reportAccess{site: site, at: now.Add(-8 * time.Minute), peer: "203.0.113.30", pathClass: "/api/{id}", status: 403, blocked: true, results: emergencyResults}),
		reportEvent(reportAccess{site: site, at: now.Add(-7 * time.Minute), peer: "203.0.113.30", pathClass: "/api/{id}", status: 403, blocked: true, results: emergencyResults}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.30", pathClass: "/api/{id}", status: 403, blocked: true, results: emergencyResults}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "203.0.113.31", pathClass: "/api/{id}", status: 403, blocked: true, results: policyResults}),
	}
	if e := f.a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	got, _ := actionReportOf(t, f.api, actionReportKindEmergencyRule, emergencyID)
	if got.Refused.Requests != 3 || got.Refused.Addresses != 1 {
		t.Fatalf("emergency refused = %+v", got.Refused)
	}
	if got.Action.RuleID != ruleID || got.Action.RuleName != "Synthetic emergency rule" || got.Action.RuleAction != "block" || got.Action.Status != "expired" {
		t.Fatalf("emergency action = %+v", got.Action)
	}
	if got.Result.Decision != "keep" {
		t.Fatalf("emergency result = %+v", got.Result)
	}

	ruleID2 := seedReportRule(t, f.a, reportRuleSeed{site: site, name: "Synthetic activated rule", enabled: true, expires: &end, updated: start})
	if _, e := f.a.db.Exec(t.Context(), `INSERT INTO audit_events(actor,action,resource,at) VALUES('operator','rule.activated.block',$1,$2)`, fmt.Sprint(ruleID2), start); e != nil {
		t.Fatal(e)
	}
	standalone := []RuleResult{{RuleID: ruleID2, Action: "block", Result: "matched"}}
	policyCopy := []RuleResult{{RuleID: ruleID2, Action: "block", Result: "matched", Group: "main", PolicyID: 77}}
	events = []accessEvent{
		reportEvent(reportAccess{site: site, at: now.Add(-8 * time.Minute), peer: "198.51.100.40", pathClass: "/checkout", status: 403, blocked: true, results: standalone}),
		reportEvent(reportAccess{site: site, at: now.Add(-7 * time.Minute), peer: "198.51.100.40", pathClass: "/checkout", status: 403, blocked: true, results: standalone}),
		reportEvent(reportAccess{site: site, at: now.Add(-6 * time.Minute), peer: "198.51.100.41", pathClass: "/checkout", status: 403, blocked: true, results: policyCopy}),
	}
	if e := f.a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	got, _ = actionReportOf(t, f.api, actionReportKindActivatedRule, ruleID2)
	if got.Refused.Requests != 2 || got.Refused.Addresses != 1 {
		t.Fatalf("activated refused = %+v", got.Refused)
	}
	if got.Action.Status != "expired" || got.Action.EndedAt == nil || got.Action.RuleAction != "block" || got.Action.RuleName != "Synthetic activated rule" {
		t.Fatalf("activated action = %+v", got.Action)
	}
	if got.Action.StartedAt.Sub(start).Abs() > 2*time.Second {
		t.Fatalf("activated started_at = %v, want %v", got.Action.StartedAt, start)
	}
	draftID := seedReportRule(t, f.a, reportRuleSeed{site: site, name: "Synthetic draft rule", updated: now.Add(-time.Hour)})
	f.api.call("GET", fmt.Sprintf("/api/action-report?kind=activated_rule&id=%d", draftID), nil, 404)
}

func TestActionReportCoverageAndScope(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	now := time.Now()
	start, end := now.Add(-48*time.Hour), now.Add(-time.Hour)
	blockA := seedReportBlock(t, f.a, reportBlockSeed{site: f.siteA, cidrs: []string{"203.0.113.0/24"}, start: start, end: end})
	blockB := seedReportBlock(t, f.a, reportBlockSeed{site: f.siteB, cidrs: []string{"203.0.113.0/24"}, start: start, end: end})
	events := []accessEvent{
		reportEvent(reportAccess{site: f.siteA, at: now.Add(-5 * time.Hour), peer: "198.51.100.1", pathClass: "/home", status: 200}),
		reportEvent(reportAccess{site: f.siteA, at: now.Add(-3 * time.Hour), peer: "203.0.113.5", pathClass: "/login", status: 403, blocked: true, signals: []string{"temporary_block"}}),
	}
	if e := f.a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	got, _ := actionReportOf(t, f.owner, actionReportKindTemporaryBlock, blockA)
	if got.Refused.Requests != 1 || got.Refused.Addresses != 1 {
		t.Fatalf("scoped refused = %+v", got.Refused)
	}
	coverage := got.LogsCoverage
	if coverage.Complete || coverage.UncoveredFrom == nil || coverage.UncoveredTo == nil || coverage.UncoveredSeconds < 150000 || !strings.Contains(coverage.Note, "earlier part is no longer covered") {
		t.Fatalf("coverage = %+v", coverage)
	}
	if got.Result.Decision != "keep" || !strings.Contains(got.Result.Summary, "no longer covered") {
		t.Fatalf("coverage result = %+v", got.Result)
	}
	if limitedReport, _ := actionReportOf(t, f.limited, actionReportKindTemporaryBlock, blockA); limitedReport.Action.SiteID != f.siteA {
		t.Fatalf("in-scope limited administrator report = %+v", limitedReport.Action)
	}
	f.limited.call("GET", fmt.Sprintf("/api/action-report?kind=temporary_block&id=%d", blockB), nil, 403)
	text, failed := f.key.call("get_action_report", map[string]any{"input": map[string]any{"kind": actionReportKindTemporaryBlock, "id": blockA}})
	if failed {
		t.Fatalf("scoped key in-scope report failed: %s", text)
	}
	var keyReport actionReportResponse
	if e := json.Unmarshal([]byte(text), &keyReport); e != nil || keyReport.Refused.Requests != 1 || keyReport.Action.SiteID != f.siteA {
		t.Fatalf("scoped key report = %+v err=%v", keyReport, e)
	}
	text, failed = f.key.call("get_action_report", map[string]any{"input": map[string]any{"kind": actionReportKindTemporaryBlock, "id": blockB}})
	if !failed || !strings.Contains(text, "outside this key's application scope") {
		t.Fatalf("scoped key out-of-scope report failed=%v: %s", failed, text)
	}
	f.key.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/action-report?kind=temporary_block&id=%d", blockB)}, "outside this key's application scope")
	text, failed = f.key.call("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/action-report?kind=temporary_block&id=%d", blockA)})
	if failed || !strings.Contains(text, `"site_id":`+fmt.Sprint(f.siteA)) {
		t.Fatalf("scoped key in-scope management_read failed=%v: %.300s", failed, text)
	}
	text, failed = f.key.call("management_read", map[string]any{"method": "GET", "path": "/api/action-report?kind=unknown&id=1"})
	if !failed || !strings.Contains(refusalSentence(text), "kind") {
		t.Fatalf("scoped key malformed management_read failed=%v: %s", failed, text)
	}
	f.key.mustRefuse("get_action_report", map[string]any{"input": map[string]any{}}, "input.kind")
	f.owner.call("GET", "/api/action-report", nil, 400)
	f.owner.call("GET", "/api/action-report?kind=unknown&id=1", nil, 400)
	f.owner.call("GET", fmt.Sprintf("/api/action-report?kind=temporary_block&id=%d&x=1", blockA), nil, 400)
	f.owner.call("GET", "/api/action-report?kind=temporary_block&id=999999", nil, 404)
	body := f.limited.call("GET", "/api/action-report?kind=unknown&id=1", nil, 400)
	if !strings.Contains(string(body), "kind") {
		t.Fatalf("limited administrator malformed query body = %s", body)
	}
	f.limited.call("GET", "/api/action-report", nil, 400)
	f.limited.call("GET", fmt.Sprintf("/api/action-report?kind=temporary_block&id=%d&x=1", blockA), nil, 400)
}

func TestActionReportRequiresEvidenceScope(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Report evidence app")
	now := time.Now()
	blockID := seedReportBlock(t, f.a, reportBlockSeed{site: site, cidrs: []string{"203.0.113.0/24"}, start: now.Add(-10 * time.Minute), end: now.Add(-5 * time.Minute)})
	peer := mustID(t, f.api.call("POST", "/api/address-objects", map[string]string{"name": "Report peer", "value": "127.0.0.1"}, 200))
	f.api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	keyFor := func(name string, scopes []string) boundaryClient {
		secret := boundaryKey(t, f.api, map[string]any{"name": name, "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": scopes, "application_scope": []int64{site}})
		return boundaryKeySession(t, f.server, secret)
	}
	path := fmt.Sprintf("/api/action-report?kind=temporary_block&id=%d", blockID)
	readOnly := keyFor("Report read key", []string{"read"})
	tools, e := mcpListTools(readOnly.session)
	if e != nil {
		t.Fatal(e)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "get_action_report" {
			t.Fatal("get_action_report is offered to a key without the evidence scope")
		}
	}
	readOnly.mustRefuse("management_read", map[string]any{"method": "GET", "path": path}, "requires an additional permission")
	evidence := keyFor("Report evidence key", []string{"read", "evidence"})
	if text, failed := evidence.call("get_action_report", map[string]any{"input": map[string]any{"kind": actionReportKindTemporaryBlock, "id": blockID}}); failed || !strings.Contains(text, "temporary_block") {
		t.Fatalf("evidence key report failed=%v: %.300s", failed, text)
	}
	if text, failed := evidence.call("management_read", map[string]any{"method": "GET", "path": path}); failed || !strings.Contains(text, "temporary_block") {
		t.Fatalf("evidence key management_read failed=%v: %.300s", failed, text)
	}
}
