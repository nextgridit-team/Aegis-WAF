package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type suggestionFixture struct {
	a     *App
	api   testAPI
	siteA int64
	siteB int64
}

func newSuggestionFixture(t *testing.T) suggestionFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar, Timeout: 20 * time.Second}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "suggestion test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "suggestion test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	create := func(name, host string) int64 {
		return mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": name, "hostnames": []string{host}, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false}, 200))
	}
	return suggestionFixture{a: a, api: api, siteA: create("Portal", "portal.test"), siteB: create("Other", "other.test")}
}

// suggestionBlockRows writes n blocked requests from one address for a site,
// all inside the evaluation window.
func suggestionBlockRows(t *testing.T, a *App, site int64, peer string, n int) {
	t.Helper()
	if _, e := a.db.Exec(context.Background(), `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked,host,path_class)
SELECT now()-(2+((g-1)%9))*interval '1 minute', $1, 'POST', 403, 4, $2, true, 'portal.test', '/search'
FROM generate_series(1,$3::int) g`, site, peer, n); e != nil {
		t.Fatal(e)
	}
}

func suggestionList(t *testing.T, api testAPI, query string) []suggestionView {
	t.Helper()
	var rows []suggestionView
	if e := json.Unmarshal(api.call("GET", "/api/suggestions"+query, nil, 200), &rows); e != nil {
		t.Fatalf("decode suggestions %q: %v", query, e)
	}
	return rows
}

func suggestionAddressesOf(t *testing.T, row suggestionView) []string {
	t.Helper()
	var details suggestionAddressDetails
	if e := json.Unmarshal(row.Details, &details); e != nil {
		t.Fatalf("decode details: %v (%s)", e, row.Details)
	}
	return details.Addresses
}

// One suggestion lifecycle through the real database and API: quiet traffic
// stays quiet, a heavy blocked address opens a firewall suggestion with
// copy-ready details and untrusted evidence, excluded addresses are never
// named, re-evaluation keeps one row, and the existing alert rule carries the
// new suggestion once.
func TestSuggestionEvaluationLifecycleIntegration(t *testing.T) {
	t.Parallel()
	f := newSuggestionFixture(t)
	ctx := context.Background()
	f.api.call("POST", "/api/alert-rules", alertRule{Name: "New suggestion", Kind: "suggestion_opened", Enabled: true, SiteID: f.siteA, Threshold: 1, WindowMinutes: 5, CooldownMinutes: 15}, 200)
	// Isolated blocks below the per-address threshold stay quiet.
	suggestionBlockRows(t, f.a, f.siteA, "203.0.113.7", 5)
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	if rows := suggestionList(t, f.api, ""); len(rows) != 0 {
		t.Fatalf("quiet traffic opened suggestions: %+v", rows)
	}
	suggestionBlockRows(t, f.a, f.siteA, "203.0.113.7", 40)
	// A private address and the owner's own address are never listed.
	f.api.call("POST", "/api/address-objects", map[string]any{"name": "Office address", "value": "198.51.100.50", "is_local": true}, 200)
	suggestionBlockRows(t, f.a, f.siteA, "10.9.8.7", 30)
	suggestionBlockRows(t, f.a, f.siteA, "198.51.100.50", 30)
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	rows := suggestionList(t, f.api, "")
	if len(rows) != 1 {
		t.Fatalf("suggestions = %d, want 1: %+v", len(rows), rows)
	}
	row := rows[0]
	if row.Type != suggestionTypeBlockAtFirewall || row.Severity != suggestionSeverityWarning || row.State != suggestionStateOpen || row.SiteID != f.siteA || row.SiteName != "Portal" {
		t.Fatalf("unexpected suggestion header: %+v", row)
	}
	if !strings.Contains(row.Summary, "1 address for Portal") || !strings.Contains(row.Summary, "45 blocked requests") {
		t.Fatalf("summary does not carry the figures: %q", row.Summary)
	}
	addresses := suggestionAddressesOf(t, row)
	if len(addresses) != 1 || addresses[0] != "203.0.113.7" {
		t.Fatalf("named addresses = %v, want only the public attacker", addresses)
	}
	var details suggestionAddressDetails
	if e := json.Unmarshal(row.Details, &details); e != nil || len(details.Ports) == 0 || details.SuggestedEndTime.IsZero() || details.Activity == "" {
		t.Fatalf("copy-ready details incomplete: %v %s", e, row.Details)
	}
	var evidence suggestionEvidence
	if e := json.Unmarshal(row.Evidence, &evidence); e != nil || !evidence.TrafficDataIsUntrusted || evidence.WindowMinutes != suggestionWindowMinutes || len(evidence.RequestExamples) == 0 || !evidence.RequestExamples[0].Untrusted {
		t.Fatalf("evidence not marked untrusted: %v %s", e, row.Evidence)
	}
	if evidence.BlockedRequests != 105 || evidence.Addresses != 3 {
		t.Fatalf("evidence numbers wrong: %+v", evidence)
	}
	// The alert rule fired once for the new suggestion and does not repeat.
	if e := f.a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if n := suggestionAlertCount(t, f.a, "suggestion_opened"); n != 1 {
		t.Fatalf("suggestion alerts = %d, want 1", n)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE alert_rules SET next_eval=now()"); e != nil {
		t.Fatal(e)
	}
	if e := f.a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if n := suggestionAlertCount(t, f.a, "suggestion_opened"); n != 1 {
		t.Fatalf("suggestion alert repeated while open: %d", n)
	}
	// Re-evaluation keeps one row with the same id and bounds.
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	again := suggestionList(t, f.api, "")
	if len(again) != 1 || again[0].ID != row.ID || !again[0].FirstSeen.Equal(row.FirstSeen) {
		t.Fatalf("re-evaluation changed the suggestion: before=%+v after=%+v", row, again)
	}
	// Filters: application, type, state and since.
	if rows = suggestionList(t, f.api, fmt.Sprintf("?site_id=%d&type=%s&state=open", f.siteA, suggestionTypeBlockAtFirewall)); len(rows) != 1 {
		t.Fatalf("filtered list = %d, want 1", len(rows))
	}
	if rows = suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteB)); len(rows) != 0 {
		t.Fatalf("another application saw the suggestion: %+v", rows)
	}
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	if rows = suggestionList(t, f.api, "?since="+future); len(rows) != 0 {
		t.Fatalf("since in the future returned rows: %+v", rows)
	}
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	if rows = suggestionList(t, f.api, "?since="+past); len(rows) != 1 {
		t.Fatalf("since in the past returned %d rows", len(rows))
	}
	f.api.call("GET", "/api/suggestions?limit=5", nil, 400)
}

func suggestionAlertCount(t *testing.T, a *App, kind string) int {
	t.Helper()
	var n int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM alerts WHERE data->>'kind'=$1", kind).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// A suggestion_opened alert rule with a threshold above the 200-row listing
// bound still fires: the trigger counts every opened suggestion and names up
// to ten in the details.
func TestSuggestionAlertCountBeyondListBoundIntegration(t *testing.T) {
	t.Parallel()
	f := newSuggestionFixture(t)
	ctx := context.Background()
	f.api.call("POST", "/api/alert-rules", alertRule{Name: "Many suggestions", Kind: "suggestion_opened", Enabled: true, SiteID: f.siteA, Threshold: 205, WindowMinutes: 5, CooldownMinutes: 15}, 200)
	if _, e := f.a.db.Exec(ctx, `INSERT INTO suggestions(site_id,type,severity,state,cause,title,summary,action,first_seen,last_seen,opened_at)
SELECT $1,'block_at_firewall','warning','open','addresses:203.0.113.'||g,'Block these addresses at your firewall','summary','action',now(),now(),now()
FROM generate_series(1,205) g`, f.siteA); e != nil {
		t.Fatal(e)
	}
	if e := f.a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	var data []byte
	if e := f.a.db.QueryRow(ctx, "SELECT data FROM alerts WHERE data->>'kind'='suggestion_opened'").Scan(&data); e != nil {
		t.Fatalf("205 opened suggestions did not reach the alert rule: %v", e)
	}
	var event alertEvent
	if e := json.Unmarshal(data, &event); e != nil {
		t.Fatal(e)
	}
	if event.Count != 205 || strings.Count(event.Details, ", application ") != 10 {
		t.Fatalf("alert count/details wrong: count=%d details=%q", event.Count, event.Details)
	}
}

// Dismiss and done record who decided and why, dismiss prevents the same
// cause from returning, an open suggestion closes by itself once the cause is
// gone and reopens when it comes back.
func TestSuggestionDecisionsAndAutoCloseIntegration(t *testing.T) {
	t.Parallel()
	f := newSuggestionFixture(t)
	ctx := context.Background()
	suggestionBlockRows(t, f.a, f.siteA, "203.0.113.9", 40)
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	rows := suggestionList(t, f.api, "")
	if len(rows) != 1 {
		t.Fatalf("open suggestions = %d", len(rows))
	}
	id := rows[0].ID
	f.api.call("POST", fmt.Sprintf("/api/suggestions/%d/dismiss", id), map[string]string{"reason": ""}, 400)
	f.api.call("POST", "/api/suggestions/999999/dismiss", map[string]string{"reason": "x"}, 404)
	res := f.api.call("POST", fmt.Sprintf("/api/suggestions/%d/dismiss", id), map[string]string{"reason": "blocked at the office firewall"}, 200)
	var decided map[string]any
	if e := json.Unmarshal(res, &decided); e != nil || decided["state"] != suggestionStateDismissed || decided["state_by"] != "admin" {
		t.Fatalf("dismiss answer wrong: %s", res)
	}
	if n := adminAuditCount(t, f.a, "suggestion.dismissed"); n != 1 {
		t.Fatalf("dismiss audit rows = %d", n)
	}
	if rows = suggestionList(t, f.api, ""); len(rows) != 0 {
		t.Fatalf("dismissed suggestion still listed as open: %+v", rows)
	}
	rows = suggestionList(t, f.api, "?state=dismissed")
	if len(rows) != 1 || rows[0].StateBy != "admin" || rows[0].StateReason != "blocked at the office firewall" || rows[0].StateAt == nil {
		t.Fatalf("decision record wrong: %+v", rows)
	}
	// The same cause returns: it stays dismissed and cannot be decided again.
	suggestionBlockRows(t, f.a, f.siteA, "203.0.113.9", 30)
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	rows = suggestionList(t, f.api, "?state=all")
	if len(rows) != 1 || rows[0].State != suggestionStateDismissed || rows[0].ID != id {
		t.Fatalf("dismissed cause came back: %+v", rows)
	}
	f.api.call("POST", fmt.Sprintf("/api/suggestions/%d/done", id), map[string]string{"reason": "too late"}, 409)
	f.api.call("POST", fmt.Sprintf("/api/suggestions/%d/dismiss", id), map[string]string{"reason": "again"}, 409)
	// A second application opens a suggestion that closes by itself.
	suggestionBlockRows(t, f.a, f.siteB, "198.51.100.23", 40)
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	other := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteB))
	if len(other) != 1 || other[0].State != suggestionStateOpen {
		t.Fatalf("second application suggestion wrong: %+v", other)
	}
	otherID := other[0].ID
	// Simulate the passage of time: its evidence leaves the window and the
	// row's times age past the close delay.
	if _, e := f.a.db.Exec(ctx, "UPDATE access_logs SET at=at-interval '40 minutes' WHERE site_id=$1", f.siteB); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE suggestions SET first_seen=first_seen-interval '40 minutes',last_seen=last_seen-interval '40 minutes',opened_at=opened_at-interval '40 minutes' WHERE id=$1", otherID); e != nil {
		t.Fatal(e)
	}
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	closed := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d&state=all", f.siteB))
	if len(closed) != 1 || closed[0].State != suggestionStateDone || closed[0].StateBy != "system" || !strings.Contains(closed[0].StateReason, "cause is gone") {
		t.Fatalf("suggestion did not close by itself: %+v", closed)
	}
	// The cause returns: the same row reopens with fresh times.
	suggestionBlockRows(t, f.a, f.siteB, "198.51.100.23", 40)
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	reopened := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d&state=open", f.siteB))
	if len(reopened) != 1 || reopened[0].ID != otherID || reopened[0].StateBy != "" || reopened[0].OpenedAt.Before(closed[0].OpenedAt) || !reopened[0].FirstSeen.After(closed[0].FirstSeen) {
		t.Fatalf("suggestion did not reopen cleanly: %+v", reopened)
	}
	// A person can mark a suggestion done with a reason.
	f.api.call("POST", fmt.Sprintf("/api/suggestions/%d/done", otherID), map[string]string{"reason": "added firewall rule"}, 200)
	if n := adminAuditCount(t, f.a, "suggestion.done"); n != 1 {
		t.Fatalf("done audit rows = %d", n)
	}
	done := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d&state=done", f.siteB))
	if len(done) != 1 || done[0].StateBy != "admin" || done[0].StateReason != "added firewall rule" {
		t.Fatalf("done record wrong: %+v", done)
	}
}

// Read-only agent keys read the list through MCP, an application-scoped key
// sees only its own application, and deciding needs the configuration scope.
func TestSuggestionMCPReadOnlyIntegration(t *testing.T) {
	t.Parallel()
	f := newManagementReadFixture(t)
	ctx := context.Background()
	suggestionBlockRows(t, f.a, f.siteA, "203.0.113.7", 40)
	suggestionBlockRows(t, f.a, f.siteB, "203.0.113.8", 40)
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	text := f.read.mustCall("management_read", map[string]any{"method": "GET", "path": "/api/suggestions"})
	var rows []suggestionView
	if e := json.Unmarshal([]byte(text), &rows); e != nil || len(rows) != 2 {
		t.Fatalf("read-only key saw %d suggestions (err %v): %.300s", len(rows), e, text)
	}
	since := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	text = f.read.mustCall("management_read", map[string]any{"method": "GET", "path": "/api/suggestions?state=open&since=" + since})
	if e := json.Unmarshal([]byte(text), &rows); e != nil || len(rows) == 0 {
		t.Fatalf("filtered read returned %d rows (err %v): %.300s", len(rows), e, text)
	}
	text = f.scoped.mustCall("management_read", map[string]any{"method": "GET", "path": "/api/suggestions"})
	if e := json.Unmarshal([]byte(text), &rows); e != nil || len(rows) != 1 || rows[0].SiteID != f.siteA {
		t.Fatalf("scoped key saw %d rows (err %v): %.300s", len(rows), e, text)
	}
	f.scoped.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/suggestions?site_id=%d", f.siteB)}, "scope")
	operation := map[string]any{"method": "POST", "path": "/api/suggestions/1/dismiss", "input": map[string]any{"reason": "not mine"}}
	f.read.mustRefuse("management_operation", operation, "unavailable or requires")
	text = f.full.mustCall("management_operation", map[string]any{"method": "POST", "path": fmt.Sprintf("/api/suggestions/%d/done", rows[0].ID), "input": map[string]any{"reason": "handled through the API"}})
	if !strings.Contains(text, `"state":"done"`) {
		t.Fatalf("done through MCP returned: %.300s", text)
	}
}

// Connection-limit signals in observe mode with no blocked rows produce a
// tighten_limit suggestion whose since time and bounds are the real evidence
// window, never the zero time.
func TestSuggestionMonitorWindowIntegration(t *testing.T) {
	t.Parallel()
	f := newSuggestionFixture(t)
	ctx := context.Background()
	f.api.call("POST", "/api/policies", policyInput{
		Spec:         policySpecInput{Name: "Observe limits", Mode: "observe", FloodEnabled: true, RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, ConnectionLimits: &connectionLimitSettings{Enabled: true, MaxConcurrent: 100}},
		Applications: []policyAssignment{{SiteID: f.siteA, Priority: 10}},
	}, 200)
	if _, e := f.a.db.Exec(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked,host,path_class,signals)
SELECT now()-(2+((g-1)%9))*interval '1 minute', $1, 'GET', 200, 3, '203.0.113.7', false, 'portal.test', '/', '["connection_limit_exceeded"]'::jsonb
FROM generate_series(1,$2::int) g`, f.siteA, suggestionConnectionLimit+2); e != nil {
		t.Fatal(e)
	}
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	rows := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d&type=%s", f.siteA, suggestionTypeTightenLimit))
	if len(rows) != 1 {
		t.Fatalf("connection-limit traffic did not produce one tighten_limit: %+v", rows)
	}
	row := rows[0]
	var details suggestionTightenDetails
	if e := json.Unmarshal(row.Details, &details); e != nil || details.Kind != "connection_limits" {
		t.Fatalf("prepared change is not a connection-limit change: %v %s", e, row.Details)
	}
	if row.FirstSeen.IsZero() || row.LastSeen.Before(row.FirstSeen) || time.Since(row.FirstSeen) > suggestionWindowMinutes*time.Minute+time.Minute {
		t.Fatalf("stored bounds are not a real window: first=%v last=%v", row.FirstSeen, row.LastSeen)
	}
	if strings.Contains(row.Summary, "0001-01-01") || !strings.Contains(row.Summary, "since "+suggestionTime(row.FirstSeen)) {
		t.Fatalf("summary does not name the earliest evidence instant: %q (first_seen %v)", row.Summary, row.FirstSeen)
	}
}

// A stacked scope composes its policies: an application with an observing
// policy and a blocking one that enables HTTP flood protection already
// enforces it, so the suggestion asks for something in front instead of
// preparing a change. With one observing policy, the prepared change names
// that policy.
func TestSuggestionStackedPoliciesIntegration(t *testing.T) {
	t.Parallel()
	f := newSuggestionFixture(t)
	ctx := context.Background()
	policy := func(name, mode string, flood bool, site, priority int64, sources ...string) int64 {
		return mustID(t, f.api.call("POST", "/api/policies", policyInput{
			Spec:         policySpecInput{Name: name, Mode: mode, FloodEnabled: flood, RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}},
			Applications: []policyAssignment{{SiteID: site, Priority: int(priority), SourceCIDRs: sources}},
		}, 200))
	}
	policy("Portfolio baseline", "observe", false, f.siteA, 10)
	policy("Portfolio blocking", "block", true, f.siteA, 20)
	// A source-scoped policy is stacked in its own scope, so it is not the
	// broadest one a prepared change edits.
	policy("Portfolio test range", "observe", false, f.siteA, 1, "203.0.113.0/24")
	observeB := policy("Shop baseline", "observe", false, f.siteB, 10)
	for n := 1; n <= 25; n++ {
		suggestionBlockRows(t, f.a, f.siteA, fmt.Sprintf("203.0.113.%d", n), 4)
		suggestionBlockRows(t, f.a, f.siteB, fmt.Sprintf("198.51.100.%d", n), 4)
	}
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	aRows := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteA))
	if len(aRows) != 1 || aRows[0].Type != suggestionTypePutInFront || !strings.Contains(aRows[0].Action, "HTTP flood blocking is already enforced") {
		t.Fatalf("stacked enforcement did not produce put_in_front: %+v", aRows)
	}
	bRows := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteB))
	if len(bRows) != 1 || bRows[0].Type != suggestionTypeTightenLimit || !strings.Contains(bRows[0].Action, `policy "Shop baseline"`) {
		t.Fatalf("loose policy did not produce a prepared change: %+v", bRows)
	}
	var details suggestionTightenDetails
	if e := json.Unmarshal(bRows[0].Details, &details); e != nil || details.PolicyID != observeB || details.Kind != "http_flood" {
		t.Fatalf("prepared change named the wrong policy: %v %s", e, bRows[0].Details)
	}
}

// One application's suggestion evidence is kept per application: when another
// application owns the busiest rows of the window, a spray-shaped application
// still gets its flood-family suggestion and a list-shaped application still
// gets its address list.
func TestSuggestionEvidencePerApplicationIntegration(t *testing.T) {
	t.Parallel()
	f := newSuggestionFixture(t)
	ctx := context.Background()
	siteC := mustID(t, f.api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Listed", "hostnames": []string{"listed.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false}, 200))
	// Another application fills the window with more at-threshold addresses
	// than one evaluation keeps, each busier than the ones below.
	for n := 1; n <= suggestionPeerRowsPerSite+10; n++ {
		suggestionBlockRows(t, f.a, f.siteB, fmt.Sprintf("198.51.100.%d", n), 25)
	}
	// A spray shape: eight eligible addresses at the listing threshold, enough
	// blocked requests to be a spray over them, under the distinct-address bar.
	for n := 1; n <= 8; n++ {
		suggestionBlockRows(t, f.a, f.siteA, fmt.Sprintf("203.0.113.%d", n), 20)
	}
	// A list shape: three eligible addresses that keep being refused.
	for n := 1; n <= 3; n++ {
		suggestionBlockRows(t, f.a, siteC, fmt.Sprintf("192.0.2.%d", n+9), 20)
	}
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	spray := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteA))
	if len(spray) != 1 || spray[0].Type != suggestionTypeTightenLimit {
		t.Fatalf("spray-shaped application did not get its flood-family suggestion: %+v", spray)
	}
	list := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", siteC))
	if len(list) != 1 || list[0].Type != suggestionTypeBlockAtFirewall {
		t.Fatalf("list-shaped application did not get its address suggestion: %+v", list)
	}
	addresses := suggestionAddressesOf(t, list[0])
	if len(addresses) != 3 {
		t.Fatalf("listed addresses = %v, want the three refused ones", addresses)
	}
	seen := map[string]bool{}
	for _, raw := range addresses {
		seen[raw] = true
	}
	for _, want := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		if !seen[want] {
			t.Fatalf("address %s missing from %v", want, addresses)
		}
	}
}

// A site whose protection settings trust Cloudflare with the Cloudflare client
// header records a direct request with the cloudflare_bypass signal and gets
// the bypass suggestion from it; a request through Cloudflare does not.
func TestSuggestionCloudflareBehindIntegration(t *testing.T) {
	t.Parallel()
	f := newSuggestionFixture(t)
	ctx := context.Background()
	settings := defaultProtection()
	settings.TrustedProxies = []string{"173.245.48.0/20"}
	settings.ClientIPHeader = "cf-connecting-ip"
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.siteA), settings, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	probe := func(peer, client string) accessEvent {
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://portal.test/", nil)
		r.RemoteAddr = peer + ":41000"
		if client != "" {
			r.Header.Set("CF-Connecting-IP", client)
		}
		w := httptest.NewRecorder()
		f.a.Public(w, r)
		select {
		case event := <-f.a.access:
			return event
		case <-time.After(2 * time.Second):
			t.Fatal("missing access event")
			return accessEvent{}
		}
	}
	direct := probe("198.51.100.7", "")
	if !containsSignal(direct.signals, signalCloudflareDirect) {
		t.Fatalf("direct request did not record %s: %v", signalCloudflareDirect, direct.signals)
	}
	proxied := probe("173.245.48.9", "203.0.113.9")
	if containsSignal(proxied.signals, signalCloudflareDirect) {
		t.Fatalf("request through Cloudflare recorded %s: %v", signalCloudflareDirect, proxied.signals)
	}
	// The evaluation reads recorded rows: store the direct requests and check
	// the bypass suggestion appears.
	for n := 0; n < suggestionDirectVisits; n++ {
		if _, e := f.a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,signals) VALUES(now()-(($1::int % 10)||' minutes')::interval,$2,'GET',200,3,'198.51.100.7','portal.test',$3::jsonb)", n, f.siteA, `["cloudflare_bypass"]`); e != nil {
			t.Fatal(e)
		}
	}
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	rows := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteA))
	found := false
	for _, row := range rows {
		if row.Type == suggestionTypeCloudflareDirect {
			found = true
			var details suggestionBypassDetails
			if e := json.Unmarshal(row.Details, &details); e != nil || len(details.AllowCIDRs) == 0 || details.DirectRequests != suggestionDirectVisits {
				t.Fatalf("bypass details wrong: %v %s", e, row.Details)
			}
		}
	}
	if !found {
		t.Fatalf("no cloudflare_bypass suggestion in %+v", rows)
	}
}

// A behind-Cloudflare application with no Cloudflare connection gets the
// turn-on advice; once the connection is configured and the application is
// selected into it, the same suggestion asks only for the Cloudflare block
// rule and never for a connection the owner already has; removing the
// selection restores the turn-on advice (#1045).
func TestSuggestionCloudflareConnectionStateIntegration(t *testing.T) {
	t.Parallel()
	f := newSuggestionFixture(t)
	ctx := context.Background()
	settings := defaultProtection()
	settings.TrustedProxies = []string{"173.245.48.0/20"}
	settings.ClientIPHeader = "cf-connecting-ip"
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.siteA), settings, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	suggestionBlockRows(t, f.a, f.siteA, "203.0.113.7", 40)
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	rows := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteA))
	if len(rows) != 1 || rows[0].Type != suggestionTypeCloudflareConnection {
		t.Fatalf("suggestions = %+v, want one cloudflare_connection", rows)
	}
	if rows[0].Title != "Turn on the Cloudflare connection" {
		t.Fatalf("without a connection the title is wrong: %q", rows[0].Title)
	}
	// The evaluator never reads the token; a placeholder cipher is enough to
	// record that the connection is configured.
	if _, e := f.a.db.Exec(ctx, "INSERT INTO cloudflare_connections(id,token_cipher,key_id,account_id,account_name,token_status,verified_at,revision) VALUES(true,$1,'key-1','account-1','Example account','active',now(),1)", []byte{0}); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(ctx, "INSERT INTO cloudflare_applications(site_id,connection_id,zone_id,zone_name,proxied) VALUES($1,true,'zone-1','example.com',true)", f.siteA); e != nil {
		t.Fatal(e)
	}
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	connected := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteA))
	if len(connected) != 1 || connected[0].ID != rows[0].ID {
		t.Fatalf("selection did not update the same suggestion: %+v", connected)
	}
	if connected[0].Title != "Block these addresses at Cloudflare" {
		t.Fatalf("connected application title wrong: %q", connected[0].Title)
	}
	for _, text := range []string{connected[0].Summary, connected[0].Action} {
		if strings.Contains(strings.ToLower(text), "turn on") {
			t.Fatalf("connected application still told to turn on the connection: %q", text)
		}
	}
	if !strings.Contains(connected[0].Summary, "Cloudflare connection") || !strings.Contains(connected[0].Action, "Cloudflare block rule") {
		t.Fatalf("connected wording missing the connection or the block rule: %q %q", connected[0].Summary, connected[0].Action)
	}
	if _, e := f.a.db.Exec(ctx, "DELETE FROM cloudflare_applications WHERE site_id=$1", f.siteA); e != nil {
		t.Fatal(e)
	}
	if e := f.a.evaluateSuggestions(ctx); e != nil {
		t.Fatal(e)
	}
	removed := suggestionList(t, f.api, fmt.Sprintf("?site_id=%d", f.siteA))
	if len(removed) != 1 || removed[0].Title != "Turn on the Cloudflare connection" {
		t.Fatalf("removing the selection did not restore the turn-on advice: %+v", removed)
	}
}
