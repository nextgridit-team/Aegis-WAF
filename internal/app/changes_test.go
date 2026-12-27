package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The change feed: one cursor-based read of what changed since the last call.
// These tests pin the cursor contract (at least once while rows settle, no
// skips even when a slower transaction commits a lower id, across replicas),
// the clear answer for a cursor older than retention, the quiet answer size,
// the entry classes, and the permission and application limits on every entry.

type changesPage struct {
	Cursor  string        `json:"cursor"`
	From    time.Time     `json:"from"`
	To      time.Time     `json:"to"`
	Changes []changeEntry `json:"changes"`
	More    bool          `json:"more"`
}

func decodeChanges(t *testing.T, data []byte) changesPage {
	t.Helper()
	var page changesPage
	if e := json.Unmarshal(data, &page); e != nil {
		t.Fatalf("changes response is not JSON: %v: %.400s", e, data)
	}
	if page.Cursor == "" {
		t.Fatalf("changes response carries no cursor: %.400s", data)
	}
	return page
}

// mustChangesCursor encodes one test cursor, failing the test on an error.
func mustChangesCursor(t *testing.T, c changesCursor) string {
	t.Helper()
	text, e := encodeChangesCursor(c)
	if e != nil {
		t.Fatal(e)
	}
	return text
}

// changeKey names one entry for repeat/skip checks.
func changeKey(entry changeEntry) string {
	return entry.Type + "|" + itoa(entry.ID) + "|" + entry.Action + "|" + entry.Kind
}

func changesSite(t *testing.T, c *testAPI, name, host string) int64 {
	t.Helper()
	return mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": name,
		"hostnames": []string{host}, "upstream": "http://127.0.0.1:1", "enabled": false}, 200))
}

func findChange(changes []changeEntry, match func(changeEntry) bool) bool {
	for _, change := range changes {
		if match(change) {
			return true
		}
	}
	return false
}

func TestChangesFeedCursorAcrossReplicasIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	password := "changes feed cursor integration password"
	c := liveTrafficAPI(t, a, cfg, password)
	// A second replica answers from the same database behind its own
	// management listener.
	srvB := httptest.NewServer(b.Management())
	t.Cleanup(srvB.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	cb := testAPI{t, &http.Client{Jar: jar}, srvB.URL, ""}
	var login map[string]string
	if e = json.Unmarshal(cb.call("POST", "/api/login", map[string]string{"username": "admin", "password": password}, 200), &login); e != nil {
		t.Fatal(e)
	}
	cb.csrf = login["csrf"]
	siteA := changesSite(t, &c, "Changes A", "a.example.com")
	// Let the setup and site rows settle so the first cursor passes them.
	if _, e := a.db.Exec(context.Background(), "UPDATE audit_events SET at = now() - interval '10 minutes'"); e != nil {
		t.Fatal(e)
	}
	first := decodeChanges(t, c.call("GET", "/api/changes", nil, 200))
	if !findChange(first.Changes, func(change changeEntry) bool {
		return change.Type == changesTypeConfig && change.Action == "site.saved" && change.Resource == itoa(siteA) &&
			change.Actor == "admin" && change.SiteID == siteA && change.ID > 0
	}) {
		t.Fatalf("first answer misses the site.saved change: %+v", first.Changes)
	}
	// Session and sign-in rows are not changes.
	if findChange(first.Changes, func(change changeEntry) bool {
		return change.Action == "login.succeeded" || change.Action == "logout"
	}) {
		t.Fatalf("session noise leaked into the feed: %+v", first.Changes)
	}
	// A change recorded after the first answer is returned once by that
	// cursor, read from the other replica.
	siteB := changesSite(t, &c, "Changes B", "b.example.com")
	second := decodeChanges(t, cb.call("GET", "/api/changes?cursor="+url.QueryEscape(first.Cursor), nil, 200))
	if !findChange(second.Changes, func(change changeEntry) bool {
		return change.Action == "site.saved" && change.Resource == itoa(siteB) && change.SiteID == siteB
	}) {
		t.Fatalf("second answer misses the new site.saved change: %+v", second.Changes)
	}
	seen := map[string]bool{}
	for _, change := range first.Changes {
		seen[changeKey(change)] = true
	}
	for _, change := range second.Changes {
		if seen[changeKey(change)] {
			t.Fatalf("settled entry repeated across cursors: %+v", change)
		}
		seen[changeKey(change)] = true
	}
	for _, change := range second.Changes {
		if change.ID <= 0 || change.At.IsZero() {
			t.Fatalf("entry lacks its id or time: %+v", change)
		}
	}
	// A row still inside the settle grace stays above the watermark and is
	// delivered again by the next call; once it is old enough the watermark
	// passes it and the following answer is quiet.
	if _, e := a.db.Exec(context.Background(), "UPDATE audit_events SET at = now() - interval '10 minutes' WHERE action='site.saved' AND resource=$1", itoa(siteB)); e != nil {
		t.Fatal(e)
	}
	third := decodeChanges(t, c.call("GET", "/api/changes?cursor="+url.QueryEscape(second.Cursor), nil, 200))
	if !findChange(third.Changes, func(change changeEntry) bool {
		return change.Action == "site.saved" && change.Resource == itoa(siteB) && change.SiteID == siteB
	}) {
		t.Fatalf("unsettled entry was not repeated by the next cursor: %+v", third.Changes)
	}
	for _, change := range third.Changes {
		if !seen[changeKey(change)] {
			t.Fatalf("unexpected new entry appeared: %+v", change)
		}
	}
	fourth := decodeChanges(t, c.call("GET", "/api/changes?cursor="+url.QueryEscape(third.Cursor), nil, 200))
	if len(fourth.Changes) != 0 || fourth.More {
		t.Fatalf("quiet follow-up returned %+v more=%t", fourth.Changes, fourth.More)
	}
}

func TestChangesFeedConcurrentCommitNoSkipIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	ctx := context.Background()
	// An old marker row settles the starting watermark.
	if _, e := a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource,at) VALUES('admin','site.saved','999', now() - interval '2 hours')"); e != nil {
		t.Fatal(e)
	}
	start := decodeChanges(t, c.call("GET", "/api/changes", nil, 200))
	base, e := decodeChangesCursor(start.Cursor)
	if e != nil || base.Audit == 0 {
		t.Fatalf("starting cursor = %+v, %v", base, e)
	}
	// A lower id is inserted and stays uncommitted while a higher id commits.
	txA, e := a.db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := txA.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			t.Error("rollback transaction A:", e)
		}
	}()
	var rowA int64
	if e = txA.QueryRow(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES('admin','site.saved','11') RETURNING id").Scan(&rowA); e != nil {
		t.Fatal(e)
	}
	var rowB int64
	if e = a.db.QueryRow(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES('admin','site.saved','12') RETURNING id").Scan(&rowB); e != nil {
		t.Fatal(e)
	}
	if rowA >= rowB {
		t.Fatalf("expected the uncommitted row id %d below the committed row id %d", rowA, rowB)
	}
	poll := decodeChanges(t, c.call("GET", "/api/changes?cursor="+url.QueryEscape(start.Cursor), nil, 200))
	if !findChange(poll.Changes, func(change changeEntry) bool {
		return change.Action == "site.saved" && change.Resource == "12"
	}) {
		t.Fatalf("first poll missed the committed change: %+v", poll.Changes)
	}
	// The uncommitted row commits after the higher id was answered. The next
	// poll with the returned cursor must still deliver it (at least once).
	if e = txA.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	after := decodeChanges(t, c.call("GET", "/api/changes?cursor="+url.QueryEscape(poll.Cursor), nil, 200))
	if !findChange(after.Changes, func(change changeEntry) bool {
		return change.Action == "site.saved" && change.Resource == "11" && change.ID == rowA
	}) {
		t.Fatalf("lower id %d committed after higher id %d was skipped: %+v", rowA, rowB, after.Changes)
	}
}

func TestChangesFeedRetentionAndPagingIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	site := changesSite(t, c, "Retention", "retention.example.com")
	// Let the rows settle so each one-entry page advances the watermark.
	if _, e := a.db.Exec(context.Background(), "UPDATE audit_events SET at = now() - interval '10 minutes'"); e != nil {
		t.Fatal(e)
	}
	// Walk the whole recent window with a one-entry page: every entry exactly
	// once, in time order, and "more" only while entries remain.
	seen := map[string]bool{}
	sawSite := false
	cursor, pages := "", 0
	for {
		path := "/api/changes?limit=1"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		page := decodeChanges(t, c.call("GET", path, nil, 200))
		for _, change := range page.Changes {
			if seen[changeKey(change)] {
				t.Fatalf("entry repeated while paging: %+v", change)
			}
			seen[changeKey(change)] = true
			if change.SiteID == site {
				sawSite = true
			}
		}
		pages++
		cursor = page.Cursor
		if !page.More {
			break
		}
		if pages > 40 {
			t.Fatal("paging did not terminate")
		}
	}
	if !sawSite {
		t.Fatal("paged walk never saw the application's own change")
	}
	if pages < 2 {
		t.Fatalf("expected the one-entry pages to require more than one call, got %d", pages)
	}
	// A cursor older than the retained audit window is refused with a clear
	// answer instead of an incomplete list.
	old := mustChangesCursor(t, changesCursor{Version: changesCursorVersion, At: time.Now().Add(-721 * time.Hour).UTC(), Audit: 1, Alert: 1})
	body := c.call("GET", "/api/changes?cursor="+url.QueryEscape(old), nil, 410)
	if !strings.Contains(string(body), "cursor is older than the retained change history") {
		t.Fatalf("too-old answer is unclear: %s", body)
	}
	// Just inside the window is still answered.
	inside := mustChangesCursor(t, changesCursor{Version: changesCursorVersion, At: time.Now().Add(-719 * time.Hour).UTC()})
	c.call("GET", "/api/changes?cursor="+url.QueryEscape(inside), nil, 200)
	// A cursor whose own row was pruned is refused as well, however recent
	// its timestamp claims to be: entries recorded between it and the oldest
	// retained row are gone.
	last, e := decodeChangesCursor(cursor)
	if e != nil || last.Audit == 0 {
		t.Fatalf("paged cursor = %+v, %v", last, e)
	}
	if _, e = a.db.Exec(context.Background(), "INSERT INTO audit_events(actor,action,resource) VALUES('admin','site.saved','999')"); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(context.Background(), "DELETE FROM audit_events WHERE id=$1", last.Audit); e != nil {
		t.Fatal(e)
	}
	body = c.call("GET", "/api/changes?cursor="+url.QueryEscape(cursor), nil, 410)
	if !strings.Contains(string(body), "cursor is older than the retained change history") {
		t.Fatalf("pruned-row answer is unclear: %s", body)
	}
	// A cursor ahead of every row has nothing new to report, not an error.
	ahead := mustChangesCursor(t, changesCursor{Version: changesCursorVersion, At: time.Now().UTC(), Audit: 1 << 40, Alert: 1 << 40})
	if future := decodeChanges(t, c.call("GET", "/api/changes?cursor="+url.QueryEscape(ahead), nil, 200)); len(future.Changes) != 0 {
		t.Fatalf("a cursor ahead of every row returned %+v", future.Changes)
	}
}

func TestChangesFeedQuietAnswerBudgetIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	if _, e := a.db.Exec(context.Background(), "UPDATE audit_events SET at = now() - interval '2 hours'"); e != nil {
		t.Fatal(e)
	}
	first := decodeChanges(t, c.call("GET", "/api/changes?minutes=1", nil, 200))
	body := c.call("GET", "/api/changes?cursor="+url.QueryEscape(first.Cursor), nil, 200)
	quiet := decodeChanges(t, body)
	if len(quiet.Changes) != 0 || quiet.More {
		t.Fatalf("quiet follow-up returned %+v more=%t", quiet.Changes, quiet.More)
	}
	if len(body) >= 1024 {
		t.Fatalf("quiet answer is %d bytes, over the 1 KB budget: %s", len(body), body)
	}
}

func TestChangesFeedIncidentAndCatalogueIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	ctx := context.Background()
	site := changesSite(t, c, "Events", "events.example.com")
	start := decodeChanges(t, c.call("GET", "/api/changes", nil, 200))
	// One new alert is a new incident.
	if _, e := a.db.Exec(ctx, `INSERT INTO alerts(data) VALUES($1)`,
		`{"kind":"blocked_volume","site_id":`+itoa(site)+`,"title":"Blocked request volume","count":57,"at":"2026-01-01T00:00:00Z"}`); e != nil {
		t.Fatal(e)
	}
	// A feed sync is a rule entry; the upstream state change is its own type.
	var feed int64
	if e := a.db.QueryRow(ctx, "INSERT INTO rule_feeds(name,url,site_id) VALUES('Test feed','https://example.com/release.json',NULL) RETURNING id").Scan(&feed); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES('feed-worker','feed.synced',$1)", itoa(feed)); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES('system','acme.certificate.issued','7')"); e != nil {
		t.Fatal(e)
	}
	next := decodeChanges(t, c.call("GET", "/api/changes?cursor="+url.QueryEscape(start.Cursor), nil, 200))
	if !findChange(next.Changes, func(change changeEntry) bool {
		return change.Type == changesTypeIncident && change.ID > 0 && change.Kind == "blocked_volume" &&
			change.SiteID == site && change.Title == "Blocked request volume" && change.Count == 57
	}) {
		t.Fatalf("new alert missing from the feed: %+v", next.Changes)
	}
	if !findChange(next.Changes, func(change changeEntry) bool {
		return change.Type == changesTypeRule && change.Action == "feed.synced" && change.Actor == "feed-worker" && change.Resource == itoa(feed)
	}) {
		t.Fatalf("feed sync missing from the feed: %+v", next.Changes)
	}
	if !findChange(next.Changes, func(change changeEntry) bool {
		return change.Type == changesTypeUpstream && change.Action == "acme.certificate.issued" && change.Resource == "7"
	}) {
		t.Fatalf("upstream state change missing from the feed: %+v", next.Changes)
	}
}

func TestChangesFeedPermissionAndScopeIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	siteA := changesSite(t, c, "Scoped changes A", "scoped-a.example.com")
	siteB := changesSite(t, c, "Scoped changes B", "scoped-b.example.com")
	if _, e := a.db.Exec(context.Background(), "UPDATE audit_events SET at = now() - interval '2 hours'"); e != nil {
		t.Fatal(e)
	}
	// A scoped administrator sees only changes of their own application.
	c.call("POST", "/api/administrators", map[string]any{"username": "changes-scoped", "password": "changes scoped admin password 1", "role": "read_only", "application_scope": []int64{siteA}}, 201)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	scoped := testAPI{t, &http.Client{Jar: jar, Transport: srv.Client().Transport, Timeout: 30 * time.Second}, srv.URL, ""}
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "changes-scoped", "changes scoped admin password 1"))
	first := decodeChanges(t, scoped.call("GET", "/api/changes?minutes=180", nil, 200))
	for _, change := range first.Changes {
		if change.SiteID != siteA {
			t.Fatalf("scoped administrator saw an entry outside the scope: %+v", change)
		}
	}
	// A workspace-wide entry (a new catalogue rule, a global alert) is not
	// shown to a scoped caller either.
	if _, e := a.db.Exec(context.Background(), `INSERT INTO alerts(data) VALUES('{"kind":"access_log_loss","site_id":0,"title":"Access-log loss","count":3}')`); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(context.Background(), `INSERT INTO alerts(data) VALUES($1)`, `{"kind":"blocked_volume","site_id":`+itoa(siteB)+`,"title":"Other app","count":9}`); e != nil {
		t.Fatal(e)
	}
	next := decodeChanges(t, scoped.call("GET", "/api/changes?cursor="+url.QueryEscape(first.Cursor), nil, 200))
	if len(next.Changes) != 0 {
		t.Fatalf("scoped administrator saw unrelated entries: %+v", next.Changes)
	}
	// A named application outside the scope is refused; inside the scope works.
	scoped.call("GET", "/api/changes?site_id="+itoa(siteB), nil, 403)
	scoped.call("GET", "/api/changes?site_id="+itoa(siteA), nil, 200)
	// A rule change is attributed through its rule id: the scoped
	// administrator sees the change to its own application's rule only.
	ruleA := probeRule("path", "", "equals", "/scoped-a")
	ruleA.Scope.SiteID = siteA
	ruleAID := mustID(t, c.call("POST", "/api/rules", ruleA, 200))
	ruleB := probeRule("path", "", "equals", "/scoped-b")
	ruleB.Scope.SiteID = siteB
	mustID(t, c.call("POST", "/api/rules", ruleB, 200))
	rules := decodeChanges(t, scoped.call("GET", "/api/changes?cursor="+url.QueryEscape(next.Cursor), nil, 200))
	if len(rules.Changes) != 1 || rules.Changes[0].Action != "rule.created" || rules.Changes[0].Type != changesTypeRule ||
		rules.Changes[0].Resource != itoa(ruleAID) || rules.Changes[0].SiteID != siteA {
		t.Fatalf("scoped administrator rule changes = %+v", rules.Changes)
	}
	// An unscoped reader sees the other application's alert and the global one.
	all := decodeChanges(t, c.call("GET", "/api/changes", nil, 200))
	if !findChange(all.Changes, func(change changeEntry) bool { return change.Kind == "blocked_volume" && change.SiteID == siteB }) ||
		!findChange(all.Changes, func(change changeEntry) bool { return change.Kind == "access_log_loss" && change.SiteID == 0 }) {
		t.Fatalf("unscoped reader missed alerts: %+v", all.Changes)
	}
	// A read-scoped agent key gets the feed, narrowed to its own application;
	// naming another application is refused.
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	object := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Changes agent", "value": "127.0.0.1"}, 200))
	base := map[string]any{"name": "Changes key", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}}
	scopedSecret := boundaryKey(t, *c, boundaryInput(base, map[string]any{"scopes": []string{"read"}, "application_scope": []int64{siteA}}))
	bc := boundaryKeySession(t, srv, scopedSecret)
	agentPage := decodeChanges(t, []byte(bc.mustCall("get_changes", map[string]any{"input": map[string]any{"minutes": 60}})))
	for _, change := range agentPage.Changes {
		if change.SiteID != siteA {
			t.Fatalf("scoped key saw an entry outside its scope: %+v", change)
		}
	}
	if _, isErr := bc.call("get_changes", map[string]any{"input": map[string]any{"site_id": siteB}}); !isErr {
		t.Fatal("a scoped key read another application's changes")
	}
}

func TestChangesQueryValidation(t *testing.T) {
	t.Parallel()
	for _, query := range []string{"", "minutes=1", "minutes=1440", "limit=1", "limit=200", "site_id=3"} {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/changes?"+query, nil)
		if _, e := parseChangesQuery(r); e != nil {
			t.Fatalf("%q refused: %v", query, e)
		}
	}
	cursor := url.QueryEscape(mustChangesCursor(t, changesCursor{Version: changesCursorVersion, At: time.Now()}))
	for _, query := range []string{
		"minutes=0", "minutes=1441", "minutes=abc", "limit=0", "limit=201", "limit=abc",
		"site_id=0", "site_id=-1", "site_id=abc", "mystery=1", "cursor=not-a-cursor",
		"cursor=" + cursor + "&minutes=5",
	} {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/changes?"+query, nil)
		if _, e := parseChangesQuery(r); e == nil {
			t.Fatalf("%q accepted", query)
		}
	}
	// The cursor the server issues decodes to the same watermark.
	at := time.Now().UTC().Truncate(time.Microsecond)
	glyph, e := encodeChangesCursor(changesCursor{Version: changesCursorVersion, At: at, Audit: 4, Alert: 2})
	if e != nil {
		t.Fatal(e)
	}
	got, e := decodeChangesCursor(glyph)
	if e != nil || got.Audit != 4 || got.Alert != 2 || !got.At.Equal(at) {
		t.Fatalf("cursor round trip = %+v, %v", got, e)
	}
	wrongVersion := mustChangesCursor(t, changesCursor{Version: 2, At: at})
	for _, bad := range []string{"", "AAAA", strings.Repeat("A", changesCursorMax+1), wrongVersion} {
		if _, e := decodeChangesCursor(bad); e == nil {
			t.Fatalf("cursor %q accepted", bad)
		}
	}
}

func TestChangesClassificationAndAttribution(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"site.saved": changesTypeConfig, "policy.saved": changesTypeConfig, "protection.saved": changesTypeConfig,
		"rule.created": changesTypeRule, "rule.activated.block": changesTypeRule, "feed.synced": changesTypeRule,
		"policy.feed_updated": changesTypeRule, "signature_set.loaded": changesTypeRule,
		"acme.certificate.issued": changesTypeUpstream, "certificate.uploaded": changesTypeUpstream,
		"geolocation.synced": changesTypeUpstream, "dns.credential.saved": changesTypeUpstream,
		"temporary_block.created": changesTypeConfig, "temporary_block.cancelled": changesTypeConfig,
		"temporary_block.expired": changesTypeConfig,
	}
	for action, want := range cases {
		got, ok := changesAuditType(action)
		if !ok || got != want {
			t.Fatalf("action %q classified %q ok=%t, want %q", action, got, ok, want)
		}
	}
	for _, action := range []string{"login.succeeded", "login.failed", "logout", "session.revoked", "agent.tool_called", "agent.management_called", "agent.simulation_run", "saved_search.created", "alert.acknowledged", "application_auth.succeeded"} {
		if kind, ok := changesAuditType(action); ok {
			t.Fatalf("noise action %q classified as %q", action, kind)
		}
	}
	for resource, want := range map[string]int64{"12": 12, "12 kind=storage reason=x": 12, "site:9 endpoints:3 contract:4": 9, "temporary_block:4 site:12": 12, "temporary_block:4 site:0": 0, "temporary_block:4": 0, "": 0, "all": 0, "12x": 12, " 12": 0} {
		if got := changesResourceSiteID(resource); got != want {
			t.Fatalf("resource %q site = %d, want %d", resource, got, want)
		}
	}
	for resource, want := range map[string]int64{"101": 101, "101 simulation=x": 0, "": 0, "abc": 0, "0": 0} {
		if got := changesResourceID(resource); got != want {
			t.Fatalf("resource %q id = %d, want %d", resource, got, want)
		}
	}
	// An entry without an application is invisible to a scoped caller and
	// visible to an unscoped one; a site filter needs the matching site.
	workspace := changeEntry{Type: changesTypeRule, Action: "feed.synced"}
	siteA := changeEntry{Type: changesTypeConfig, SiteID: 2}
	siteB := changeEntry{Type: changesTypeConfig, SiteID: 3}
	if !changesVisible(workspace, 0, nil) || changesVisible(workspace, 0, []int64{2}) {
		t.Fatal("workspace entry visibility is wrong")
	}
	if !changesVisible(siteA, 0, []int64{2}) || changesVisible(siteA, 0, []int64{3}) || !changesVisible(siteA, 2, nil) || changesVisible(siteA, 3, nil) {
		t.Fatal("application entry visibility is wrong")
	}
	if changesVisible(siteB, 2, nil) {
		t.Fatal("a site filter returned another application's entry")
	}
	if got := truncateChangeText("abcdef", 4); got != "abc…" {
		t.Fatalf("truncation = %q", got)
	}
	if got := truncateChangeText("abc", 4); got != "abc" {
		t.Fatalf("short text changed: %q", got)
	}
	// The MCP input translation accepts only the documented keys.
	if _, e := changesQueryFromInput(json.RawMessage(`{"cursor":"c","limit":5,"site_id":2}`)); e != nil {
		t.Fatal(e)
	}
	if _, e := changesQueryFromInput(json.RawMessage(`{"limit":1.5}`)); e == nil {
		t.Fatal("fractional limit accepted")
	}
	if _, e := changesQueryFromInput(json.RawMessage(`{"unknown":1}`)); e == nil {
		t.Fatal("unknown key accepted")
	}
}
