package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The forwarding leg must be measured, not estimated: a slow upstream has to
// show up as upstream time on the access event, with the WAF-added remainder
// staying small.
func TestUpstreamTimeMeasuredOnForwardingPath(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(80 * time.Millisecond)
		w.WriteHeader(200)
		writeTestString(t, w, "ok")
	}))
	defer up.Close()
	u, e := url.Parse(up.URL)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 10)}
	a.active.Store(&snapshot{version: 1, routes: map[string]*route{"app.example.com": {site: Site{ID: 1}, proxy: newProxy(u, true)}}})
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com/api/items/42", nil)
	r.RemoteAddr = "192.0.2.10:1234"
	w := httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	event := <-a.access
	if event.upstreamUS < 70000 {
		t.Fatalf("upstream time not measured: %dµs", event.upstreamUS)
	}
	// duration_ms is millisecond-truncated while upstream is microsecond
	// precise, so the upstream leg may exceed it by at most rounding.
	if event.upstreamUS > event.duration*1000+1500 {
		t.Fatalf("upstream %dµs exceeds total %dms", event.upstreamUS, event.duration)
	}
	if event.pathClass != "/api/items/{id}" {
		t.Fatalf("path class = %q", event.pathClass)
	}
	if event.responseSource != "upstream" {
		t.Fatalf("response source = %q", event.responseSource)
	}
}

// Requests the WAF answers itself (redirects, blocks) never reach the
// forwarding leg, so they record no upstream time.
func TestUpstreamTimeAbsentWhenNotForwarded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	u, e := url.Parse(up.URL)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 10)}
	a.active.Store(&snapshot{version: 1, routes: map[string]*route{"app.example.com": {site: Site{ID: 1, RedirectHTTPS: true}, proxy: newProxy(u, true)}}})
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com/api/items/42", nil)
	w := httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != http.StatusPermanentRedirect {
		t.Fatalf("status %d", w.Code)
	}
	event := <-a.access
	if event.upstreamUS != 0 {
		t.Fatalf("unforwarded request recorded upstream time: %dµs", event.upstreamUS)
	}
	if event.responseSource != "redirect" {
		t.Fatalf("response source = %q", event.responseSource)
	}
}

func TestEndpointCostsAPI(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	c := testAPI{t, client, server.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "correct horse battery gateway", "secret": cfg.BootstrapSecret}, 201)
	data := c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "correct horse battery gateway"}, 200)
	var login map[string]string
	mustDecode(t, data, &login)
	c.csrf = login["csrf"]
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	site := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Cost app", "hostnames": []string{"cost.example.com"}, "upstream": up.URL, "enabled": true}, 200))
	// Two requests to one normalized class (one forwarded, one blocked) plus
	// a quieter class, exactly as the forwarding path would record them.
	events := []accessEvent{
		{at: time.Now(), site: site, method: "GET", status: 200, duration: 60, upstreamUS: 55000, peer: "192.0.2.10", pathClass: "/api/items/{id}", responseSource: "upstream", results: []RuleResult{{RuleID: 4, Action: "block", Result: "matched"}}},
		{at: time.Now(), site: site, method: "GET", status: 403, duration: 8, peer: "192.0.2.11", pathClass: "/api/items/{id}", responseSource: "waf", blocked: true},
		{at: time.Now(), site: site, method: "GET", status: 200, duration: 30, upstreamUS: 28000, peer: "192.0.2.12", pathClass: "/health", responseSource: "upstream"},
		{at: time.Now(), site: site, method: "GET", status: 200, duration: 5, peer: "192.0.2.13", pathClass: "", responseSource: "waf"},
	}
	if e := a.storeAccessBatch(context.Background(), events); e != nil {
		t.Fatal(e)
	}
	data = c.call("GET", "/api/endpoint-costs?site_id="+itoa(site)+"&hours=2", nil, 200)
	if strings.Contains(string(data), "192.0.2.") {
		t.Fatalf("endpoint costs leak client addresses: %s", data)
	}
	var report struct {
		SiteID    int64 `json:"site_id"`
		Hours     int   `json:"hours"`
		Endpoints []struct {
			PathClass  string  `json:"path_class"`
			Requests   int64   `json:"requests"`
			Blocked    int64   `json:"blocked"`
			Forwarded  int64   `json:"forwarded"`
			TotalP50MS float64 `json:"total_p50_ms"`
			TotalP95MS float64 `json:"total_p95_ms"`
			AddedP50MS float64 `json:"added_p50_ms"`
			AddedP95MS float64 `json:"added_p95_ms"`
			TopRules   []struct {
				RuleID int64 `json:"rule_id"`
				Count  int64 `json:"count"`
			} `json:"top_rules"`
		} `json:"endpoints"`
	}
	if e := json.Unmarshal(data, &report); e != nil {
		t.Fatalf("invalid report: %v (%s)", e, data)
	}
	if report.SiteID != site || report.Hours != 2 {
		t.Fatalf("unexpected scope: %+v", report)
	}
	if len(report.Endpoints) != 2 {
		t.Fatalf("endpoints = %+v", report.Endpoints)
	}
	first := report.Endpoints[0]
	if first.PathClass != "/api/items/{id}" || first.Requests != 2 || first.Blocked != 1 || first.Forwarded != 1 {
		t.Fatalf("first endpoint = %+v", first)
	}
	// The only forwarded row took 60ms total with 55ms upstream: 5ms added.
	if first.AddedP50MS != 5 || first.AddedP95MS != 5 {
		t.Fatalf("added percentiles = %v/%v, want 5/5", first.AddedP50MS, first.AddedP95MS)
	}
	if first.TotalP50MS != 8 && first.TotalP50MS != 60 {
		t.Fatalf("total p50 = %v", first.TotalP50MS)
	}
	if first.TotalP95MS != 60 {
		t.Fatalf("total p95 = %v", first.TotalP95MS)
	}
	if len(first.TopRules) != 1 || first.TopRules[0].RuleID != 4 || first.TopRules[0].Count != 1 {
		t.Fatalf("top rules = %+v", first.TopRules)
	}
	second := report.Endpoints[1]
	if second.PathClass != "/health" || second.Requests != 1 || second.AddedP50MS != 2 {
		t.Fatalf("second endpoint = %+v", second)
	}
	// Parameter validation.
	c.call("GET", "/api/endpoint-costs", nil, 400)
	c.call("GET", "/api/endpoint-costs?site_id="+strconv.FormatInt(site, 10)+"&hours=0", nil, 400)
	c.call("GET", "/api/endpoint-costs?site_id="+strconv.FormatInt(site, 10)+"&hours=169", nil, 400)
	c.call("GET", "/api/endpoint-costs?site_id=abc", nil, 400)
	// The lookback is honored: rows outside the window disappear.
	if _, e := a.db.Exec(context.Background(), "UPDATE access_logs SET at=now()-interval '10 hours'"); e != nil {
		t.Fatal(e)
	}
	data = c.call("GET", "/api/endpoint-costs?site_id="+strconv.FormatInt(site, 10)+"&hours=2", nil, 200)
	mustDecode(t, data, &report)
	if len(report.Endpoints) != 0 {
		t.Fatalf("rows outside the lookback still reported: %+v", report.Endpoints)
	}
}

// Garbage paths — invalid UTF-8, NUL bytes, cut multi-byte runes — must all
// classify into a class PostgreSQL text accepts. One bad class fails the whole
// access-log CopyFrom batch (issue #46 closed invalid UTF-8; issue #75 closed
// the NUL byte, which is valid UTF-8 and so survived ToValidUTF8; it is
// rewritten to the replacement rune like an invalid sequence), dropping
// every row in the batch. Each garbage event stores in the same batch as a
// valid sibling whose persistence proves the batch survived.
func TestGarbagePathClassStoresThroughBatch(t *testing.T) {
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	aDB := newTestReplica(t, cfg)
	ctx := context.Background()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	u, e := url.Parse(up.URL)
	if e != nil {
		t.Fatal(e)
	}
	aPub := &App{access: make(chan accessEvent, 10)}
	aPub.active.Store(&snapshot{version: 1, routes: map[string]*route{"app.example.com": {site: Site{ID: 1}, proxy: newProxy(u, true)}}})
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/api/items/%ff%fe", "/api/items/\ufffd"},
		{"/api/items/a%00b", "/api/items/a" + string(utf8.RuneError) + "b"},
		{"/api/items/%ff%fe%00", "/api/items/" + string(utf8.RuneError) + string(utf8.RuneError)},
		{"/api/items/a%e2%82", "/api/items/a\ufffd"},
	} {
		// A fresh valid sibling rides the same CopyFrom batch as the
		// garbage-path event; a class that still poisons the batch drops
		// this sibling's row with it.
		sib := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com/api/items/42", nil)
		sib.RemoteAddr = "192.0.2.10:1234"
		sw := httptest.NewRecorder()
		aPub.Public(sw, sib)
		sibling := <-aPub.access

		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com"+tc.path, nil)
		r.RemoteAddr = "192.0.2.10:1234"
		w := httptest.NewRecorder()
		aPub.Public(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: status %d", tc.path, w.Code)
		}
		event := <-aPub.access
		if err := aDB.storeAccessBatch(ctx, []accessEvent{sibling, event}); err != nil {
			t.Fatalf("%s: batch store failed: %v", tc.path, err)
		}
		if !utf8.ValidString(event.pathClass) {
			t.Fatalf("%s: path class %q is not valid UTF-8", tc.path, event.pathClass)
		}
		if i := strings.IndexByte(event.pathClass, 0); i >= 0 {
			t.Fatalf("%s: path class %q contains a NUL byte", tc.path, event.pathClass)
		}
		if event.pathClass != tc.want {
			t.Fatalf("%s: path class = %q, want %q", tc.path, event.pathClass, tc.want)
		}
		// Both rows persisted: the sanitized garbage event and the valid
		// sibling that shared its batch.
		var count int
		if e := aDB.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE request_id=$1", event.requestID).Scan(&count); e != nil || count != 1 {
			t.Fatalf("%s: garbage-path row count %d (err %v), want 1", tc.path, count, e)
		}
		var stored string
		if e := aDB.db.QueryRow(ctx, "SELECT path_class FROM access_logs WHERE request_id=$1", sibling.requestID).Scan(&stored); e != nil || stored != "/api/items/{id}" {
			t.Fatalf("%s: valid sibling not stored alongside (class %q, err %v)", tc.path, stored, e)
		}
	}
}

// The sanitizer is load-bearing, not decorative: a class that bypasses
// normalizePathClass must keep failing the access-log batch instead of
// storing unencodable bytes. The batch is one transaction, so the valid
// sibling that rode with the poisoned event must not survive either.
func TestBatchStrictOnUnsanitizedPathClass(t *testing.T) {
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	aDB := newTestReplica(t, cfg)
	ctx := context.Background()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	u, e := url.Parse(up.URL)
	if e != nil {
		t.Fatal(e)
	}
	aPub := &App{access: make(chan accessEvent, 10)}
	aPub.active.Store(&snapshot{version: 1, routes: map[string]*route{"app.example.com": {site: Site{ID: 1}, proxy: newProxy(u, true)}}})
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com/api/items/42", nil)
	r.RemoteAddr = "192.0.2.10:1234"
	aPub.Public(httptest.NewRecorder(), r)
	sibling := <-aPub.access
	for _, tc := range []struct {
		name  string
		class string
	}{
		{"NUL", "/api/items/a\x00b"},
		{"invalid UTF-8", "/api/items/\xff"},
	} {
		poison := sibling
		poison.requestID = sibling.requestID + "-strict-" + strconv.Itoa(len(tc.name))
		poison.pathClass = tc.class
		if err := aDB.storeAccessBatch(ctx, []accessEvent{sibling, poison}); err == nil {
			t.Fatalf("%s: batch stored an unsanitized path class %q", tc.name, tc.class)
		}
		for _, id := range []string{sibling.requestID, poison.requestID} {
			var count int
			if e := aDB.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE request_id=$1", id).Scan(&count); e != nil || count != 0 {
				t.Fatalf("%s: request %s persisted %d rows (err %v) after a rejected batch, want 0", tc.name, id, count, e)
			}
		}
	}
}
