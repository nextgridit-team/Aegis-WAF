package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The routes that validate query parameters through an allowlist share one
// strict reader for the query string. It refuses a query the standard
// request map cannot fully represent, naming the first pair it stops at, so
// every pair reaches the allowlist check instead of a subset of them.

// An unrepresentable pair is refused with 400 on every strict route, in both
// directions the reader pins: the refusal happens, and it happens on the
// route whose own parameter the pair shadows.
func TestStrictQueryRoutesRefuseUnrepresentablePairs(t *testing.T) {
	t.Parallel()
	_, c := investigationReplica(t)
	site := investigationSite(t, c, "Strict query", "strict.example.com")
	cases := []struct{ name, path string }{
		{"access-logs listing", "/api/access-logs?site_id=" + itoa(site) + ";blocked=true"},
		{"access-logs export", "/api/access-logs/export?site_id=" + itoa(site) + ";format=csv"},
		{"audit listing", "/api/audit?actor=strict;action=test"},
		{"client-risk listing", "/api/client-risk?site_id=" + itoa(site) + ";limit=50"},
		{"live-traffic tail", "/api/live-traffic?site_id=" + itoa(site) + ";country=nl"},
		{"live-traffic summary", "/api/live-traffic/summary?site_id=" + itoa(site) + ";country=nl"},
		{"saved-search apply", "/api/saved-searches/999999/apply?blocked=true;site_id=" + itoa(site)},
	}
	for _, tc := range cases {
		body := c.call("GET", tc.path, nil, 400)
		if !strings.Contains(string(body), "query") {
			t.Fatalf("%s: refusal must name the query problem: %s", tc.name, body)
		}
	}
}

// Every documented parameter shape that parses today keeps parsing: ordinary
// filters, percent-encoded delimiters inside values, and empty queries.
func TestStrictQueryRoutesKeepDocumentedShapes(t *testing.T) {
	t.Parallel()
	_, c := investigationReplica(t)
	site := investigationSite(t, c, "Strict query", "strict.example.com")
	kept := []struct{ name, path string }{
		{"access-logs filters", "/api/access-logs?site_id=" + itoa(site) + "&blocked=true"},
		{"access-logs encoded delimiter", "/api/access-logs?site_id=" + itoa(site) + "&q=semicolon%3Bin%20value"},
		{"access-logs empty query", "/api/access-logs"},
		{"access-logs export", "/api/access-logs/export?site_id=" + itoa(site) + "&format=csv"},
		{"audit filters", "/api/audit?actor=strict&action=test"},
		{"client-risk filters", "/api/client-risk?site_id=" + itoa(site) + "&limit=50"},
		{"live-traffic filters", "/api/live-traffic?site_id=" + itoa(site) + "&country=nl"},
		{"live-traffic summary filters", "/api/live-traffic/summary?minutes=5&site_id=" + itoa(site)},
	}
	for _, tc := range kept {
		c.call("GET", tc.path, nil, 200)
	}
	// The apply route accepts an empty query and answers by the resource:
	// with no saved search under this id the answer is 404, not a query
	// refusal, so an empty query must not be mistaken for a filter.
	c.call("GET", "/api/saved-searches/999999/apply", nil, 404)
}

// The shared reader itself: a pair the parser skips is refused with the pair
// named, an invalid escape is refused the same way, and a representable
// query decodes exactly as the request's own map would.
func TestStrictQueryValues(t *testing.T) {
	request := func(query string) *http.Request {
		return httptest.NewRequestWithContext(context.Background(), "GET", "/x?"+query, nil)
	}
	if _, e := strictQueryValues(request("site_id=1;country=nl")); e == nil || !strings.Contains(e.Error(), "site_id=1;country=nl") {
		t.Fatalf("semicolon pair must be refused with the pair named: %v", e)
	}
	if _, e := strictQueryValues(request("status=%zz")); e == nil || !strings.Contains(e.Error(), "status=%zz") {
		t.Fatalf("invalid escape must be refused with the pair named: %v", e)
	}
	values, e := strictQueryValues(request("q=a%3Bb&site_id=2"))
	if e != nil || values.Get("q") != "a;b" || values.Get("site_id") != "2" {
		t.Fatalf("representable query must decode unchanged: %v %v", values, e)
	}
	if values, e := strictQueryValues(request("")); e != nil || len(values) != 0 {
		t.Fatalf("empty query must stay empty: %v %v", values, e)
	}
	// A long pair is still named, bounded, so a refusal stays a short message.
	if _, e := strictQueryValues(request("q=" + strings.Repeat("a", 400) + ";blocked=true")); e == nil || len(e.Error()) > 160 {
		t.Fatalf("long pair must be named within a bounded message: %v", e)
	}
}
