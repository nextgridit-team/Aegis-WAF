// Access-log filter tests: the method filter and the newer-than cursor over
// the real PostgreSQL log.
package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The access log's method filter and its newer-than cursor. Rows newer than a
// known row id are read forward, oldest first, so each poll sees only rows
// that arrived since the previous one - from every replica, because the row id
// comes from one shared sequence.

func TestAccessLogMethodFilterIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	site := investigationSite(t, c, "Methods", "methods.example.com")
	base := time.Now().Add(-time.Hour).UTC()
	events := []accessEvent{
		{at: base, site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.10", requestID: "method-get"},
		{at: base.Add(time.Second), site: site, method: "POST", status: 403, duration: 1, peer: "198.51.100.11", blocked: true, requestID: "method-post"},
		{at: base.Add(2 * time.Second), site: site, method: "M-SEARCH", status: 200, duration: 1, peer: "198.51.100.12", requestID: "method-search"},
	}
	if e := a.storeAccessBatch(context.Background(), events); e != nil {
		t.Fatal(e)
	}
	names := func(t *testing.T, query string) []string {
		t.Helper()
		rows := decodeAccessRows(t, c.call("GET", "/api/access-logs?"+query, nil, 200))
		out := make([]string, 0, len(rows))
		for _, row := range rows {
			id, ok := row["request_id"].(string)
			if !ok {
				t.Fatalf("row has no request_id: %v", row)
			}
			out = append(out, id)
		}
		return out
	}
	got := names(t, "site_id="+itoa(site)+"&method=POST")
	if len(got) != 1 || got[0] != "method-post" {
		t.Fatalf("method=POST returned %v", got)
	}
	// The filter is case-insensitive and accepts a method with a hyphen.
	got = names(t, "site_id="+itoa(site)+"&method=m-search")
	if len(got) != 1 || got[0] != "method-search" {
		t.Fatalf("method=m-search returned %v", got)
	}
	// It ANDs with the other filters instead of widening them.
	got = names(t, "site_id="+itoa(site)+"&method=POST&blocked=true")
	if len(got) != 1 || got[0] != "method-post" {
		t.Fatalf("method+blocked returned %v", got)
	}
	if got = names(t, "site_id="+itoa(site)+"&method=DELETE"); len(got) != 0 {
		t.Fatalf("method=DELETE returned %v", got)
	}
	for _, query := range []string{"method=G3T", "method=GET+POST", "method=" + strings.Repeat("A", 17), "after_id=-1", "after_id=abc", "after_id=1.5"} {
		c.call("GET", "/api/access-logs?"+query, nil, 400)
	}
	c.call("GET", "/api/access-logs?method=get", nil, 200)
}

func TestAccessLogAfterIDSkipsNothingAcrossReplicasIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	site := investigationSite(t, c, "Poll", "poll.example.com")
	base := time.Now().Add(-time.Hour).UTC()
	// Two replicas wrote these rows, interleaved in time: one shared id
	// sequence covers both.
	seed := []accessEvent{
		{at: base, site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.10", requestID: "poll-1", replica: "replica-a", sequence: 1},
		{at: base.Add(time.Second), site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.11", requestID: "poll-2", replica: "replica-b", sequence: 1},
		{at: base.Add(2 * time.Second), site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.12", requestID: "poll-3", replica: "replica-a", sequence: 2},
		{at: base.Add(3 * time.Second), site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.13", requestID: "poll-4", replica: "replica-b", sequence: 2},
		{at: base.Add(4 * time.Second), site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.14", requestID: "poll-5", replica: "replica-a", sequence: 3},
	}
	if e := a.storeAccessBatch(context.Background(), seed); e != nil {
		t.Fatal(e)
	}
	// A first poll reads forward from the start, a page of two at a time.
	first := decodePageEnvelope(t, c.call("GET", "/api/access-logs?site_id="+itoa(site)+"&after_id=0&limit=2", nil, 200))
	if len(first.Rows) != 2 || first.Rows[0]["request_id"] != "poll-1" || first.Rows[1]["request_id"] != "poll-2" {
		t.Fatalf("first page = %v", first.Rows)
	}
	if first.NextCursor != "" {
		t.Fatalf("after_id read returned a paging cursor %q", first.NextCursor)
	}
	if accessRowID(t, first.Rows[0]) >= accessRowID(t, first.Rows[1]) {
		t.Fatalf("after_id rows are not in ascending id order: %v", first.Rows)
	}
	// Two different replicas answer the next polls with the cursor from the
	// page before: no row is repeated and none skipped.
	second := decodePageEnvelope(t, c.call("GET", "/api/access-logs?site_id="+itoa(site)+"&after_id="+itoa(accessRowID(t, first.Rows[1]))+"&limit=2", nil, 200))
	if len(second.Rows) != 2 || second.Rows[0]["request_id"] != "poll-3" || second.Rows[1]["request_id"] != "poll-4" {
		t.Fatalf("second page = %v", second.Rows)
	}
	// A row from the other replica arriving after the last id is still seen.
	late := accessEvent{at: base.Add(5 * time.Second), site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.15", requestID: "poll-6", replica: "replica-b", sequence: 3}
	if e := a.storeAccessBatch(context.Background(), []accessEvent{late}); e != nil {
		t.Fatal(e)
	}
	third := decodePageEnvelope(t, c.call("GET", "/api/access-logs?site_id="+itoa(site)+"&after_id="+itoa(accessRowID(t, second.Rows[1])), nil, 200))
	if len(third.Rows) != 2 || third.Rows[0]["request_id"] != "poll-5" || third.Rows[1]["request_id"] != "poll-6" {
		t.Fatalf("third page = %v", third.Rows)
	}
	// after_id combines with the method filter and never with the paging
	// cursor of the newest-first listing.
	page := decodePageEnvelope(t, c.call("GET", "/api/access-logs?site_id="+itoa(site)+"&limit=1", nil, 200))
	if page.NextCursor == "" {
		t.Fatal("newest-first listing returned no next_cursor")
	}
	c.call("GET", "/api/access-logs?site_id="+itoa(site)+"&after_id=0&cursor="+page.NextCursor, nil, 400)
}

// accessRowID reads one decoded access row's numeric id.
func accessRowID(t *testing.T, row map[string]any) int64 {
	t.Helper()
	id, ok := row["id"].(float64)
	if !ok || id < 1 {
		t.Fatalf("access row has no id: %v", row)
	}
	return int64(id)
}

func TestAccessLogAfterIDExportOrderIntegration(t *testing.T) {
	t.Parallel()
	a, c := investigationReplica(t)
	site := investigationSite(t, c, "Export order", "export-order.example.com")
	base := time.Now().Add(-time.Hour).UTC()
	events := []accessEvent{
		{at: base, site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.20", requestID: "export-1"},
		{at: base.Add(time.Second), site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.21", requestID: "export-2"},
		{at: base.Add(2 * time.Second), site: site, method: "GET", status: 200, duration: 1, peer: "198.51.100.22", requestID: "export-3"},
	}
	if e := a.storeAccessBatch(context.Background(), events); e != nil {
		t.Fatal(e)
	}
	// The listing and both export formats use the same oldest-first order
	// when after_id selects the forward window.
	listed := decodeAccessRows(t, c.call("GET", "/api/access-logs?site_id="+itoa(site)+"&after_id=0", nil, 200))
	data := c.call("GET", "/api/access-logs/export?format=json&after_id=0&site_id="+itoa(site), nil, 200)
	var exported []map[string]any
	if e := json.Unmarshal(data, &exported); e != nil {
		t.Fatalf("json export: %v (%s)", e, data)
	}
	if len(listed) != 3 || len(exported) != 3 {
		t.Fatalf("listing=%d export=%d rows", len(listed), len(exported))
	}
	for n := range listed {
		if listed[n]["request_id"] != exported[n]["request_id"] {
			t.Fatalf("json export order differs from listing: listing %v export %v", listed, exported)
		}
	}
	csvBody := c.call("GET", "/api/access-logs/export?format=csv&after_id=0&site_id="+itoa(site), nil, 200)
	lines := strings.Split(strings.TrimSpace(string(csvBody)), "\n")
	header := strings.Split(lines[0], ",")
	requestColumn := -1
	for n, name := range header {
		if name == "request_id" {
			requestColumn = n
		}
	}
	if len(lines) != 4 || requestColumn < 0 {
		t.Fatalf("csv export lines=%d header=%v", len(lines), header)
	}
	for n, want := range []string{"export-1", "export-2", "export-3"} {
		fields := strings.Split(lines[n+1], ",")
		if requestColumn >= len(fields) || fields[requestColumn] != want {
			t.Fatalf("csv row %d = %q, want %s", n+1, lines[n+1], want)
		}
	}
}

func TestAccessLogFilterParsing(t *testing.T) {
	t.Parallel()
	for _, query := range []string{"method=post", "method=M-SEARCH", "after_id=0", "after_id=12"} {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/access-logs?"+query, nil)
		if _, e := parseAccessLogQuery(r); e != nil {
			t.Fatalf("%s refused: %v", query, e)
		}
	}
	for _, query := range []string{"method=G3T", "method=GET%20POST", "method=" + strings.Repeat("A", 17), "after_id=-1", "after_id=x", "after_id=99999999999999999999999"} {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/access-logs?"+query, nil)
		if _, e := parseAccessLogQuery(r); e == nil {
			t.Fatalf("%s accepted", query)
		}
	}
}
