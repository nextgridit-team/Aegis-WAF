package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// TestLiveSummaryFalsePositiveAndFiltersIntegration covers the false-positive
// storm shape, observed rows from the network decision and an observing
// custom rule, and the shared filters with the same rows.
func TestLiveSummaryFalsePositiveAndFiltersIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live summary false positive integration password")
	docs := liveSummarySite(t, c, "Docs", "docs.example.com")
	now := time.Now()
	batch := []accessEvent{}
	for _, peer := range []string{"198.51.100.10", "198.51.100.11"} {
		for range 3 {
			batch = append(batch, accessEvent{site: docs, at: now, method: "GET", status: 403, pathClass: "/search",
				host: "docs.example.com", peer: peer, blocked: true, results: []RuleResult{{RuleID: 101, Action: "block", Result: "matched"}}})
		}
	}
	batch = append(batch,
		accessEvent{site: docs, at: now, method: "GET", status: 200, pathClass: "/search", host: "docs.example.com",
			peer: "203.0.113.90", country: "US", blocked: false, network: networkAccessResult{Decision: "geo_block", Mode: "observe", WouldBlock: true}},
		accessEvent{site: docs, at: now, method: "GET", status: 200, pathClass: "/search", host: "docs.example.com",
			peer: "203.0.113.91", country: "CH", blocked: false, results: []RuleResult{{RuleID: 102, Action: "observe", Result: "matched"}}},
	)
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	summary := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?minutes=5", nil, 200))
	if summary.Totals.Requests != 8 || summary.Totals.Blocked != 6 || summary.Totals.Observed != 2 || summary.Totals.Allowed != 0 {
		t.Fatalf("totals = %+v", summary.Totals)
	}
	if len(summary.Groups.Items) != 1 {
		t.Fatalf("groups = %+v", summary.Groups.Items)
	}
	group := summary.Groups.Items[0]
	if group.RuleSet != "101" || group.Kind != "custom_rule" || group.Blocked != 6 || group.Clients != 2 ||
		group.Shape != "many_clients" || !group.FalsePositive || group.Advice.Code != "review_false_positive" {
		t.Fatalf("false-positive group = %+v", group)
	}
	if len(group.TopClients) != 2 || group.TopClients[0].Blocked != 3 || group.TopPaths[0].PathClass != "/search" || group.TopPaths[0].Blocked != 6 {
		t.Fatalf("group details = %+v %+v", group.TopClients, group.TopPaths)
	}
	if summary.Status.Code != liveStatusQuiet || len(summary.Incidents.Items) != 0 {
		t.Fatalf("six blocks over two peers is not an incident: %+v %+v", summary.Status, summary.Incidents)
	}
	if summary.Status.Message != "6 attack attempts from 2 addresses were blocked; no other request from them was answered." {
		t.Fatalf("quiet message = %q", summary.Status.Message)
	}
	kinds := map[string]liveSummaryKindCount{}
	for _, kind := range summary.Top.Kinds {
		kinds[kind.Kind] = kind
	}
	if kinds["custom_rule"].Blocked != 6 || kinds["custom_rule"].Observed != 1 || kinds["country"].Observed != 1 {
		t.Fatalf("top kinds = %+v", summary.Top.Kinds)
	}
	// The observed filter selects the two would-block rows and their kinds.
	observed := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?result=observed", nil, 200))
	if observed.Totals.Requests != 2 || observed.Totals.Observed != 2 || observed.Totals.Blocked != 0 {
		t.Fatalf("observed totals = %+v", observed.Totals)
	}
	// Filters: country, client address, text search and the LAN switch.
	for _, test := range []struct {
		query string
		want  liveSummaryCounts
	}{
		{"?country=US", liveSummaryCounts{Requests: 1, Observed: 1}},
		{"?country=us&minutes=1", liveSummaryCounts{Requests: 1, Observed: 1}},
		{"?client_ip=198.51.100.10", liveSummaryCounts{Requests: 3, Blocked: 3}},
		{"?client_ip=198.51.100.0%2F24", liveSummaryCounts{Requests: 6, Blocked: 6}},
		{"?q=Docs", liveSummaryCounts{Requests: 8, Blocked: 6, Observed: 2}},
		{"?q=101", liveSummaryCounts{Requests: 6, Blocked: 6}},
		// A text search reads the same fields the filters use, so "US" also
		// matches the custom_rule kind code (substring "us").
		{"?q=US", liveSummaryCounts{Requests: 8, Blocked: 6, Observed: 2}},
		{"?q=United", liveSummaryCounts{Requests: 1, Observed: 1}},
		{"?q=custom_rule", liveSummaryCounts{Requests: 7, Blocked: 6, Observed: 1}},
		{"?q=missing-value", liveSummaryCounts{}},
		{"?source=lan", liveSummaryCounts{}},
		{"?exclude_local=true", liveSummaryCounts{Requests: 8, Blocked: 6, Observed: 2}},
		{"?source=internet", liveSummaryCounts{Requests: 8, Blocked: 6, Observed: 2}},
	} {
		got := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary"+test.query, nil, 200))
		if got.Totals.liveSummaryCounts != test.want {
			t.Errorf("%s totals = %+v, want %+v", test.query, got.Totals.liveSummaryCounts, test.want)
		}
	}
	// Windows change the timeline length in half-minute steps.
	for _, minutes := range []int{1, 5, 15, 30, 60} {
		body := c.call("GET", "/api/live-traffic/summary?minutes="+itoa(int64(minutes))+"&parts=top", nil, 200)
		var report struct {
			Minutes  int `json:"minutes"`
			Timeline struct {
				Allowed []int64 `json:"allowed"`
			} `json:"timeline"`
		}
		if e := json.Unmarshal(body, &report); e != nil {
			t.Fatal(e)
		}
		if report.Minutes != minutes || len(report.Timeline.Allowed) != minutes*2 {
			t.Errorf("minutes=%d: timeline steps=%d", minutes, len(report.Timeline.Allowed))
		}
	}
	// A bad parameter is refused rather than silently widening the view.
	c.call("GET", "/api/live-traffic/summary?unknown=1", nil, 400)
	c.call("GET", "/api/live-traffic/summary?minutes=2", nil, 400)
	c.call("GET", "/api/live-traffic/summary?parts=everything", nil, 400)
	c.call("GET", "/api/live-traffic?unknown=1", nil, 400)
	c.call("GET", "/api/live-traffic?minutes=5", nil, 400)
}
