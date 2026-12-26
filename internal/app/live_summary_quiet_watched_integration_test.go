package app

import (
	"context"
	"testing"
	"time"
)

// TestLiveSummaryQuietMessageCountsWatchedRequestsIntegration pins the quiet
// summary's answered figure for watched-only traffic from blocked addresses:
// an address with blocked and watched requests is not reported as having
// nothing else answered, and the watched-only count is named.
func TestLiveSummaryQuietMessageCountsWatchedRequestsIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live summary quiet watched integration password")
	docs := liveSummarySite(t, c, "Docs", "docs.example.com")
	now := time.Now()
	blocked := func(peer string) accessEvent {
		return accessEvent{site: docs, at: now, method: "GET", status: 403, pathClass: "/search",
			host: "docs.example.com", peer: peer, blocked: true, results: []RuleResult{{RuleID: 101, Action: "block", Result: "matched"}}}
	}
	allowed := func(peer string) accessEvent {
		return accessEvent{site: docs, at: now, method: "GET", status: 200, pathClass: "/search",
			host: "docs.example.com", peer: peer, blocked: false}
	}
	watched := func(peer string) accessEvent {
		return accessEvent{site: docs, at: now, method: "GET", status: 200, pathClass: "/search",
			host: "docs.example.com", peer: peer, blocked: false, results: []RuleResult{{RuleID: 102, Action: "observe", Result: "matched"}}}
	}
	watchedOnly, mixed := "198.51.100.20", "198.51.100.21"
	batch := []accessEvent{
		blocked(watchedOnly), blocked(watchedOnly), watched(watchedOnly), watched(watchedOnly), watched(watchedOnly),
		blocked(mixed), blocked(mixed), allowed(mixed), watched(mixed), watched(mixed),
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	cases := []struct {
		query string
		want  string
	}{
		{"?client_ip=" + watchedOnly, "2 attack attempts from 1 address were blocked; 3 other requests from the same address were answered (3 watched only)."},
		{"?client_ip=" + mixed, "2 attack attempts from 1 address were blocked; 3 other requests from the same address were answered (2 watched only)."},
		{"", "4 attack attempts from 2 addresses were blocked; 6 other requests from them were answered (5 watched only)."},
	}
	for _, tc := range cases {
		summary := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?minutes=5"+tc.query, nil, 200))
		if summary.Status.Code != liveStatusQuiet || summary.Status.Message != tc.want {
			t.Errorf("%q: status = %+v, want message %q", tc.query, summary.Status, tc.want)
		}
	}
	// The existing rule-free figure keeps its meaning: only the one allowed
	// request that matched no rule counts there.
	all := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?minutes=5", nil, 200))
	if all.Groups.AllowedFromBlockedPeers != 1 {
		t.Errorf("allowed_from_blocked_peers = %d, want 1", all.Groups.AllowedFromBlockedPeers)
	}
}
