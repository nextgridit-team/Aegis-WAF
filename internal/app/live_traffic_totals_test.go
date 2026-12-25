package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestLiveLocalPredicateMatchesClassificationIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	peers := []string{
		"10.0.0.1", "172.16.5.4", "172.31.255.254", "172.32.0.1",
		"192.168.1.9", "192.169.0.1", "127.0.0.1", "169.254.10.2",
		"169.255.0.1", "fd12:3456:789a::1", "fec0::1", "::1", "fe80::1",
		"fe80::1%eth0", "::ffff:10.0.0.1", "::ffff:172.16.5.4",
		"::ffff:192.168.1.9", "::ffff:127.0.0.1", "::ffff:169.254.10.2",
		"::ffff:198.51.100.24", "198.51.100.24", "2001:db8::1", "", "not-an-ip",
	}
	query := `SELECT v.p, COALESCE((` + liveLocalSQLPredicate("v.p", "''") + `), false) FROM (SELECT unnest($1::text[]) AS p) v`
	rows, e := a.db.Query(context.Background(), query, peers)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	checked := 0
	for rows.Next() {
		var peer string
		var lan bool
		if e = rows.Scan(&peer, &lan); e != nil {
			t.Fatal(e)
		}
		checked++
		if want := liveSourceNetwork(peer, "") == liveSourceLAN; lan != want {
			t.Errorf("SQL local predicate for %q = %v, Go classification = %v", peer, lan, want)
		}
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	if checked != len(peers) {
		t.Fatalf("checked %d peers, want %d", checked, len(peers))
	}
}

func TestLiveTrafficTotalsIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live traffic totals integration password")
	for _, site := range []struct {
		id      int64
		enabled bool
	}{{7, true}, {8, true}, {9, true}, {10, true}, {11, true}} {
		if _, e := a.db.Exec(ctx, `INSERT INTO sites(id,name,hostnames,upstream,enabled) VALUES($1,$2,ARRAY[$3],'http://127.0.0.1:9',$4)`,
			site.id, "App "+string(rune('A'+site.id)), "app"+string(rune('a'+site.id))+".example.test", site.enabled); e != nil {
			t.Fatal(e)
		}
	}
	now := time.Now()
	makeEvent := func(site int64, blocked bool, peer, locationSource string) accessEvent {
		return accessEvent{site: site, method: "GET", status: 200, at: now, peer: peer, blocked: blocked, locationSource: locationSource}
	}
	batch := []accessEvent{
		makeEvent(10, false, "not-an-ip", ""),
		makeEvent(9, false, "198.51.100.24", ""),
		makeEvent(9, false, "198.51.100.24", "local_reference"),
		makeEvent(8, false, "198.51.100.10", ""),
		makeEvent(8, true, "::ffff:10.0.0.9", ""),
		makeEvent(8, false, "127.0.0.1", ""),
	}
	for range 180 {
		batch = append(batch, makeEvent(7, false, "198.51.100.7", ""))
	}
	for range 20 {
		batch = append(batch, makeEvent(7, true, "198.51.100.7", ""))
	}
	for range 3 {
		batch = append(batch, makeEvent(7, false, "10.0.0.5", ""))
	}
	for range 2 {
		batch = append(batch, makeEvent(7, true, "192.168.1.7", ""))
	}
	// A row recorded before source_network existed is still classified in SQL.
	if _, e := a.db.Exec(ctx, `INSERT INTO access_logs (at, site_id, method, status, duration_ms, peer, blocked, source_network)
		VALUES (now() - interval '30 seconds', 11, 'GET', 403, 4, '10.9.9.9', true, '')`); e != nil {
		t.Fatal(e)
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	type liveReport struct {
		Events []struct {
			Site    int64  `json:"site_id"`
			Network string `json:"source_network"`
		} `json:"events"`
		Totals   []liveAppTotal   `json:"application_totals"`
		Statuses []trafficStatus  `json:"application_status"`
		Shared   string           `json:"shared_private_client"`
		Levels   *json.RawMessage `json:"blocked_levels"`
	}
	report := func(path string) liveReport {
		var parsed liveReport
		if e := json.Unmarshal(c.call("GET", path, nil, 200), &parsed); e != nil {
			t.Fatalf("%s: %v", path, e)
		}
		return parsed
	}
	full := report("/api/live-traffic")
	if full.Levels != nil {
		t.Fatal("fixed colour limits should be replaced by the status")
	}
	if len(full.Events) != 200 {
		t.Fatalf("feed returned %d events, want 200", len(full.Events))
	}
	for _, event := range full.Events {
		if event.Site != 7 {
			t.Fatalf("newest events should only be the flooded application: %+v", event)
		}
		if event.Network != liveSourceInternet && event.Network != liveSourceLAN {
			t.Fatalf("event source_network missing: %+v", event)
		}
	}
	totals := map[int64]liveAppTotal{}
	for _, total := range full.Totals {
		totals[total.SiteID] = total
	}
	wantSeven := liveAppTotal{SiteID: 7, Allowed: 183, Blocked: 22,
		Internet: liveSourceCounts{Allowed: 180, Blocked: 20},
		LAN:      liveSourceCounts{Allowed: 3, Blocked: 2}}
	wantEight := liveAppTotal{SiteID: 8, Allowed: 2, Blocked: 1,
		Internet: liveSourceCounts{Allowed: 1, Blocked: 0},
		LAN:      liveSourceCounts{Allowed: 1, Blocked: 1}}
	if totals[7] != wantSeven || totals[8] != wantEight {
		t.Fatalf("totals from the 200-event flood: seven=%+v eight=%+v", totals[7], totals[8])
	}
	if totals[9].LAN.Allowed != 1 || totals[9].Internet.Allowed != 1 || totals[10].Internet.Allowed != 1 {
		t.Fatalf("source and malformed-peer totals: nine=%+v ten=%+v", totals[9], totals[10])
	}
	if totals[11] != (liveAppTotal{SiteID: 11, Blocked: 1, LAN: liveSourceCounts{Blocked: 1}}) {
		t.Fatalf("legacy row without a stored source: %+v", totals[11])
	}
	if len(full.Statuses) != 5 {
		t.Fatalf("statuses cover every application: %+v", full.Statuses)
	}
	statuses := map[int64]trafficStatus{}
	for _, status := range full.Statuses {
		statuses[status.SiteID] = status
		if len(status.TrendBlocked) != trendMinutes || len(status.TrendLAN) != trendMinutes {
			t.Fatalf("trend length for site %d: %d/%d", status.SiteID, len(status.TrendBlocked), len(status.TrendLAN))
		}
		if status.Usual != nil {
			t.Fatalf("less than an hour of history must not report a usual value: %+v", status)
		}
	}
	if statuses[7].Status != statusUnderAttack || statuses[7].TrendBlocked[trendMinutes-1] != 22 || statuses[7].TrendLAN[trendMinutes-1] != 2 {
		t.Fatalf("flooded application status: %+v", statuses[7])
	}
	if statuses[8].Status != statusBlockedLAN {
		t.Fatalf("LAN-only blocks should flag the application: %+v", statuses[8])
	}
	if statuses[9].Status != statusNormal || statuses[10].Status != statusNormal {
		t.Fatalf("quiet applications should be normal: %+v %+v", statuses[9], statuses[10])
	}
	if statuses[11].Status != statusBlockedLAN {
		t.Fatalf("legacy LAN block should flag the application: %+v", statuses[11])
	}
	filtered := report("/api/live-traffic?site_id=8")
	for _, event := range filtered.Events {
		if event.Site != 8 {
			t.Fatalf("site filter leaked site %d", event.Site)
		}
	}
	if len(filtered.Events) != 3 || len(filtered.Totals) != len(full.Totals) || len(filtered.Statuses) != len(full.Statuses) {
		t.Fatalf("selected application changed the totals: %+v", filtered.Totals)
	}
	for _, total := range filtered.Totals {
		if total.SiteID == 7 && total != wantSeven {
			t.Fatalf("selected application changed another application's totals: %+v", total)
		}
	}
	hidden := report("/api/live-traffic?exclude_local=true")
	for _, total := range hidden.Totals {
		if total.SiteID == 9 && (total.LAN.Allowed != 0 || total.Allowed != 1 || total.Internet.Allowed != 1) {
			t.Fatalf("Hide LAN traffic did not remove the marked local event: %+v", total)
		}
		if total.SiteID == 8 && (total.LAN.Allowed != 0 || total.LAN.Blocked != 0 || total.Internet.Allowed != 1) {
			t.Fatalf("Hide LAN traffic did not remove an unmarked private address: %+v", total)
		}
		if total.SiteID == 7 && (total.LAN.Allowed != 0 || total.LAN.Blocked != 0 || total.Internet.Blocked != 20) {
			t.Fatalf("Hide LAN traffic changed internet totals: %+v", total)
		}
	}
	hiddenStatuses := map[int64]trafficStatus{}
	for _, status := range hidden.Statuses {
		hiddenStatuses[status.SiteID] = status
	}
	if hiddenStatuses[8].Status != statusNormal || hiddenStatuses[11].Status != statusNormal {
		t.Fatalf("hidden LAN blocks must not flag an application: %+v %+v", hiddenStatuses[8], hiddenStatuses[11])
	}
	if hiddenStatuses[7].TrendBlocked[trendMinutes-1] != 20 || hiddenStatuses[7].TrendLAN[trendMinutes-1] != 0 {
		t.Fatalf("hidden LAN trend last point: %+v", hiddenStatuses[7])
	}
}

func TestLiveTrafficSharedPrivateHintIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "shared private hint integration password")
	var site int64
	if e := a.db.QueryRow(ctx, `INSERT INTO sites(name,hostnames,upstream) VALUES('Proxied',ARRAY['proxied.test'],'http://127.0.0.1:9') RETURNING id`).Scan(&site); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	batch := make([]accessEvent, 0, 12)
	for range 6 {
		batch = append(batch, accessEvent{site: site, method: "GET", status: 200, at: now, peer: "172.17.0.1", blocked: false})
	}
	for range 6 {
		batch = append(batch, accessEvent{site: site, method: "GET", status: 403, at: now, peer: "172.17.0.1", blocked: true})
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	var parsed struct {
		Shared   string          `json:"shared_private_client"`
		Statuses []trafficStatus `json:"application_status"`
	}
	if e := json.Unmarshal(c.call("GET", "/api/live-traffic", nil, 200), &parsed); e != nil {
		t.Fatal(e)
	}
	if parsed.Shared != "172.17.0.1" {
		t.Fatalf("shared private client = %q", parsed.Shared)
	}
	if len(parsed.Statuses) != 1 || parsed.Statuses[0].Status != statusNormal {
		t.Fatalf("one shared private address must not flag Blocked from LAN: %+v", parsed.Statuses)
	}
}
