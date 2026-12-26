package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type unmatchedLiveEvent struct {
	SiteID   int64   `json:"site_id"`
	SiteName *string `json:"site_name"`
	Peer     string  `json:"peer"`
	Country  string  `json:"country"`
}

type unmatchedLiveReport struct {
	Events []unmatchedLiveEvent `json:"events"`
	Totals []liveAppTotal       `json:"application_totals"`
}

func parseUnmatchedLive(t *testing.T, data []byte) unmatchedLiveReport {
	t.Helper()
	var report unmatchedLiveReport
	if e := json.Unmarshal(data, &report); e != nil {
		t.Fatalf("live-traffic response is not JSON: %s", data)
	}
	return report
}

// unmatchedTotal returns the live-traffic totals entry for site 0 and how
// many times it appears.
func unmatchedTotal(totals []liveAppTotal) (liveAppTotal, int) {
	found := liveAppTotal{}
	count := 0
	for _, total := range totals {
		if total.SiteID == liveUnmatchedSiteID {
			found = total
			count++
		}
	}
	return found, count
}

func TestLiveTrafficUnmatchedEntryIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := srv.Client()
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	const password = "live unmatched entry integration password"
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": password, "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": password}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	boundaryPeer := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Unmatched peer", "value": "127.0.0.1"}, 200))
	siteA := mustID(t, c.call("POST", "/api/sites", map[string]any{"name": "Known app", "hostnames": []string{"known.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))

	now := time.Now()
	batch := []accessEvent{
		{site: siteA, at: now, method: "GET", status: 200, peer: "198.51.100.10"},
		{site: siteA, at: now, method: "GET", status: 403, peer: "198.51.100.10", blocked: true},
		{site: liveUnmatchedSiteID, at: now, method: "GET", status: 421, peer: "216.160.83.56", host: "unknown.test", blocked: true, responseSource: "gateway_error", signals: []string{"unknown_hostname"}},
		{site: liveUnmatchedSiteID, at: now, method: "GET", status: 421, peer: "198.51.100.77", host: "unknown.test", blocked: true, responseSource: "gateway_error", signals: []string{"sni_host_mismatch"}},
		{site: liveUnmatchedSiteID, at: now, method: "GET", status: 405, peer: "198.51.100.78", host: "known.test", responseSource: "acme"},
	}
	if e = a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	wantUnmatched := liveAppTotal{SiteID: liveUnmatchedSiteID, SiteName: liveUnmatchedSiteName,
		Allowed: 1, Blocked: 2, Internet: liveSourceCounts{Allowed: 1, Blocked: 2}}

	apiReport := parseUnmatchedLive(t, c.call("GET", "/api/live-traffic", nil, 200))
	total, count := unmatchedTotal(apiReport.Totals)
	if count != 1 || total != wantUnmatched {
		t.Fatalf("API unmatched total appears %d times as %+v, want once as %+v", count, total, wantUnmatched)
	}
	allowed, blocked := 0, 0
	for _, entry := range apiReport.Totals {
		allowed += int(entry.Allowed)
		blocked += int(entry.Blocked)
	}
	if allowed != 2 || blocked != 3 {
		t.Fatalf("unmatched rows counted more than once across totals: allowed=%d blocked=%d", allowed, blocked)
	}
	apiUnmatchedEvents := 0
	for _, event := range apiReport.Events {
		if event.SiteID == liveUnmatchedSiteID {
			apiUnmatchedEvents++
			if event.SiteName == nil || *event.SiteName != liveUnmatchedSiteName {
				t.Fatalf("unmatched event lacks the documented entry name: %+v", event)
			}
		}
	}
	if apiUnmatchedEvents != 3 {
		t.Fatalf("API event tail carries %d unmatched events, want 3: %+v", apiUnmatchedEvents, apiReport.Events)
	}
	// The totals ignore the selected application, so an unscoped caller keeps
	// the unmatched entry even when the event tail is filtered.
	filtered := parseUnmatchedLive(t, c.call("GET", "/api/live-traffic?site_id="+fmt.Sprint(siteA), nil, 200))
	if total, count = unmatchedTotal(filtered.Totals); count != 1 || total != wantUnmatched {
		t.Fatalf("filtered API lost the unmatched total: %+v", filtered.Totals)
	}
	for _, event := range filtered.Events {
		if event.SiteID == liveUnmatchedSiteID {
			t.Fatalf("selected application event tail leaked unmatched row: %+v", event)
		}
	}

	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Live unmatched key", "allowed_addresses": addressSelection{ObjectIDs: []int64{boundaryPeer}}}
	unscopedSecret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"read", "evidence"}}))
	unscoped := boundaryKeySession(t, srv, unscopedSecret)
	mcpReport := parseUnmatchedLive(t, []byte(unscoped.mustCall("management_operation", map[string]any{"method": "GET", "path": "/api/live-traffic"})))
	if total, count = unmatchedTotal(mcpReport.Totals); count != 1 || total != wantUnmatched {
		t.Fatalf("MCP unmatched total appears %d times as %+v, want once as %+v", count, total, wantUnmatched)
	}
	mcpUnmatchedEvents := 0
	for _, event := range mcpReport.Events {
		if event.SiteID == liveUnmatchedSiteID {
			mcpUnmatchedEvents++
			if event.SiteName == nil || *event.SiteName != liveUnmatchedSiteName {
				t.Fatalf("MCP unmatched event lacks the documented entry name: %+v", event)
			}
		}
	}
	if mcpUnmatchedEvents != apiUnmatchedEvents {
		t.Fatalf("API and MCP disagree on unmatched events: api=%d mcp=%d", apiUnmatchedEvents, mcpUnmatchedEvents)
	}

	scopedSecret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"read", "evidence"}, "application_scope": []int64{siteA}}))
	scoped := boundaryKeySession(t, srv, scopedSecret)
	scopedReport := parseUnmatchedLive(t, []byte(scoped.mustCall("management_operation", map[string]any{"method": "GET", "path": "/api/live-traffic?site_id=" + fmt.Sprint(siteA)})))
	if _, count = unmatchedTotal(scopedReport.Totals); count != 0 {
		t.Fatalf("application-scoped key saw the unmatched total: %+v", scopedReport.Totals)
	}
	for _, event := range scopedReport.Events {
		if event.SiteID == liveUnmatchedSiteID {
			t.Fatalf("application-scoped key saw an unmatched event: %+v", event)
		}
	}
	// The unmatched filter is refused to the scoped key on both live reads.
	scoped.mustRefuse("management_operation", map[string]any{"method": "GET", "path": "/api/live-traffic?site_id=0"}, "application scope")
	scoped.mustRefuse("management_operation", map[string]any{"method": "GET", "path": "/api/live-traffic/summary?site_id=0&parts=applications"}, "application scope")
	// The unscoped key selects the unmatched entry through the summary.
	if text := unscoped.mustCall("management_operation", map[string]any{"method": "GET", "path": "/api/live-traffic/summary?site_id=0&parts=applications"}); !strings.Contains(text, liveUnmatchedSiteName) {
		t.Fatalf("unscoped summary site_id=0 lacks the unmatched entry: %.200s", text)
	}
}

func TestEarlyAccessLocationStoredIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	data, e := os.ReadFile("testdata/geolocation/GeoIP2-City-Test.mmdb")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, `INSERT INTO geo_database(id,data) VALUES(true,$1) ON CONFLICT(id) DO UPDATE SET data=excluded.data,updated_at=now()`, data); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, `INSERT INTO geo_sources(kind,enabled,auto_sync,status,next_sync) VALUES('city',true,false,'ready',now()) ON CONFLICT(kind) DO UPDATE SET enabled=true,status='ready'`); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, `INSERT INTO geo_region_database(id,data) VALUES(true,$1) ON CONFLICT(id) DO UPDATE SET data=excluded.data,updated_at=now()`, data); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, `UPDATE local_location SET public_ip='216.160.83.56' WHERE id`); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, `INSERT INTO address_objects(name,value,is_local) VALUES('Office LAN','10.0.0.0/8',true)`); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, `UPDATE config_version SET version=version+1 WHERE id`); e != nil {
		t.Fatal(e)
	}
	if e = a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if e = a.refreshRegionCache(ctx); e != nil {
		t.Fatal(e)
	}
	storeEarly := func(remote string) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, "GET", "http://unknown.test/", nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		a.Public(w, r)
		if w.Code != 421 {
			t.Fatalf("%s: unknown hostname answered %d", remote, w.Code)
		}
		var event accessEvent
		select {
		case event = <-a.access:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: missing early access event", remote)
		}
		if event.site != liveUnmatchedSiteID {
			t.Fatalf("%s: early row matched an application: %+v", remote, event)
		}
		if e := a.storeAccessBatch(ctx, []accessEvent{event}); e != nil {
			t.Fatal(e)
		}
	}
	storeEarly("216.160.83.56:1234")
	storeEarly("10.2.3.4:4321")
	rows, e := a.db.Query(ctx, `SELECT peer,country,region_code,region_name,location_source,location_reference_ip FROM access_logs WHERE site_id=0 ORDER BY id`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	type storedRow struct {
		peer, country, regionCode, regionName, source, reference string
	}
	got := []storedRow{}
	for rows.Next() {
		var row storedRow
		if e = rows.Scan(&row.peer, &row.country, &row.regionCode, &row.regionName, &row.source, &row.reference); e != nil {
			t.Fatal(e)
		}
		got = append(got, row)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	want := []storedRow{
		{peer: "216.160.83.56", country: "US", regionCode: "WA", regionName: "Washington"},
		{peer: "10.2.3.4", country: "US", regionCode: "WA", regionName: "Washington", source: "local_reference", reference: "216.160.83.56"},
	}
	if len(got) != len(want) {
		t.Fatalf("stored early rows = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("stored early row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
