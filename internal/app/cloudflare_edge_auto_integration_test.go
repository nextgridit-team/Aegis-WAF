package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func cloudflareAutoConnect(t *testing.T, f cloudflareFixture) {
	t.Helper()
	cloudflareBlocklistConnect(t, f, []int64{f.portal})
}

func cloudflareAutoBe(t *testing.T, f cloudflareFixture, site int64, trusted []string) {
	t.Helper()
	settings := defaultProtection()
	settings.Mode = "block"
	settings.RequestsPerSecond = 100
	settings.Burst = 200
	settings.SiteRequestsPerSecond = 1000
	settings.SiteBurst = 2000
	settings.BotMode = "off"
	settings.TrustedProxies = trusted
	settings.ClientIPHeader = "cf-connecting-ip"
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), settings, 200)
}

func cloudflareAutoSetMode(t *testing.T, api testAPI, mode string, revision int64, status int) cloudflareConnectionView {
	t.Helper()
	return decodeCloudflareView(t, api.call("PUT", "/api/cloudflare/auto-blocks", map[string]any{"mode": mode, "revision": revision}, status))
}

func cloudflareAutoTemporaryBlock(t *testing.T, api testAPI, site int64, address string) {
	t.Helper()
	api.call("POST", "/api/temporary-blocks", map[string]any{"site_id": site, "source_cidrs": []string{address}, "ttl_seconds": 120, "reason": "automatic edge block test"}, 200)
}

func cloudflareAutoSend(t *testing.T, a *App, peer, client string) int {
	t.Helper()
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://portal.example.com/", nil)
	req.RemoteAddr = peer + ":41000"
	if client != "" {
		req.Header.Set("CF-Connecting-IP", client)
	}
	rec := httptest.NewRecorder()
	a.Public(rec, req)
	for {
		select {
		case <-a.access:
		default:
			return rec.Code
		}
	}
}

func cloudflareAutoNextCandidate(t *testing.T, a *App) (cloudflareAutoCandidate, bool) {
	t.Helper()
	select {
	case candidate := <-a.cloudflareAuto:
		return candidate, true
	default:
		return cloudflareAutoCandidate{}, false
	}
}

func cloudflareAutoCountRows(t *testing.T, a *App, where string) int {
	t.Helper()
	var count int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM cloudflare_auto_blocks WHERE connection_id "+where).Scan(&count); e != nil {
		t.Fatal(e)
	}
	return count
}

func cloudflareAutoListed(t *testing.T, f cloudflareFixture, address string) bool {
	t.Helper()
	for _, item := range cloudflareOwnedListItems(t, f.mock) {
		if item == address {
			return true
		}
	}
	return false
}

func TestCloudflareAutoBlocksWatchModeRecordsOnly(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	cloudflareAutoConnect(t, f)
	cloudflareAutoBe(t, f, f.portal, []string{"173.245.48.0/20"})
	view := cloudflareAutoSetMode(t, f.api, "watch", 1, 200)
	if view.AutoBlockMode != "watch" || view.AutoBlockMaxActive != cloudflareAutoMaxActive || view.AutoBlockMaxPerHour != cloudflareAutoMaxPerHour || view.AutoBlockWarning == "" {
		t.Fatalf("watch view = %+v", view)
	}
	cloudflareAutoTemporaryBlock(t, f.api, f.portal, "203.0.113.50")
	if status := cloudflareAutoSend(t, f.a, "173.245.48.9", "203.0.113.50"); status != http.StatusForbidden {
		t.Fatalf("temporary block status = %d", status)
	}
	candidate, ok := cloudflareAutoNextCandidate(t, f.a)
	if !ok || candidate.Reason != cloudflareAutoReasonTemporaryBlock || candidate.Address != "203.0.113.50" {
		t.Fatalf("candidate = %+v ok=%t", candidate, ok)
	}
	f.a.storeCloudflareAutoCandidate(context.Background(), candidate)
	if count := cloudflareAutoCountRows(t, f.a, "AND sent AND address='203.0.113.50'"); count != 0 {
		t.Fatalf("watch mode sent rows = %d", count)
	}
	if count := cloudflareAutoCountRows(t, f.a, "AND NOT sent AND address='203.0.113.50'"); count != 1 {
		t.Fatalf("watch mode recorded rows = %d", count)
	}
	if e := f.a.syncCloudflareBlocklist(context.Background(), "admin"); e != nil {
		t.Fatal(e)
	}
	if cloudflareAutoListed(t, f, "203.0.113.50") {
		t.Fatal("watch mode sent an address to Cloudflare")
	}
	current := decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if len(current.AutoBlocks) != 1 || current.AutoBlocks[0].Address != "203.0.113.50" || current.AutoBlocks[0].Sent || current.AutoBlockActive != 1 || current.AutoBlockHourly != 1 {
		t.Fatalf("current auto view = %+v", current)
	}
}

func TestCloudflareAutoBlocksOnSendsAndExpires(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	cloudflareAutoConnect(t, f)
	cloudflareAutoBe(t, f, f.portal, []string{"173.245.48.0/20"})
	cloudflareAutoSetMode(t, f.api, "on", 1, 200)
	cloudflareAutoTemporaryBlock(t, f.api, f.portal, "203.0.113.51")
	if status := cloudflareAutoSend(t, f.a, "173.245.48.9", "203.0.113.51"); status != http.StatusForbidden {
		t.Fatalf("temporary block status = %d", status)
	}
	candidate, ok := cloudflareAutoNextCandidate(t, f.a)
	if !ok {
		t.Fatal("no automatic block candidate recorded")
	}
	f.a.storeCloudflareAutoCandidate(context.Background(), candidate)
	if e := f.a.syncCloudflareBlocklist(context.Background(), "admin"); e != nil {
		t.Fatal(e)
	}
	if !cloudflareAutoListed(t, f, "203.0.113.51") {
		t.Fatal("on mode did not send the automatic entry")
	}
	rule := cloudflareOwnedRule(t, f.mock)
	if !strings.Contains(rule.Expression, "portal.example.com") || rule.Action != "block" {
		t.Fatalf("zone rule = %+v", rule)
	}
	if _, e := f.a.db.Exec(context.Background(), "UPDATE cloudflare_auto_blocks SET expires_at=now()-interval '1 minute',created_at=now()-interval '2 hours' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	if e := f.a.syncCloudflareBlocklist(context.Background(), "admin"); e != nil {
		t.Fatal(e)
	}
	if cloudflareAutoListed(t, f, "203.0.113.51") {
		t.Fatal("expired automatic entry stayed on the Cloudflare list")
	}
	f.a.pruneCloudflareAutoBlocks(context.Background())
	if count := cloudflareAutoCountRows(t, f.a, ""); count != 0 {
		t.Fatalf("expired rows after prune = %d", count)
	}
}

func TestCloudflareAutoBlocksFloodAndClientRiskPaths(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	cloudflareBlocklistConnect(t, f, []int64{f.portal, f.second})
	cloudflareAutoSetMode(t, f.api, "on", 1, 200)
	// A real Block-mode flood refusal (per-client budget) becomes a flood entry.
	flood := defaultProtection()
	flood.Mode = "block"
	flood.RequestsPerSecond = 1
	flood.Burst = 1
	flood.SiteRequestsPerSecond = 1000
	flood.SiteBurst = 2000
	flood.BotMode = "off"
	flood.TrustedProxies = []string{"173.245.48.0/20"}
	flood.ClientIPHeader = "cf-connecting-ip"
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.portal), flood, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		cloudflareAutoSend(t, f.a, "173.245.48.9", "203.0.113.150")
	}
	candidate, ok := cloudflareAutoNextCandidate(t, f.a)
	if !ok || candidate.Reason != cloudflareAutoReasonFlood || candidate.Address != "203.0.113.150" {
		t.Fatalf("flood candidate = %+v ok=%t", candidate, ok)
	}
	f.a.storeCloudflareAutoCandidate(ctx, candidate)
	// The client-risk block tier becomes a client_risk entry with its block end.
	risk := defaultProtection()
	risk.TrustedProxies = []string{"173.245.48.0/20"}
	risk.ClientIPHeader = "cf-connecting-ip"
	risk.ClientRisk = &clientRiskSettings{Mode: "enforce", HalfLifeS: 3600, BlockMinutes: 10, EscalationFactor: 2, Weights: &clientRiskWeights{ScannerPath: 2}, Thresholds: &clientRiskThresholds{Log: 1, Challenge: 1, Block: 2, LongBlock: 100}}
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.second), risk, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://second.example.com/.env", nil)
	req.RemoteAddr = "173.245.48.9:41000"
	req.Header.Set("CF-Connecting-IP", "203.0.113.160")
	rec := httptest.NewRecorder()
	f.a.Public(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("risk block status = %d", rec.Code)
	}
	riskCandidate, ok := cloudflareAutoNextCandidate(t, f.a)
	if !ok || riskCandidate.Reason != cloudflareAutoReasonClientRisk || riskCandidate.Address != "203.0.113.160" || !riskCandidate.ExpiresAt.After(time.Now().Add(5*time.Minute)) {
		t.Fatalf("client risk candidate = %+v ok=%t", riskCandidate, ok)
	}
	f.a.storeCloudflareAutoCandidate(ctx, riskCandidate)
	if count := cloudflareAutoCountRows(t, f.a, "AND reason='client_risk' AND sent"); count != 1 {
		t.Fatalf("client risk rows = %d", count)
	}
}

func TestCloudflareAutoBlocksSafetyFiltersAndAllowlist(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	cloudflareAutoConnect(t, f)
	blockedObject := cloudflareBlocklistObject(t, f.api, "Static block", "198.51.100.0/30")
	blocked := cloudflareBlocklistGroup(t, f.api, "Blocked group", []int64{blockedObject})
	allowedObject := cloudflareBlocklistObject(t, f.api, "Allow candidate", "203.0.113.60")
	allowed := cloudflareBlocklistGroup(t, f.api, "Allowed group", []int64{allowedObject})
	cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": []int64{blocked}, "allow_group_ids": []int64{allowed}, "allowlist_only": false, "revision": 1}, 200)
	settings := defaultProtection()
	settings.TrustedProxies = []string{"173.245.48.0/20", "198.51.100.200/32"}
	settings.ClientIPHeader = "cf-connecting-ip"
	settings.FloodExemptCIDRs = []string{"203.0.113.80"}
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.portal), settings, 200)
	if _, e := f.a.db.Exec(ctx, "INSERT INTO address_objects(name,value,is_local) VALUES('Office edge','203.0.113.70',true)"); e != nil {
		t.Fatal(e)
	}
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	cloudflareAutoSetMode(t, f.api, "on", 2, 200)
	expires := time.Now().Add(10 * time.Minute)
	for _, address := range []string{"203.0.113.60", "203.0.113.70", "10.0.0.5", "173.245.48.9", "198.51.100.200", "203.0.113.80", "203.0.113.90"} {
		f.a.storeCloudflareAutoCandidate(ctx, cloudflareAutoCandidate{SiteID: f.portal, Address: address, Reason: cloudflareAutoReasonFlood, ExpiresAt: expires})
	}
	current := decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if len(current.AutoBlocks) != 1 || current.AutoBlocks[0].Address != "203.0.113.90" {
		t.Fatalf("stored automatic entries = %+v", current.AutoBlocks)
	}
	if e := f.a.syncCloudflareBlocklist(ctx, "admin"); e != nil {
		t.Fatal(e)
	}
	if !cloudflareAutoListed(t, f, "203.0.113.90") || cloudflareAutoListed(t, f, "203.0.113.60") {
		t.Fatalf("list entries = %v", cloudflareOwnedListItems(t, f.mock))
	}
}

func TestCloudflareAutoBlocksCaps(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	cloudflareAutoConnect(t, f)
	cloudflareAutoBe(t, f, f.portal, []string{"173.245.48.0/20"})
	cloudflareAutoSetMode(t, f.api, "on", 1, 200)
	if _, e := f.a.db.Exec(ctx, "INSERT INTO cloudflare_auto_blocks(connection_id,address,site_id,reason,sent,created_at,expires_at) SELECT true,'203.1.1.'||g,0,'flood',true,now(),now()+interval '1 hour' FROM generate_series(1,60) g"); e != nil {
		t.Fatal(e)
	}
	expires := time.Now().Add(30 * time.Minute)
	f.a.storeCloudflareAutoCandidate(ctx, cloudflareAutoCandidate{SiteID: f.portal, Address: "198.51.100.99", Reason: cloudflareAutoReasonFlood, ExpiresAt: expires})
	if count := cloudflareAutoCountRows(t, f.a, "AND address='198.51.100.99'"); count != 0 {
		t.Fatal("hourly cap did not refuse a new address")
	}
	f.a.storeCloudflareAutoCandidate(ctx, cloudflareAutoCandidate{SiteID: f.portal, Address: "203.1.1.1", Reason: cloudflareAutoReasonFlood, ExpiresAt: time.Now().Add(2 * time.Hour)})
	var extended time.Time
	if e := f.a.db.QueryRow(ctx, "SELECT expires_at FROM cloudflare_auto_blocks WHERE connection_id AND address='203.1.1.1'").Scan(&extended); e != nil {
		t.Fatal(e)
	}
	if extended.Before(time.Now().Add(time.Hour)) {
		t.Fatalf("renewal did not extend the existing entry: %v", extended)
	}
	if _, e := f.a.db.Exec(ctx, "DELETE FROM cloudflare_auto_blocks WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(ctx, "INSERT INTO cloudflare_auto_blocks(connection_id,address,site_id,reason,sent,created_at,expires_at) SELECT true,'203.1.2.'||g,0,'flood',true,now()-interval '2 hours',now()+interval '1 hour' FROM generate_series(1,1000) g"); e != nil {
		t.Fatal(e)
	}
	f.a.storeCloudflareAutoCandidate(ctx, cloudflareAutoCandidate{SiteID: f.portal, Address: "198.51.100.98", Reason: cloudflareAutoReasonFlood, ExpiresAt: expires})
	if count := cloudflareAutoCountRows(t, f.a, "AND address='198.51.100.98'"); count != 0 {
		t.Fatal("total cap did not refuse a new address")
	}
}

func TestCloudflareAutoBlocksHourlyCapCountsExpiredEntries(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	cloudflareAutoConnect(t, f)
	cloudflareAutoBe(t, f, f.portal, []string{"173.245.48.0/20"})
	cloudflareAutoSetMode(t, f.api, "on", 1, 200)
	// Sixty entries added in the last hour that have already ended: they stay
	// out of the list but still spend the hourly budget.
	if _, e := f.a.db.Exec(ctx, "INSERT INTO cloudflare_auto_blocks(connection_id,address,site_id,reason,sent,created_at,expires_at) SELECT true,'203.1.3.'||g,0,'flood',true,now(),now()-interval '1 minute' FROM generate_series(1,60) g"); e != nil {
		t.Fatal(e)
	}
	candidate := cloudflareAutoCandidate{SiteID: f.portal, Address: "203.0.113.99", Reason: cloudflareAutoReasonFlood, ExpiresAt: time.Now().Add(10 * time.Minute)}
	f.a.storeCloudflareAutoCandidate(ctx, candidate)
	if count := cloudflareAutoCountRows(t, f.a, "AND address='203.0.113.99'"); count != 0 {
		t.Fatal("the hourly cap counted only active entries")
	}
	f.a.pruneCloudflareAutoBlocks(ctx)
	if count := cloudflareAutoCountRows(t, f.a, ""); count != 60 {
		t.Fatalf("recent expired entries after prune = %d", count)
	}
	f.a.storeCloudflareAutoCandidate(ctx, candidate)
	if count := cloudflareAutoCountRows(t, f.a, "AND address='203.0.113.99'"); count != 0 {
		t.Fatal("pruning freed the hourly budget inside the window")
	}
	current := decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	if current.AutoBlockActive != 0 || current.AutoBlockHourly != 60 {
		t.Fatalf("view counts active=%d hourly=%d", current.AutoBlockActive, current.AutoBlockHourly)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE cloudflare_auto_blocks SET created_at=now()-interval '2 hours' WHERE connection_id"); e != nil {
		t.Fatal(e)
	}
	f.a.pruneCloudflareAutoBlocks(ctx)
	if count := cloudflareAutoCountRows(t, f.a, ""); count != 0 {
		t.Fatalf("expired entries older than the window after prune = %d", count)
	}
	f.a.storeCloudflareAutoCandidate(ctx, candidate)
	if count := cloudflareAutoCountRows(t, f.a, "AND address='203.0.113.99'"); count != 1 {
		t.Fatal("the hourly budget did not free after the window passed")
	}
}

func TestCloudflareAutoBlocksConcurrentReplicasNoDuplicates(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	cloudflareAutoConnect(t, f)
	cloudflareAutoBe(t, f, f.portal, []string{"173.245.48.0/20"})
	cloudflareAutoSetMode(t, f.api, "on", 1, 200)
	replica := newTestReplica(t, f.cfg)
	replica.cloudflareAPIBase = f.mock.server.URL
	candidate := cloudflareAutoCandidate{SiteID: f.portal, Address: "203.0.113.120", Reason: cloudflareAutoReasonFlood, ExpiresAt: time.Now().Add(10 * time.Minute)}
	apps := []*App{f.a, replica}
	var wg sync.WaitGroup
	for _, app := range apps {
		wg.Add(1)
		go func(a *App) {
			defer wg.Done()
			a.storeCloudflareAutoCandidate(ctx, candidate)
		}(app)
	}
	wg.Wait()
	if count := cloudflareAutoCountRows(t, f.a, ""); count != 1 {
		t.Fatalf("rows after concurrent store = %d", count)
	}
	errs := make([]error, len(apps))
	for i, app := range apps {
		wg.Add(1)
		go func(index int, a *App) {
			defer wg.Done()
			errs[index] = a.syncCloudflareBlocklist(ctx, "admin")
		}(i, app)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil && !strings.Contains(e.Error(), "another Cloudflare blocklist operation") {
			t.Fatalf("concurrent sync failed: %v", e)
		}
	}
	successes := 0
	for _, e := range errs {
		if e == nil {
			successes++
		}
	}
	if successes == 0 {
		t.Fatalf("no concurrent sync succeeded: %v", errs)
	}
	if lists, rules, _ := f.mock.counts(); lists != 1 || rules != 1 {
		t.Fatalf("concurrent sync duplicated resources lists=%d rules=%d", lists, rules)
	}
	items := cloudflareOwnedListItems(t, f.mock)
	if len(items) != 1 || items[0] != "203.0.113.120" {
		t.Fatalf("list items = %v", items)
	}
}

func TestCloudflareAutoBlocksSimulatedFailuresKeepLocal(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	cloudflareAutoConnect(t, f)
	cloudflareAutoBe(t, f, f.portal, []string{"173.245.48.0/20"})
	cloudflareAutoSetMode(t, f.api, "on", 1, 200)
	f.a.storeCloudflareAutoCandidate(ctx, cloudflareAutoCandidate{SiteID: f.portal, Address: "203.0.113.130", Reason: cloudflareAutoReasonFlood, ExpiresAt: time.Now().Add(10 * time.Minute)})
	failures := []struct {
		name  string
		setup func()
		clear func()
	}{
		{"rate limit", func() { f.mock.setRateLimit(true) }, func() { f.mock.setRateLimit(false) }},
		{"list full", func() { f.mock.setWriteStatus(http.StatusBadRequest) }, func() { f.mock.setWriteStatus(0) }},
		{"outage", func() { f.mock.setUnreachable(true) }, func() { f.mock.setUnreachable(false) }},
		{"invalid token", func() { f.mock.setTokenStatus("invalid", nil) }, func() { f.mock.setTokenStatus("active", nil) }},
	}
	for _, failure := range failures {
		failure.setup()
		f.api.call("POST", "/api/cloudflare/blocklist/sync", map[string]any{}, 502)
		current := decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
		if current.BlocklistSyncError == "" {
			t.Fatalf("%s: sync failure not recorded", failure.name)
		}
		if count := cloudflareAutoCountRows(t, f.a, "AND sent"); count != 1 {
			t.Fatalf("%s: local automatic entry lost, count=%d", failure.name, count)
		}
		if cloudflareAutoListed(t, f, "203.0.113.130") {
			t.Fatalf("%s: entry reached Cloudflare during the failure", failure.name)
		}
		failure.clear()
	}
	if e := f.a.syncCloudflareBlocklist(ctx, "admin"); e != nil {
		t.Fatal(e)
	}
	if !cloudflareAutoListed(t, f, "203.0.113.130") {
		t.Fatal("entry was not sent after Cloudflare recovered")
	}
	if e := f.a.syncCloudflareBlocklist(ctx, "admin"); e != nil {
		t.Fatal(e)
	}
	items := cloudflareOwnedListItems(t, f.mock)
	if len(items) != 1 || items[0] != "203.0.113.130" {
		t.Fatalf("list items after repair = %v", items)
	}
}

func TestCloudflareAutoBlocksForgedHeaderCannotBlockVictim(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	cloudflareAutoConnect(t, f)
	cloudflareAutoBe(t, f, f.portal, []string{"173.245.48.0/20"})
	cloudflareAutoSetMode(t, f.api, "on", 1, 200)
	cloudflareAutoTemporaryBlock(t, f.api, f.portal, "198.51.100.77")
	// A peer outside the trusted proxies is the client itself, so its forged
	// CF-Connecting-IP header names nothing and the direct refusal is never
	// sent to the edge.
	if status := cloudflareAutoSend(t, f.a, "198.51.100.77", "203.0.113.77"); status != http.StatusForbidden {
		t.Fatalf("attacker status = %d", status)
	}
	if candidate, ok := cloudflareAutoNextCandidate(t, f.a); ok {
		t.Fatalf("a request from outside the trusted proxies produced candidate %+v", candidate)
	}
	// A request through a trusted Cloudflare peer takes its visitor address
	// from that header, and a refusal of that visitor is recorded and sent.
	cloudflareAutoTemporaryBlock(t, f.api, f.portal, "203.0.113.78")
	if status := cloudflareAutoSend(t, f.a, "173.245.48.9", "203.0.113.78"); status != http.StatusForbidden {
		t.Fatalf("edge visitor status = %d", status)
	}
	candidate, ok := cloudflareAutoNextCandidate(t, f.a)
	if !ok || candidate.Address != "203.0.113.78" {
		t.Fatalf("candidate = %+v ok=%t", candidate, ok)
	}
	f.a.storeCloudflareAutoCandidate(ctx, candidate)
	if e := f.a.syncCloudflareBlocklist(ctx, "admin"); e != nil {
		t.Fatal(e)
	}
	if cloudflareAutoListed(t, f, "203.0.113.77") || cloudflareAutoListed(t, f, "198.51.100.77") || !cloudflareAutoListed(t, f, "203.0.113.78") {
		t.Fatalf("list entries = %v", cloudflareOwnedListItems(t, f.mock))
	}
	// Without Cloudflare configured as a trusted proxy nothing is sent.
	cloudflareAutoBe(t, f, f.portal, nil)
	cloudflareAutoTemporaryBlock(t, f.api, f.portal, "198.51.100.78")
	cloudflareAutoSend(t, f.a, "173.245.48.9", "198.51.100.78")
	if _, ok := cloudflareAutoNextCandidate(t, f.a); ok {
		t.Fatal("a request without a reliable Cloudflare visitor address produced a candidate")
	}
}

func TestCloudflareAutoBlocksModeSwitchAndDisconnect(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	ctx := context.Background()
	cloudflareAutoConnect(t, f)
	cloudflareAutoBe(t, f, f.portal, []string{"173.245.48.0/20"})
	view := cloudflareAutoSetMode(t, f.api, "watch", 1, 200)
	cloudflareAutoTemporaryBlock(t, f.api, f.portal, "203.0.113.140")
	cloudflareAutoSend(t, f.a, "173.245.48.9", "203.0.113.140")
	candidate, ok := cloudflareAutoNextCandidate(t, f.a)
	if !ok {
		t.Fatal("no watch candidate")
	}
	f.a.storeCloudflareAutoCandidate(ctx, candidate)
	view = cloudflareAutoSetMode(t, f.api, "on", view.Revision, 200)
	if count := cloudflareAutoCountRows(t, f.a, "AND sent"); count != 0 {
		t.Fatalf("watch rows became sent when the mode turned on: %d", count)
	}
	if e := f.a.syncCloudflareBlocklist(ctx, "admin"); e != nil {
		t.Fatal(e)
	}
	cloudflareAutoTemporaryBlock(t, f.api, f.portal, "203.0.113.141")
	cloudflareAutoSend(t, f.a, "173.245.48.9", "203.0.113.141")
	next, ok := cloudflareAutoNextCandidate(t, f.a)
	if !ok {
		t.Fatal("no on-mode candidate")
	}
	f.a.storeCloudflareAutoCandidate(ctx, next)
	if e := f.a.syncCloudflareBlocklist(ctx, "admin"); e != nil {
		t.Fatal(e)
	}
	if !cloudflareAutoListed(t, f, "203.0.113.141") {
		t.Fatal("on-mode candidate was not sent")
	}
	view = cloudflareAutoSetMode(t, f.api, "off", view.Revision, 200)
	if view.AutoBlockMode != "off" || len(view.AutoBlocks) != 0 {
		t.Fatalf("off view = %+v", view)
	}
	if count := cloudflareAutoCountRows(t, f.a, ""); count != 0 {
		t.Fatalf("rows after switching off = %d", count)
	}
	if listed := cloudflareOwnedListItems(t, f.mock); len(listed) != 0 {
		t.Fatalf("switching off left automatic entries: %v", listed)
	}
	cloudflareAutoSetMode(t, f.api, "on", view.Revision, 200)
	f.a.storeCloudflareAutoCandidate(ctx, cloudflareAutoCandidate{SiteID: f.portal, Address: "203.0.113.142", Reason: cloudflareAutoReasonFlood, ExpiresAt: time.Now().Add(10 * time.Minute)})
	disconnect := decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200))
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": disconnect.Revision}, 200)
	if count := cloudflareAutoCountRows(t, f.a, ""); count != 0 {
		t.Fatalf("rows after disconnect = %d", count)
	}
	// Validation: unknown mode and a stale revision are refused.
	cloudflareAutoSetMode(t, f.api, "always", 0, 400)
	cloudflareAutoSetMode(t, f.api, "watch", 0, 409)
}

func TestCloudflareAutoBlocksMCPOperationDocumented(t *testing.T) {
	operation := "PUT /api/cloudflare/auto-blocks"
	found := false
	for _, op := range agentOperations() {
		if op.Pattern == operation && op.Scope == "configuration" {
			found = true
		}
	}
	if !found {
		t.Fatalf("catalog has no %s configuration operation", operation)
	}
	var view cloudflareAutoBlockView
	if e := json.Unmarshal([]byte(`{"address":"203.0.113.1","reason":"flood","sent":true,"expires_at":"2027-01-01T00:00:00Z","created_at":"2026-12-30T00:00:00Z"}`), &view); e != nil || view.Address != "203.0.113.1" {
		t.Fatalf("auto block view round trip: %v %+v", e, view)
	}
}
