package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The live summary's integration tests: one recorded set of requests, read
// through the API, the MCP tool, the event tail and the access-log reader.

func liveSummaryOf(t *testing.T, data []byte) liveSummary {
	t.Helper()
	var summary liveSummary
	if e := json.Unmarshal(data, &summary); e != nil {
		t.Fatalf("summary response is not JSON: %v: %.400s", e, data)
	}
	return summary
}

// liveSummarySite creates one application and returns its id.
func liveSummarySite(t *testing.T, c testAPI, name, host string) int64 {
	t.Helper()
	return mustID(t, c.call("POST", "/api/sites", map[string]any{"name": name, "hostnames": []string{host},
		"upstream": "http://127.0.0.1:9", "enabled": true}, 200))
}

// liveSummaryLoginSpec describes one login-protection request.
type liveSummaryLoginSpec struct {
	site    int64
	at      time.Time
	peer    string
	country string
	blocked bool
}

// liveSummaryLoginEvent builds one login-protection request.
func liveSummaryLoginEvent(spec liveSummaryLoginSpec) accessEvent {
	status := 401
	if spec.blocked {
		status = 403
	}
	return accessEvent{site: spec.site, at: spec.at, method: "POST", status: status, pathClass: "/login", host: "app.example.com",
		peer: spec.peer, country: spec.country, blocked: spec.blocked, responseSource: "application_auth", duration: 2}
}

// liveSummaryManagedSpec describes one request that matched a managed
// signature set.
type liveSummaryManagedSpec struct {
	site    int64
	at      time.Time
	peer    string
	country string
	mode    string
	ruleIDs []int
	blocked bool
}

// liveSummaryManagedEvent builds one request that matched a managed signature
// set.
func liveSummaryManagedEvent(spec liveSummaryManagedSpec) accessEvent {
	status := 200
	if spec.blocked {
		status = 403
	}
	return accessEvent{site: spec.site, at: spec.at, method: "GET", status: status, pathClass: "/search", host: "app.example.com",
		peer: spec.peer, country: spec.country, blocked: spec.blocked,
		managed: managedSignatureResult{SetID: "test-set", Version: "1", Mode: spec.mode, RuleIDs: spec.ruleIDs}, duration: 3}
}

func TestLiveSummaryAttackAndObservedIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live summary attack integration password")
	cloud := liveSummarySite(t, c, "Cloud", "cloud.example.com")
	search := liveSummarySite(t, c, "Search", "search.example.com")
	liveSummarySite(t, c, "Idle", "idle.example.com")
	now := time.Now()
	batch := []accessEvent{}
	for range 22 {
		batch = append(batch, liveSummaryLoginEvent(liveSummaryLoginSpec{site: cloud, at: now, peer: "203.0.113.42", country: "NL", blocked: true}))
	}
	for n := range 4 {
		event := liveSummaryLoginEvent(liveSummaryLoginSpec{site: cloud, at: now, peer: "203.0.113.42", country: "NL", blocked: false})
		event.pathClass = []string{"/admin", "/phpmyadmin", "/server-status", "/wp-login.php"}[n]
		batch = append(batch, event)
	}
	for range 12 {
		batch = append(batch, liveSummaryManagedEvent(liveSummaryManagedSpec{site: search, at: now, peer: "203.0.114.7", country: "DE", mode: "block", ruleIDs: []int{942100, 949110}, blocked: true}))
	}
	for range 2 {
		batch = append(batch, liveSummaryManagedEvent(liveSummaryManagedSpec{site: cloud, at: now, peer: "203.0.115.9", country: "FR", mode: "observe", ruleIDs: []int{941100}, blocked: false}))
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	body := c.call("GET", "/api/live-traffic/summary", nil, 200)
	if len(body) > liveSummaryByteBudget {
		t.Fatalf("default answer is %d bytes, want at most %d", len(body), liveSummaryByteBudget)
	}
	summary := liveSummaryOf(t, body)
	want := liveSummaryCounts{Requests: 40, Allowed: 4, Blocked: 34, Observed: 2}
	if summary.Totals.liveSummaryCounts != want || summary.Totals.Internet != want || summary.Totals.LAN.Requests != 0 {
		t.Fatalf("totals = %+v", summary.Totals)
	}
	if summary.Minutes != liveSummaryMinutesDefault || summary.Coverage.Truncated || !summary.Coverage.Complete || summary.Coverage.RetainedHours != 24 {
		t.Fatalf("coverage = %+v minutes=%d", summary.Coverage, summary.Minutes)
	}
	if summary.Status.State != liveStatusStateAttack || summary.Status.Code != liveStatusUnderAttack {
		t.Fatalf("status = %+v", summary.Status)
	}
	if !strings.Contains(summary.Status.Headline, "Login guessing") || !strings.Contains(summary.Status.Headline, "Cloud") {
		t.Fatalf("status headline = %q", summary.Status.Headline)
	}
	if summary.Status.GotThrough != 4 || summary.Status.Advice.Code != "strengthen_login" || summary.Status.Advice.Operation != "simulate_rule_impact" {
		t.Fatalf("status advice = %+v got_through=%d", summary.Status.Advice, summary.Status.GotThrough)
	}
	if len(summary.Incidents.Items) != 2 {
		t.Fatalf("incidents = %+v", summary.Incidents)
	}
	first, second := summary.Incidents.Items[0], summary.Incidents.Items[1]
	if first.Kind != "login_guessing" || first.KindName != "Login guessing" || first.Level != liveIncidentLevelAttack || first.PerMinute != 22 || first.Count != 22 {
		t.Fatalf("first incident = %+v", first)
	}
	if first.GotThrough != 4 || first.GotThroughObserved != 0 || first.MainAddress == nil || first.MainAddress.Address != "203.0.113.42" {
		t.Fatalf("first incident detail = %+v", first)
	}
	if len(first.Sources) != 1 || first.Sources[0].Country != "NL" || first.Sources[0].Name != "Netherlands" || first.Sources[0].Count != 22 {
		t.Fatalf("first incident sources = %+v", first.Sources)
	}
	if len(first.Applications) != 1 || first.Applications[0].SiteID != cloud || first.Applications[0].Name != "Cloud" {
		t.Fatalf("first incident applications = %+v", first.Applications)
	}
	if first.FirstSeen.IsZero() || first.LastSeen.Before(first.FirstSeen) {
		t.Fatalf("first incident span = %v .. %v", first.FirstSeen, first.LastSeen)
	}
	if second.Kind != "sql_injection" || second.Level != liveIncidentLevelRaised || second.PerMinute != 12 || second.GotThrough != 0 {
		t.Fatalf("second incident = %+v", second)
	}
	apps := map[int64]liveSummaryApplication{}
	for _, app := range summary.Applications.Items {
		apps[app.SiteID] = app
	}
	if app := apps[cloud]; app.Requests != 28 || app.Blocked != 22 || app.Allowed != 4 || app.Observed != 2 || app.Status != statusUnderAttack || app.Usual != nil {
		t.Fatalf("cloud application = %+v", app)
	}
	if app := apps[search]; app.Requests != 12 || app.Blocked != 12 || app.Status != statusAboveUsual {
		t.Fatalf("search application = %+v", app)
	}
	if len(summary.Applications.Idle) != 1 || summary.Applications.Idle[0].Name != "Idle" {
		t.Fatalf("idle applications = %+v", summary.Applications.Idle)
	}
	if len(apps[cloud].TrendBlocked) != 30 || apps[cloud].TrendBlocked[29] != 22 || apps[cloud].TrendLAN[29] != 0 {
		t.Fatalf("cloud trend = %+v", apps[cloud].TrendBlocked)
	}
	if len(apps[cloud].TrendRequests) != 30 || apps[cloud].TrendRequests[29] != 28 {
		t.Fatalf("cloud request trend = %+v, want 28 requests in the last minute", apps[cloud].TrendRequests)
	}
	if len(apps[search].TrendRequests) != 30 || apps[search].TrendRequests[29] != 12 {
		t.Fatalf("search request trend = %+v, want 12 requests in the last minute", apps[search].TrendRequests)
	}
	countries := map[string]liveSummaryCountry{}
	for _, country := range summary.Sources.Countries {
		countries[country.Country] = country
	}
	if nl := countries["NL"]; nl.Name != "Netherlands" || nl.Blocked != 22 || nl.Allowed != 4 {
		t.Fatalf("NL source = %+v", nl)
	}
	if fr := countries["FR"]; fr.Observed != 2 || fr.Blocked != 0 || fr.Allowed != 0 {
		t.Fatalf("FR source = %+v", fr)
	}
	if summary.Sources.LAN.Requests != 0 || summary.Sources.Unknown.Requests != 0 {
		t.Fatalf("lan/unknown sources = %+v %+v", summary.Sources.LAN, summary.Sources.Unknown)
	}
	if summary.Timeline.StepSeconds != 30 || len(summary.Timeline.Allowed) != 10 || sumInt64(summary.Timeline.Allowed) != 4 || sumInt64(summary.Timeline.Blocked) != 34 || sumInt64(summary.Timeline.Observed) != 2 {
		t.Fatalf("timeline = %+v", summary.Timeline)
	}
	if len(summary.Top.Kinds) != 3 || summary.Top.Kinds[0].Kind != "login_guessing" || summary.Top.Kinds[0].Blocked != 22 ||
		summary.Top.Kinds[1].Kind != "sql_injection" || summary.Top.Kinds[2].Kind != "script_injection" || summary.Top.Kinds[2].Observed != 2 {
		t.Fatalf("top kinds = %+v", summary.Top.Kinds)
	}
	if len(summary.Top.Rules) != 3 || summary.Top.Rules[0].RuleID != 942100 || summary.Top.Rules[0].Blocked != 12 ||
		summary.Top.Rules[2].RuleID != 941100 || summary.Top.Rules[2].Observed != 2 {
		t.Fatalf("top rules = %+v", summary.Top.Rules)
	}
	if len(summary.Top.StoppedAddresses) != 2 || summary.Top.StoppedAddresses[0].Address != "203.0.113.42" || summary.Top.StoppedAddresses[0].Blocked != 22 {
		t.Fatalf("top stopped addresses = %+v", summary.Top.StoppedAddresses)
	}
	if len(summary.Groups.Items) != 2 || summary.Groups.AllowedFromBlockedPeers != 4 {
		t.Fatalf("groups = %+v", summary.Groups)
	}
	loginGroup := summary.Groups.Items[0]
	if loginGroup.Kind != "login_guessing" || loginGroup.Blocked != 22 || loginGroup.RuleSet != "" || len(loginGroup.RuleIDs) != 0 {
		t.Fatalf("login group = %+v", loginGroup)
	}
	sqlGroup := summary.Groups.Items[1]
	if sqlGroup.RuleSet != "942100,949110" || sqlGroup.Kind != "sql_injection" || sqlGroup.Blocked != 12 || sqlGroup.Clients != 1 || sqlGroup.Shape != "single_client" || sqlGroup.FalsePositive {
		t.Fatalf("sql group = %+v", sqlGroup)
	}
	if len(sqlGroup.RuleIDs) != 2 || sqlGroup.RuleIDs[0] != "942100" {
		t.Fatalf("sql group rule ids = %+v", sqlGroup.RuleIDs)
	}
	if len(sqlGroup.TopClients) != 1 || sqlGroup.TopClients[0].Address != "203.0.114.7" || len(sqlGroup.TopPaths) != 1 || sqlGroup.TopPaths[0].PathClass != "/search" {
		t.Fatalf("sql group clients/paths = %+v %+v", sqlGroup.TopClients, sqlGroup.TopPaths)
	}
}

func sumInt64(values []int64) int64 {
	var total int64
	for _, value := range values {
		total += value
	}
	return total
}

func TestLiveSummaryBlockedLANAndSharedPrivateIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live summary lan integration password")
	files := liveSummarySite(t, c, "Files", "files.example.com")
	now := time.Now()
	event := liveSummaryManagedEvent(liveSummaryManagedSpec{site: files, at: now, peer: "192.168.50.54", country: "", mode: "block", ruleIDs: []int{932160}, blocked: true})
	event.pathClass = "/file"
	batch := []accessEvent{event}
	batch = append(batch, liveSummaryManagedEvent(liveSummaryManagedSpec{site: files, at: now, peer: "203.0.113.10", country: "NL", mode: "observe", ruleIDs: []int{942100}, blocked: false}))
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	summary := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?minutes=1", nil, 200))
	if summary.Status.State != liveStatusStateRaised || summary.Status.Code != liveStatusBlockedLAN {
		t.Fatalf("LAN status = %+v", summary.Status)
	}
	if len(summary.Incidents.Items) != 1 {
		t.Fatalf("LAN incidents = %+v", summary.Incidents)
	}
	lan := summary.Incidents.Items[0]
	if !lan.LAN || lan.Level != liveIncidentLevelRaised || lan.Kind != "command_injection" || lan.PerMinute != 1 {
		t.Fatalf("LAN incident = %+v", lan)
	}
	if len(lan.Sources) != 1 || !lan.Sources[0].LAN || lan.Sources[0].Count != 1 {
		t.Fatalf("LAN incident sources = %+v", lan.Sources)
	}
	if summary.Sources.LAN.Blocked != 1 || summary.Totals.LAN.Blocked != 1 || summary.Totals.Internet.Observed != 1 {
		t.Fatalf("LAN totals = %+v / %+v", summary.Sources, summary.Totals)
	}
	if summary.SharedPrivateClient != "" {
		t.Fatalf("mixed peers must not carry the shared private hint: %q", summary.SharedPrivateClient)
	}
	if len(summary.Applications.Items) != 1 || summary.Applications.Items[0].Status != statusBlockedLAN {
		t.Fatalf("LAN application status = %+v", summary.Applications.Items)
	}
}

func TestLiveSummaryQuietAndNoTrafficIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live summary quiet integration password")
	cloud := liveSummarySite(t, c, "Cloud", "cloud.example.com")
	empty := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary", nil, 200))
	if empty.Status.State != liveStatusStateQuiet || empty.Status.Code != liveStatusQuiet || empty.Status.Headline != "All quiet" {
		t.Fatalf("empty status = %+v", empty.Status)
	}
	if empty.Totals.Requests != 0 || len(empty.Incidents.Items) != 0 || empty.Status.Advice.Code != "none" {
		t.Fatalf("empty summary = %+v", empty)
	}
	now := time.Now()
	batch := []accessEvent{
		liveSummaryManagedEvent(liveSummaryManagedSpec{site: cloud, at: now, peer: "203.0.113.5", country: "NL", mode: "block", ruleIDs: []int{942100}, blocked: false}),
		liveSummaryManagedEvent(liveSummaryManagedSpec{site: cloud, at: now, peer: "203.0.113.5", country: "NL", mode: "block", ruleIDs: []int{942100}, blocked: false}),
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	quiet := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?minutes=1", nil, 200))
	if quiet.Status.State != liveStatusStateQuiet || quiet.Totals.Requests != 2 || quiet.Totals.Allowed != 2 {
		t.Fatalf("quiet summary = %+v totals=%+v", quiet.Status, quiet.Totals)
	}
	if quiet.Status.Message != "2 requests in the last 1 minute: 0 blocked, 0 watched only. Nothing unusual." {
		t.Fatalf("quiet message = %q", quiet.Status.Message)
	}
	if len(quiet.Incidents.Items) != 0 {
		t.Fatalf("two allowed requests must not raise an incident: %+v", quiet.Incidents)
	}
}

func TestLiveSummaryNoMatchingApplicationAndScopeIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "live summary scope long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "live summary scope long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	peerObject := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Summary peer", "value": "127.0.0.1"}, 200))
	siteA := liveSummarySite(t, c, "Scoped A", "a.example.com")
	siteB := liveSummarySite(t, c, "Scoped B", "b.example.com")
	now := time.Now()
	batch := []accessEvent{}
	for range 21 {
		batch = append(batch, liveSummaryLoginEvent(liveSummaryLoginSpec{site: siteA, at: now, peer: "203.0.113.42", country: "NL", blocked: true}))
	}
	for range 21 {
		batch = append(batch, liveSummaryLoginEvent(liveSummaryLoginSpec{site: siteB, at: now, peer: "203.0.113.43", country: "DE", blocked: true}))
	}
	unmatched := liveSummaryLoginEvent(liveSummaryLoginSpec{site: 0, at: now, peer: "203.0.113.44", country: "US", blocked: true})
	batch = append(batch, unmatched)
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	summary := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?minutes=1", nil, 200))
	names := map[int64]string{}
	for _, app := range summary.Applications.Items {
		names[app.SiteID] = app.Name
	}
	if names[0] != liveUnmatchedSiteName {
		t.Fatalf("unscoped applications must include the unmatched entry: %+v", summary.Applications.Items)
	}
	if summary.Totals.Requests != 43 || len(summary.Incidents.Items) != 1 || summary.Incidents.Items[0].PerMinute != 43 {
		t.Fatalf("unscoped totals/incidents = %+v / %+v", summary.Totals, summary.Incidents.Items)
	}
	// A key limited to one application sees only that application in every
	// part, including totals and the unmatched entry.
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Summary scoped key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peerObject}}}
	secret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"evidence"}, "application_scope": []int64{siteA}}))
	bc := boundaryKeySession(t, srv, secret)
	scoped := liveSummaryOf(t, []byte(bc.mustCall("get_attack_summary", map[string]any{"input": map[string]any{"minutes": 1}})))
	if scoped.Totals.Requests != 21 {
		t.Fatalf("scoped totals = %+v", scoped.Totals)
	}
	if len(scoped.Applications.Items) != 1 || scoped.Applications.Items[0].SiteID != siteA {
		t.Fatalf("scoped applications = %+v", scoped.Applications.Items)
	}
	for _, item := range scoped.Applications.Items {
		if item.SiteID == 0 || item.SiteID == siteB {
			t.Fatalf("scoped applications leaked %+v", item)
		}
	}
	if len(scoped.Applications.Idle) != 0 {
		t.Fatalf("scoped idle applications must name only the scope: %+v", scoped.Applications.Idle)
	}
	if len(scoped.Incidents.Items) != 1 || scoped.Incidents.Items[0].MainAddress == nil {
		t.Fatalf("scoped incidents = %+v", scoped.Incidents.Items)
	}
	for _, item := range scoped.Incidents.Items {
		for _, source := range item.Sources {
			if source.Country == "DE" || source.Country == "US" {
				t.Fatalf("scoped incident source leaked: %+v", source)
			}
		}
		for _, app := range item.Applications {
			if app.SiteID != siteA {
				t.Fatalf("scoped incident application leaked: %+v", app)
			}
		}
		if item.MainAddress != nil && item.MainAddress.Address != "203.0.113.42" {
			t.Fatalf("scoped incident address leaked: %+v", item.MainAddress)
		}
	}
	if len(scoped.Sources.Countries) != 1 || scoped.Sources.Countries[0].Country != "NL" {
		t.Fatalf("scoped sources = %+v", scoped.Sources.Countries)
	}
	// A named application outside the scope is refused.
	refused := bc.call
	if _, isErr := refused("get_attack_summary", map[string]any{"input": map[string]any{"site_id": siteB}}); !isErr {
		t.Fatal("a scoped key read an out-of-scope application")
	}
	// A scoped administrator reads the summary unfiltered (their own
	// applications only) and is refused a named out-of-scope application.
	c.call("POST", "/api/administrators", map[string]any{"username": "summary-scoped", "password": "live summary scoped admin password", "role": "read_only", "application_scope": []int64{siteA}}, 201)
	adminJar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	adminScoped := testAPI{t, &http.Client{Jar: adminJar, Transport: srv.Client().Transport, Timeout: 30 * time.Second}, srv.URL, ""}
	adminScoped.csrf = adminScopeCSRF(t, adminLogin(t, adminScoped, "summary-scoped", "live summary scoped admin password"))
	adminSummary := liveSummaryOf(t, adminScoped.call("GET", "/api/live-traffic/summary?minutes=1", nil, 200))
	if adminSummary.Totals.Requests != 21 || len(adminSummary.Applications.Items) != 1 || adminSummary.Applications.Items[0].SiteID != siteA {
		t.Fatalf("scoped administrator summary = %+v / %+v", adminSummary.Totals, adminSummary.Applications.Items)
	}
	adminScoped.call("GET", "/api/live-traffic/summary?site_id="+fmt.Sprint(siteB), nil, 403)
	// A read-only key no longer reaches live traffic, because those reads
	// carry request records and client addresses.
	readSecret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"read"}}))
	rc := boundaryKeySession(t, srv, readSecret)
	listCtx, cancelList := rc.callContext()
	defer cancelList()
	tools, e := rc.session.ListTools(listCtx, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "get_attack_summary" || tool.Name == "list_access_logs" {
			t.Fatalf("a read-only key sees %q", tool.Name)
		}
	}
	for _, path := range []string{"/api/live-traffic/summary", "/api/live-traffic", "/api/live-traffic/applications/" + fmt.Sprint(siteA)} {
		if _, isErr := rc.call("management_operation", map[string]any{"method": "GET", "path": path}); !isErr {
			t.Fatalf("a read-only key reached %s", path)
		}
	}
}

func TestLiveSummaryHostileTextAndOver200Integration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live summary hostile integration password")
	site := liveSummarySite(t, c, "Hostile <app>", "hostile.example.com")
	now := time.Now()
	hostileHost := `evil.example.com<script>alert("x")</script>`
	hostilePath := `/[script]alert(1)[/script]'"><img src=x>`
	batch := []accessEvent{}
	for range 210 {
		event := liveSummaryManagedEvent(liveSummaryManagedSpec{site: site, at: now, peer: "203.0.113.60", country: "NL", mode: "block", ruleIDs: []int{942100}, blocked: false})
		event.host = hostileHost
		event.pathClass = hostilePath
		batch = append(batch, event)
	}
	for range 25 {
		event := liveSummaryLoginEvent(liveSummaryLoginSpec{site: site, at: now, peer: "203.0.113.61", country: "NL", blocked: true})
		event.host = hostileHost
		event.pathClass = hostilePath
		batch = append(batch, event)
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	body := c.call("GET", "/api/live-traffic/summary?minutes=1", nil, 200)
	summary := liveSummaryOf(t, body)
	if summary.Totals.Requests != 235 || summary.Totals.Blocked != 25 || summary.Totals.Allowed != 210 {
		t.Fatalf("totals past the 200-event tail = %+v", summary.Totals)
	}
	if len(summary.Incidents.Items) != 1 || summary.Incidents.Items[0].PerMinute != 25 {
		t.Fatalf("incident past the tail = %+v", summary.Incidents.Items)
	}
	for _, text := range []string{summary.Status.Headline, summary.Status.Message, summary.Status.Advice.Text} {
		if strings.Contains(text, "script") || strings.Contains(text, "img") || strings.Contains(text, "203.0.113.6") {
			t.Fatalf("conclusion carries request text: %q", text)
		}
	}
	// The event tail stays bounded at 200 rows; the recorded host stays a
	// plain JSON data field in the access-log reader.
	tail := c.call("GET", "/api/live-traffic?result=allowed", nil, 200)
	var events struct {
		Events []json.RawMessage `json:"events"`
	}
	if e := json.Unmarshal(tail, &events); e != nil {
		t.Fatal(e)
	}
	if len(events.Events) != 200 {
		t.Fatalf("event tail returned %d rows, want 200", len(events.Events))
	}
	logs := c.call("GET", "/api/access-logs?result=allowed&limit=1", nil, 200)
	var rows struct {
		Rows []struct {
			Host      string `json:"host"`
			PathClass string `json:"path_class"`
		} `json:"rows"`
	}
	if e := json.Unmarshal(logs, &rows); e != nil || len(rows.Rows) != 1 {
		t.Fatalf("access rows: %v %.200s", e, logs)
	}
	if rows.Rows[0].Host != hostileHost || rows.Rows[0].PathClass != hostilePath {
		t.Fatalf("hostile host and path were not kept as data: %+v", rows.Rows[0])
	}
	if strings.Contains(string(body), "<script") {
		t.Fatalf("summary body embedded raw markup: %.300s", body)
	}
	if !strings.Contains(string(body), `/[script]alert(1)[/script]`) && !strings.Contains(string(body), `\u003cscript`) {
		t.Fatalf("recorded path missing from the grouped data: %.300s", body)
	}
}

func TestLiveSummaryFiltersAndParityIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	// The parity comparison below is byte-for-byte, and every computation
	// stamps its window from the database clock. A share window longer than
	// the test keeps the API route, the MCP tool and the management operation
	// on one cached computation, so the comparison cannot race a one-second
	// expiry (#1180). A genuinely different filter still names a different
	// share key and computes its own body, so a real divergence is caught.
	a.liveSummaryShare.ttl = time.Hour
	ctx := context.Background()
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "live summary parity long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "live summary parity long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	peerObject := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Parity peer", "value": "127.0.0.1"}, 200))
	cloud := liveSummarySite(t, c, "Cloud", "cloud.example.com")
	search := liveSummarySite(t, c, "Search", "search.example.com")
	now := time.Now()
	batch := []accessEvent{}
	for range 22 {
		batch = append(batch, liveSummaryLoginEvent(liveSummaryLoginSpec{site: cloud, at: now, peer: "203.0.113.42", country: "NL", blocked: true}))
	}
	for range 12 {
		batch = append(batch, liveSummaryManagedEvent(liveSummaryManagedSpec{site: search, at: now, peer: "203.0.114.7", country: "DE", mode: "block", ruleIDs: []int{942100, 949110}, blocked: true}))
	}
	for range 3 {
		event := liveSummaryManagedEvent(liveSummaryManagedSpec{site: search, at: now, peer: "192.0.2.60", country: "CH", mode: "block", ruleIDs: []int{941100}, blocked: false})
		batch = append(batch, event)
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	query := "minutes=5&site_id=" + fmt.Sprint(search) + "&kind=sql_injection&result=blocked&rule_id=942100&source=internet"
	apiBody := c.call("GET", "/api/live-traffic/summary?"+query, nil, 200)
	filtered := liveSummaryOf(t, apiBody)
	if filtered.Totals.Requests != 12 || filtered.Totals.Blocked != 12 || filtered.Filters.Kind != "sql_injection" || filtered.Filters.SiteID != search {
		t.Fatalf("filtered totals = %+v filters=%+v", filtered.Totals, filtered.Filters)
	}
	if len(filtered.Applications.Items) != 1 || filtered.Applications.Items[0].SiteID != search {
		t.Fatalf("filtered applications = %+v", filtered.Applications.Items)
	}
	if len(filtered.Groups.Items) != 1 || filtered.Groups.Items[0].RuleSet != "942100,949110" || filtered.Groups.Items[0].Blocked != 12 {
		t.Fatalf("filtered groups = %+v", filtered.Groups.Items)
	}
	// The access-log reader with the same filter selects the same rows.
	since := time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	until := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	logBody := c.call("GET", "/api/access-logs?site_id="+fmt.Sprint(search)+"&kind=sql_injection&result=blocked&rule_id=942100&source=internet&from="+since+"&to="+until+"&limit=200", nil, 200)
	var logs struct {
		Rows []json.RawMessage `json:"rows"`
	}
	if e := json.Unmarshal(logBody, &logs); e != nil {
		t.Fatal(e)
	}
	if int64(len(logs.Rows)) != filtered.Totals.Blocked {
		t.Fatalf("access-log rows %d do not match summary blocked %d", len(logs.Rows), filtered.Totals.Blocked)
	}
	// The event tail with the same filter returns the same rows.
	tailBody := c.call("GET", "/api/live-traffic?site_id="+fmt.Sprint(search)+"&kind=sql_injection&result=blocked&rule_id=942100&source=internet", nil, 200)
	var tail struct {
		Events []json.RawMessage `json:"events"`
	}
	if e := json.Unmarshal(tailBody, &tail); e != nil {
		t.Fatal(e)
	}
	if int64(len(tail.Events)) != filtered.Totals.Blocked {
		t.Fatalf("event tail rows %d do not match summary blocked %d", len(tail.Events), filtered.Totals.Blocked)
	}
	// The MCP tool reaches the same handler with the same filter and returns
	// the same body.
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Parity key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peerObject}}}
	secret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"evidence"}}))
	bc := boundaryKeySession(t, srv, secret)
	mcpText := bc.mustCall("get_attack_summary", map[string]any{"input": map[string]any{
		"minutes": 5, "site_id": search, "kind": "sql_injection", "result": "blocked", "rule_id": 942100, "source": "internet",
	}})
	if mcpText != string(apiBody) {
		t.Fatalf("MCP body differs from the API route:\nAPI: %.300s\nMCP: %.300s", apiBody, mcpText)
	}
	// The management operation route returns the same body too.
	if op := bc.mustCall("management_operation", map[string]any{"method": "GET", "path": "/api/live-traffic/summary?" + query}); op != string(apiBody) {
		t.Fatalf("management_operation body differs from the API route: %.300s", op)
	}
}

func TestLiveSummaryShareIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "live summary share long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "live summary share long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	peerObject := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Share peer", "value": "127.0.0.1"}, 200))
	site := liveSummarySite(t, c, "Cloud", "cloud.example.com")
	now := time.Now()
	batch := []accessEvent{}
	for range 3 {
		batch = append(batch, liveSummaryLoginEvent(liveSummaryLoginSpec{site: site, at: now, peer: "203.0.113.42", country: "NL", blocked: true}))
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Share key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peerObject}}}
	secret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"evidence"}}))
	bc := boundaryKeySession(t, srv, secret)
	// Ten open pages and five polling agents with the same filter share one
	// computation: every body is identical, including its answer time.
	answers := make(chan string, 15)
	failures := make(chan error, 15)
	var wg sync.WaitGroup
	fetch := func() (string, error) {
		request, e := http.NewRequestWithContext(context.Background(), "GET", srv.URL+"/api/live-traffic/summary?minutes=5", nil)
		if e != nil {
			return "", e
		}
		res, e := client.Do(request)
		if e != nil {
			return "", e
		}
		defer res.Body.Close()
		data, e := io.ReadAll(res.Body)
		if e != nil {
			return "", e
		}
		if res.StatusCode != 200 {
			return "", fmt.Errorf("status %d: %.120s", res.StatusCode, data)
		}
		return string(data), nil
	}
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, e := fetch()
			if e != nil {
				failures <- e
				return
			}
			answers <- body
		}()
	}
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			callCtx, cancelCall := bc.callContext()
			defer cancelCall()
			result, e := bc.session.CallTool(callCtx, &mcp.CallToolParams{Name: "get_attack_summary", Arguments: map[string]any{"input": map[string]any{"minutes": 5}}})
			if e != nil {
				failures <- e
				return
			}
			content, ok := result.Content[0].(*mcp.TextContent)
			if !ok || result.IsError {
				failures <- fmt.Errorf("agent call returned %+v", result.Content)
				return
			}
			answers <- content.Text
		}()
	}
	wg.Wait()
	close(failures)
	close(answers)
	for failure := range failures {
		t.Fatal(failure)
	}
	first := ""
	count := 0
	for body := range answers {
		count++
		if first == "" {
			first = body
		}
		if body != first {
			t.Fatalf("concurrent readers saw different answers")
		}
	}
	if count != 15 {
		t.Fatalf("%d readers answered, want 15", count)
	}
	if liveSummaryOf(t, []byte(first)).Coverage.At.IsZero() {
		t.Fatalf("answer time missing from the shared body: %.200s", first)
	}
}

func TestLiveSummaryCoverageCountsLossInRequestedWindowIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	c := liveTrafficAPI(t, a, cfg, "live summary coverage window password")
	a.loss.recordAt(time.Now().Add(-10*time.Minute), 3, 0, 0)
	outside := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?q=outside-window", nil, 200))
	if outside.Coverage.LostEvents != 0 || !outside.Coverage.Complete || outside.Coverage.LostByCause != (liveSummaryLoss{}) {
		t.Fatalf("loss before the window leaked into coverage: %+v", outside.Coverage)
	}
	a.loss.recordAt(time.Now(), 2, 1, 1)
	inside := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?q=inside-window", nil, 200))
	want := liveSummaryLoss{QueueFull: 2, DatabaseUnavailable: 1, CrashRecovery: 1}
	if inside.Coverage.LostEvents != 4 || inside.Coverage.Complete || inside.Coverage.LostByCause != want {
		t.Fatalf("in-window loss = %+v, want total 4 and %+v", inside.Coverage, want)
	}
}
