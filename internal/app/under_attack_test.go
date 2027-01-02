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
	"testing"
	"time"
)

type underAttackRequest struct {
	scheme, host, ip, path, agent string
}

func underAttackProbe(t *testing.T, a *App, req underAttackRequest) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), "GET", req.scheme+"://"+req.host+req.path, nil)
	r.RemoteAddr = req.ip + ":34567"
	r.Header.Set("User-Agent", req.agent)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return w, event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
		return nil, accessEvent{}
	}
}

type underAttackFixture struct {
	cfg      Config
	a        *App
	server   *httptest.Server
	api      testAPI
	upstream *httptest.Server
	web      int64
	apiSite  int64
	strict   int64
	baseline int64
}

func newUnderAttackFixture(t *testing.T) underAttackFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar, Timeout: 20 * time.Second}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "under attack test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "under attack test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	var baseline int64
	if e := a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baseline); e != nil {
		t.Fatal(e)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application-ok"); e != nil {
			t.Error(e)
		}
	}))
	t.Cleanup(up.Close)
	create := func(name, host, profile string) int64 {
		return mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": name, "hostnames": []string{host}, "upstream": up.URL, "traffic_profile": profile, "enabled": true, "redirect_https": false}, 200))
	}
	web := create("Under attack web", "attack.test", "web")
	apiSite := create("Under attack API", "api.test", "api")
	strict := create("Strictly configured", "strict.test", "web")
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	return underAttackFixture{cfg, a, server, api, up, web, apiSite, strict, baseline}
}

type underAttackAccess struct {
	site    int64
	at      time.Time
	peer    string
	signals []string
	bot     map[string]any
	blocked bool
	status  int
}

func seedUnderAttackAccess(t *testing.T, a *App, row underAttackAccess) {
	t.Helper()
	site, at, peer, signals, bot, blocked, status := row.site, row.at, row.peer, row.signals, row.bot, row.blocked, row.status
	rawSignals, e := json.Marshal(signals)
	if e != nil {
		t.Fatal(e)
	}
	rawBot := []byte("{}")
	if bot != nil {
		if rawBot, e = json.Marshal(bot); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = a.db.Exec(context.Background(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,signals,blocked,bot) VALUES($1,$2,'GET',$3,5,$4,$5,$6,$7)", at, site, status, peer, rawSignals, blocked, rawBot); e != nil {
		t.Fatal(e)
	}
}

func underAttackAlertCount(t *testing.T, a *App, kind string) int {
	t.Helper()
	var n int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM alerts WHERE data->>'kind'=$1", kind).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func TestUnderAttackLimitsReadViewAndValidation(t *testing.T) {
	t.Parallel()
	f := newUnderAttackFixture(t)
	path := fmt.Sprintf("/api/sites/%d/under-attack", f.web)
	var view underAttackView
	if e := json.Unmarshal(f.api.call("GET", path, nil, 200), &view); e != nil {
		t.Fatal(e)
	}
	if view.Active != nil || view.SiteID != f.web || view.SiteName != "Under attack web" {
		t.Fatalf("initial view = %+v", view)
	}
	if view.Limits.ClientRequestsPerSecond != 5 || view.Limits.ClientBurst != 30 || view.Limits.ApplicationRequestsPerSecond != 100 || view.Limits.ApplicationBurst != 400 || view.Limits.BrowserCheckThreshold != 25 || !view.Limits.BrowserCheck {
		t.Fatalf("chosen limits = %+v", view.Limits)
	}
	var apiView underAttackView
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/sites/%d/under-attack", f.apiSite), nil, 200), &apiView); e != nil {
		t.Fatal(e)
	}
	if apiView.Limits.BrowserCheck {
		t.Fatal("API application must not get the browser check")
	}
	f.api.call("POST", path, map[string]any{"duration_seconds": 59, "reason": "too short"}, 400)
	f.api.call("POST", path, map[string]any{"duration_seconds": 86401, "reason": "too long"}, 400)
	f.api.call("POST", path, map[string]any{"duration_seconds": 900, "reason": strings.Repeat("r", 501)}, 400)
	f.api.call("POST", fmt.Sprintf("/api/sites/%d/under-attack", 999999), map[string]any{"duration_seconds": 900, "reason": "missing"}, 404)
	f.api.call("POST", path+"/extend", map[string]any{"duration_seconds": 900}, 409)
	f.api.call("POST", path+"/end", map[string]any{}, 409)
}

func TestUnderAttackStartExtendEndAuditAndSummary(t *testing.T) {
	t.Parallel()
	f := newUnderAttackFixture(t)
	ctx := context.Background()
	path := fmt.Sprintf("/api/sites/%d/under-attack", f.web)
	var beforeSpec []byte
	if e := f.a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", f.baseline).Scan(&beforeSpec); e != nil {
		t.Fatal(e)
	}
	started := f.api.call("POST", path, map[string]any{"duration_seconds": 900, "reason": "live attack"}, 200)
	var startedView underAttackView
	if e := json.Unmarshal(started, &startedView); e != nil {
		t.Fatal(e)
	}
	if startedView.Active == nil || startedView.Active.StartedBy != "admin" || startedView.Active.Reason != "live attack" || startedView.Active.RemainingSeconds <= 0 {
		t.Fatalf("start view = %+v", startedView.Active)
	}
	f.api.call("POST", path, map[string]any{"duration_seconds": 900, "reason": "second"}, 409)
	originalExpiry := startedView.Active.ExpiresAt
	var extended underAttackView
	if e := json.Unmarshal(f.api.call("POST", path+"/extend", map[string]any{"duration_seconds": 3600}, 200), &extended); e != nil {
		t.Fatal(e)
	}
	if extended.Active == nil || !extended.Active.ExpiresAt.After(originalExpiry) {
		t.Fatalf("extend did not move the end time: %+v", extended.Active)
	}
	var seen time.Time
	if e := f.a.db.QueryRow(ctx, "SELECT started_at FROM site_under_attack WHERE site_id=$1 AND ended_at IS NULL", f.web).Scan(&seen); e != nil {
		t.Fatal(e)
	}
	// Traffic recorded while the switch is on is summarized when it ends.
	seedUnderAttackAccess(t, f.a, underAttackAccess{f.web, seen, "198.51.100.1", []string{underAttackSignalRate}, nil, true, http.StatusTooManyRequests})
	seedUnderAttackAccess(t, f.a, underAttackAccess{f.web, seen, "198.51.100.2", []string{underAttackSignalRate}, nil, true, http.StatusTooManyRequests})
	seedUnderAttackAccess(t, f.a, underAttackAccess{f.web, seen, "198.51.100.3", []string{underAttackSignalChallenge}, nil, true, http.StatusForbidden})
	seedUnderAttackAccess(t, f.a, underAttackAccess{f.web, seen, "198.51.100.4", []string{}, nil, false, http.StatusOK})
	var ended underAttackView
	if e := json.Unmarshal(f.api.call("POST", path+"/end", map[string]any{}, 200), &ended); e != nil {
		t.Fatal(e)
	}
	if ended.Active != nil || ended.Last == nil || ended.Last.Status != "ended" || ended.Last.EndedBy != "admin" || ended.Last.Summary.Stopped != 3 || ended.Last.Summary.RateLimited != 2 || ended.Last.Summary.Challenged != 1 {
		t.Fatalf("end view = %+v last=%+v", ended, ended.Last)
	}
	if n := adminAuditCount(t, f.a, "site.under_attack.started"); n != 1 {
		t.Fatalf("started audit rows = %d", n)
	}
	if n := adminAuditCount(t, f.a, "site.under_attack.extended"); n != 1 {
		t.Fatalf("extended audit rows = %d", n)
	}
	if n := adminAuditCount(t, f.a, "site.under_attack.ended"); n != 1 {
		t.Fatalf("ended audit rows = %d", n)
	}
	if n := underAttackAlertCount(t, f.a, underAttackAlertStarted); n != 1 {
		t.Fatalf("start alerts = %d", n)
	}
	if n := underAttackAlertCount(t, f.a, underAttackAlertEnded); n != 1 {
		t.Fatalf("end alerts = %d", n)
	}
	var afterSpec []byte
	if e := f.a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", f.baseline).Scan(&afterSpec); e != nil {
		t.Fatal(e)
	}
	if string(afterSpec) != string(beforeSpec) {
		t.Fatal("under attack changed the saved policy")
	}
	var list []underAttackView
	if e := json.Unmarshal(f.api.call("GET", "/api/under-attack", nil, 200), &list); e != nil {
		t.Fatal(e)
	}
	found := false
	for _, item := range list {
		if item.SiteID == f.web && item.Active == nil && item.Last != nil && item.Last.Summary.Stopped == 3 {
			found = true
		}
	}
	if !found {
		t.Fatalf("list read lacks the ended summary: %+v", list)
	}
}

func TestUnderAttackRateLimitsExemptionsAPIAndWatching(t *testing.T) {
	t.Parallel()
	f := newUnderAttackFixture(t)
	ctx := context.Background()
	// A flood-exempt bypass address keeps working during the switch.
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.web), map[string]any{"mode": "off", "requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000, "bot_mode": "off", "flood_exempt_cidrs": []string{"203.0.113.5"}}, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	f.api.call("POST", fmt.Sprintf("/api/sites/%d/under-attack", f.web), map[string]any{"duration_seconds": 900, "reason": "flood"}, 200)
	f.api.call("POST", fmt.Sprintf("/api/sites/%d/under-attack", f.apiSite), map[string]any{"duration_seconds": 900, "reason": "flood"}, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	for n := 0; n < 30; n++ {
		if w, event := underAttackProbe(t, f.a, underAttackRequest{"http", "attack.test", "198.51.100.10", "/", "browser"}); w.Code != 200 || event.blocked {
			t.Fatalf("request %d blocked before the lower burst: %d %v", n+1, w.Code, event.signals)
		}
	}
	blocked, event := underAttackProbe(t, f.a, underAttackRequest{"http", "attack.test", "198.51.100.10", "/", "browser"})
	if blocked.Code != http.StatusTooManyRequests || !event.blocked || !containsSignal(event.signals, underAttackSignalRate) {
		t.Fatalf("31st request not rate limited: code=%d signals=%v", blocked.Code, event.signals)
	}
	for n := 0; n < 40; n++ {
		if w, event := underAttackProbe(t, f.a, underAttackRequest{"http", "attack.test", "203.0.113.5", "/", "browser"}); w.Code != 200 || event.blocked {
			t.Fatalf("exempt visitor %d blocked: %d %v", n+1, w.Code, event.signals)
		}
	}
	// A website challenges a suspicious visitor with the existing browser check.
	challenged, challengeEvent := underAttackProbe(t, f.a, underAttackRequest{"https", "attack.test", "198.51.100.20", "/", "sqlmap/1.7"})
	if challenged.Code != http.StatusForbidden || !challengeEvent.blocked || !containsSignal(challengeEvent.signals, underAttackSignalChallenge) {
		t.Fatalf("website suspicious visitor not challenged: code=%d signals=%v", challenged.Code, challengeEvent.signals)
	}
	// An API application gets only the lower limits, never a browser challenge.
	apiAllowed, apiEvent := underAttackProbe(t, f.a, underAttackRequest{"https", "api.test", "198.51.100.30", "/", "sqlmap/1.7"})
	if apiAllowed.Code != 200 || apiEvent.blocked || containsSignal(apiEvent.signals, underAttackSignalChallenge) {
		t.Fatalf("API application got a browser check: code=%d signals=%v", apiAllowed.Code, apiEvent.signals)
	}
	for n := 0; n < 30; n++ {
		if w, _ := underAttackProbe(t, f.a, underAttackRequest{"https", "api.test", "198.51.100.31", "/", "browser"}); w.Code != 200 {
			t.Fatalf("API request %d blocked before the lower burst: %d", n+1, w.Code)
		}
	}
	if w, event := underAttackProbe(t, f.a, underAttackRequest{"https", "api.test", "198.51.100.31", "/", "browser"}); w.Code != http.StatusTooManyRequests || !containsSignal(event.signals, underAttackSignalRate) {
		t.Fatalf("API 31st request not rate limited: code=%d signals=%v", w.Code, event.signals)
	}
}

func TestUnderAttackKeepsStricterValueAndWatchingPolicy(t *testing.T) {
	t.Parallel()
	f := newUnderAttackFixture(t)
	ctx := context.Background()
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.strict), map[string]any{"mode": "block", "requests_per_second": 2, "burst": 5, "site_requests_per_second": 10, "site_burst": 20, "bot_mode": "off"}, 200)
	rule := probeRule("path", "", "prefix", "/observe-probe")
	rule.Name = "Observe probe"
	rule.Scope.SiteID = f.web
	ruleID := mustID(t, f.api.call("POST", "/api/rules", rule, 200))
	policyID := mustID(t, f.api.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "Watching policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Observe probe", RuleIDs: []int64{ruleID}}}}, Applications: []policyAssignment{{SiteID: f.web, SourceCIDRs: []string{}}}}, 200))
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	var revisionBefore int64
	var specBefore []byte
	if e := f.a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", policyID).Scan(&revisionBefore, &specBefore); e != nil {
		t.Fatal(e)
	}
	if w, event := underAttackProbe(t, f.a, underAttackRequest{"http", "attack.test", "198.51.100.50", "/observe-probe", "browser"}); w.Code != 200 || event.blocked {
		t.Fatalf("watching policy blocked before the switch: %d %v", w.Code, event.signals)
	}
	f.api.call("POST", fmt.Sprintf("/api/sites/%d/under-attack", f.web), map[string]any{"duration_seconds": 900, "reason": "watching"}, 200)
	f.api.call("POST", fmt.Sprintf("/api/sites/%d/under-attack", f.strict), map[string]any{"duration_seconds": 900, "reason": "strict"}, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if w, event := underAttackProbe(t, f.a, underAttackRequest{"http", "attack.test", "198.51.100.51", "/observe-probe", "browser"}); w.Code != 200 || event.blocked {
		t.Fatalf("watching policy started blocking under the switch: %d %v", w.Code, event.signals)
	}
	var revisionAfter int64
	var specAfter []byte
	if e := f.a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", policyID).Scan(&revisionAfter, &specAfter); e != nil {
		t.Fatal(e)
	}
	if revisionAfter != revisionBefore || string(specAfter) != string(specBefore) {
		t.Fatal("under attack changed the saved watching policy")
	}
	for n := 0; n < 5; n++ {
		if w, _ := underAttackProbe(t, f.a, underAttackRequest{"http", "strict.test", "198.51.100.60", "/", "browser"}); w.Code != 200 {
			t.Fatalf("stricter saved limit blocked request %d before its burst: %d", n+1, w.Code)
		}
	}
	if w, event := underAttackProbe(t, f.a, underAttackRequest{"http", "strict.test", "198.51.100.60", "/", "browser"}); w.Code != http.StatusTooManyRequests || !containsSignal(event.signals, underAttackSignalRate) {
		t.Fatalf("stricter saved burst was widened: code=%d signals=%v", w.Code, event.signals)
	}
}

func TestUnderAttackPreview(t *testing.T) {
	t.Parallel()
	f := newUnderAttackFixture(t)
	base := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	for n := 0; n < 40; n++ {
		seedUnderAttackAccess(t, f.a, underAttackAccess{f.web, base, "198.51.100.40", nil, nil, false, http.StatusOK})
	}
	for n := 0; n < 5; n++ {
		seedUnderAttackAccess(t, f.a, underAttackAccess{f.web, base.Add(time.Duration(n) * time.Second), "198.51.100.41", nil, nil, false, http.StatusOK})
	}
	seedUnderAttackAccess(t, f.a, underAttackAccess{f.web, base.Add(10 * time.Second), "198.51.100.42", nil, map[string]any{"score": 30, "threshold": 60}, false, http.StatusOK})
	seedUnderAttackAccess(t, f.a, underAttackAccess{f.apiSite, base, "198.51.100.43", nil, map[string]any{"score": 30, "threshold": 60}, false, http.StatusOK})
	var preview underAttackPreview
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/sites/%d/under-attack/preview", f.web), nil, 200), &preview); e != nil {
		t.Fatal(e)
	}
	if preview.WindowSeconds != 900 || preview.RecentVisitors != 3 || preview.WouldSlowDown != 1 || preview.WouldCheck != 1 || !preview.BrowserCheck {
		t.Fatalf("website preview = %+v", preview)
	}
	var apiPreview underAttackPreview
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/sites/%d/under-attack/preview", f.apiSite), nil, 200), &apiPreview); e != nil {
		t.Fatal(e)
	}
	if apiPreview.BrowserCheck || apiPreview.WouldCheck != 0 || apiPreview.RecentVisitors != 1 {
		t.Fatalf("API preview = %+v", apiPreview)
	}
}

func TestUnderAttackEndsByItselfAndSurvivesRestart(t *testing.T) {
	t.Parallel()
	f := newUnderAttackFixture(t)
	ctx := context.Background()
	path := fmt.Sprintf("/api/sites/%d/under-attack", f.web)
	started := f.api.call("POST", path, map[string]any{"duration_seconds": 900, "reason": "expiry"}, 200)
	var startView underAttackView
	if e := json.Unmarshal(started, &startView); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(ctx, "UPDATE site_under_attack SET expires_at=now()-interval '1 minute' WHERE id=$1", startView.Active.ID); e != nil {
		t.Fatal(e)
	}
	if n, e := f.a.expireUnderAttack(ctx); e != nil || n != 1 {
		t.Fatalf("expire sweep = %d %v", n, e)
	}
	if n, e := f.a.expireUnderAttack(ctx); e != nil || n != 0 {
		t.Fatalf("second sweep = %d %v", n, e)
	}
	var ended underAttackView
	if e := json.Unmarshal(f.api.call("GET", path, nil, 200), &ended); e != nil {
		t.Fatal(e)
	}
	if ended.Active != nil || ended.Last == nil || ended.Last.Status != "expired" || ended.Last.EndedBy != "" {
		t.Fatalf("expired view = %+v last=%+v", ended, ended.Last)
	}
	if n := adminAuditCount(t, f.a, "site.under_attack.expired"); n != 1 {
		t.Fatalf("expired audit rows = %d", n)
	}
	if n := underAttackAlertCount(t, f.a, underAttackAlertEnded); n != 1 {
		t.Fatalf("expiry end alerts = %d", n)
	}
}

func TestUnderAttackTwoReplicasRestartAndOfflineEnd(t *testing.T) {
	t.Parallel()
	f := newUnderAttackFixture(t)
	ctx := context.Background()
	path := fmt.Sprintf("/api/sites/%d/under-attack", f.web)
	started := f.api.call("POST", path, map[string]any{"duration_seconds": 900, "reason": "replicas"}, 200)
	var startView underAttackView
	if e := json.Unmarshal(started, &startView); e != nil {
		t.Fatal(e)
	}
	second := newTestReplica(t, f.cfg)
	restarted := newTestReplica(t, f.cfg)
	for _, replica := range []*App{second, restarted} {
		if e := replica.refresh(ctx); e != nil {
			t.Fatal(e)
		}
		for n := 0; n < 30; n++ {
			if w, _ := underAttackProbe(t, replica, underAttackRequest{"http", "attack.test", "198.51.100.70", "/", "browser"}); w.Code != 200 {
				t.Fatalf("replica request %d blocked before the lower burst: %d", n+1, w.Code)
			}
		}
		if w, event := underAttackProbe(t, replica, underAttackRequest{"http", "attack.test", "198.51.100.70", "/", "browser"}); w.Code != http.StatusTooManyRequests || !containsSignal(event.signals, underAttackSignalRate) {
			t.Fatalf("replica did not enforce the active switch: code=%d signals=%v", w.Code, event.signals)
		}
	}
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	raw, e := f.a.archiveSnapshot(f.a.active.Load(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	restored, e := f.a.decodeSnapshot(raw, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if entry, ok := restored.underAttack[f.web]; !ok || entry.ID != startView.Active.ID {
		t.Fatalf("snapshot cache lost the active switch: %+v", restored.underAttack)
	}
	f.api.call("POST", path+"/end", map[string]any{}, 200)
	if e = second.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	for n := 0; n < 35; n++ {
		if w, event := underAttackProbe(t, second, underAttackRequest{"http", "attack.test", "198.51.100.71", "/", "browser"}); w.Code != 200 || event.blocked {
			t.Fatalf("ended switch still applied on replica at request %d: %d %v", n+1, w.Code, event.signals)
		}
	}
	// Past the end time the in-memory snapshot stops applying the layer even
	// with the database closed, because expiry is checked on the request clock.
	f.api.call("POST", path, map[string]any{"duration_seconds": 900, "reason": "offline end"}, 200)
	offline := newTestReplica(t, f.cfg)
	if e := offline.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	offline.ruleClock = func() time.Time { return time.Now().Add(2 * time.Hour) }
	offline.db.Close()
	for n := 0; n < 35; n++ {
		if w, event := underAttackProbe(t, offline, underAttackRequest{"http", "attack.test", "198.51.100.72", "/", "browser"}); w.Code != 200 || event.blocked {
			t.Fatalf("expired switch still applied without the database at request %d: %d %v", n+1, w.Code, event.signals)
		}
	}
}

func TestUnderAttackRefusedForAgentKeys(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := srv.Client()
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "under attack agent password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "under attack agent password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	site := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Agent app", "hostnames": []string{"agent.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	peer := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Agent peer", "value": "127.0.0.1"}, 200))
	secret := boundaryKey(t, c, map[string]any{"name": "All scopes", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": []string{"read", "evidence", "draft", "configuration", "enforce", "certificates", "agent_admin"}})
	bc := boundaryKeySession(t, srv, secret)
	pattern := fmt.Sprintf("/api/sites/%d/under-attack", site)
	bc.mustRefuse("management_operation", map[string]any{"method": "POST", "path": pattern, "input": map[string]any{"duration_seconds": 900}}, "operation is unavailable")
	bc.mustRefuse("management_operation", map[string]any{"method": "GET", "path": pattern}, "operation is unavailable")
	bc.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/sites/%d/under-attack/preview", site)}, "unavailable")
	catalog := agentOperationCatalog()
	for _, p := range []string{pattern, pattern + "/extend", pattern + "/end", pattern + "/preview", "GET /api/under-attack"} {
		if _, ok := catalog[p]; ok {
			t.Errorf("under attack route %q is in the agent operation catalog", p)
		}
	}
}
