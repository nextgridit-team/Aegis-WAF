package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestParseRobotsTxt pins the parser's acceptance and bounds: comments,
// case-insensitive Disallow and Allow, trailing-$ exact entries, path
// normalization, percent-decoding, skipped wildcard/root/empty entries,
// deduplication and the entry caps.
func TestParseRobotsTxt(t *testing.T) {
	body := "\ufeff# robots for the example site\r\nUser-agent: *\r\nDisallow: /private/\r\nDISALLOW: /secret # inline comment\r\nDisallow:\r\nDisallow: /\r\nDisallow: /*\r\nDisallow: /images/*.png\r\nDisallow: /gone$\r\nDisallow: //private//\r\nDisallow: /private/\r\nAllow: /private/ok\r\nDisallow: /encoded%20path/\r\nDisallow: /bad%zz/\r\nAllow: /allowed$\r\n"
	rules := parseRobotsTxt([]byte(body))
	wantDisallow := []compiledTrap{
		{Pattern: "/private/"},
		{Pattern: "/secret"},
		{Pattern: "/gone", Exact: true},
		{Pattern: "/encoded path/"},
	}
	wantAllow := []compiledTrap{
		{Pattern: "/private/ok"},
		{Pattern: "/allowed", Exact: true},
	}
	if len(rules.disallow) != len(wantDisallow) {
		t.Fatalf("parsed %d Disallow rules, want %d: %+v", len(rules.disallow), len(wantDisallow), rules.disallow)
	}
	for i := range wantDisallow {
		if rules.disallow[i] != wantDisallow[i] {
			t.Fatalf("Disallow rule %d = %+v, want %+v", i, rules.disallow[i], wantDisallow[i])
		}
	}
	if len(rules.allow) != len(wantAllow) {
		t.Fatalf("parsed %d Allow rules, want %d: %+v", len(rules.allow), len(wantAllow), rules.allow)
	}
	for i := range wantAllow {
		if rules.allow[i] != wantAllow[i] {
			t.Fatalf("Allow rule %d = %+v, want %+v", i, rules.allow[i], wantAllow[i])
		}
	}
	many := []string{"User-agent: *"}
	for i := 0; i < maxRobotsDisallow+10; i++ {
		many = append(many, fmt.Sprintf("Disallow: /path%d/", i))
	}
	if capped := parseRobotsTxt([]byte(strings.Join(many, "\n"))); len(capped.disallow) != maxRobotsDisallow {
		t.Fatalf("parsed %d Disallow entries, want the %d-entry cap", len(capped.disallow), maxRobotsDisallow)
	}
	allowMany := []string{"User-agent: *"}
	for i := 0; i < maxRobotsAllow+10; i++ {
		allowMany = append(allowMany, fmt.Sprintf("Allow: /allow%d/", i))
	}
	if capped := parseRobotsTxt([]byte(strings.Join(allowMany, "\n"))); len(capped.allow) != maxRobotsAllow {
		t.Fatalf("parsed %d Allow entries, want the %d-entry cap", len(capped.allow), maxRobotsAllow)
	}
}

// TestParseRobotsTxtUserAgentGroups pins the group rule: only the
// User-agent: * group and ungrouped entries apply; a group scoped to one
// crawler does not trap ordinary visitors.
func TestParseRobotsTxtUserAgentGroups(t *testing.T) {
	body := "Disallow: /bare/\nUser-agent: GPTBot\nDisallow: /ai/\nUser-agent: *\nDisallow: /private/\nAllow: /private/ok\nUser-agent: OtherBot\nDisallow: /other/\n"
	rules := parseRobotsTxt([]byte(body))
	if len(rules.disallow) != 2 || rules.disallow[0].Pattern != "/bare/" || rules.disallow[1].Pattern != "/private/" {
		t.Fatalf("only ungrouped and User-agent: * rules may apply: %+v", rules.disallow)
	}
	if len(rules.allow) != 1 || rules.allow[0].Pattern != "/private/ok" {
		t.Fatalf("only the User-agent: * Allow rule may apply: %+v", rules.allow)
	}
	union := parseRobotsTxt([]byte("User-agent: GPTBot\nUser-agent: *\nDisallow: /shared/\n"))
	if len(union.disallow) != 1 || union.disallow[0].Pattern != "/shared/" {
		t.Fatalf("a group naming * beside another crawler must apply: %+v", union.disallow)
	}
	blankSeparated := parseRobotsTxt([]byte("User-agent: *\n\nUser-agent: GPTBot\nDisallow: /ai/\n"))
	if len(blankSeparated.disallow) != 0 {
		t.Fatalf("a blank-line-separated named crawler group must not apply: %+v", blankSeparated.disallow)
	}
}

// TestRobotsTxtSettingsValidation pins the policy option contract: robots.txt
// alone is a valid deception block, its refresh interval defaults and is
// bounded, unknown keys are named, and a disabled block is the off state.
func TestRobotsTxtSettingsValidation(t *testing.T) {
	settings, e := normalizeDeception(&deceptionSettingsInput{RobotsTxt: &robotsTxtSettings{Enabled: true}})
	if e != nil || settings == nil || settings.RobotsTxt == nil || settings.RobotsTxt.RefreshSeconds != defaultRobotsRefreshSeconds || len(settings.Traps) != 0 {
		t.Fatalf("robots-only deception must normalize with the default refresh: %+v %v", settings, e)
	}
	if settings.DecoyResponse != decoyModeNotFound {
		t.Fatalf("robots-only deception must default the decoy: %+v", settings)
	}
	for _, refresh := range []int{1, minRobotsRefreshSeconds - 1, maxRobotsRefreshSeconds + 1} {
		if _, e := normalizeDeception(&deceptionSettingsInput{RobotsTxt: &robotsTxtSettings{Enabled: true, RefreshSeconds: refresh}}); e == nil {
			t.Fatalf("refresh_seconds %d must be rejected", refresh)
		}
	}
	if settings, e := normalizeDeception(&deceptionSettingsInput{RobotsTxt: &robotsTxtSettings{Enabled: false, RefreshSeconds: 60}}); e != nil || settings != nil {
		t.Fatalf("a disabled robots_txt block is off: %+v %v", settings, e)
	}
	if _, e := normalizeDeception(&deceptionSettingsInput{DecoyResponse: decoyModeOK}); e == nil {
		t.Fatal("deception without traps or robots_txt must be rejected")
	}
	if e := rejectUnknownDeceptionKeys([]byte(`{"spec":{"deception":{"robots_txt":{"enabled":true,"surprise":1}}}}`)); e == nil || !strings.Contains(e.Error(), `unknown key "surprise"`) {
		t.Fatalf("unknown robots_txt key must be named: %v", e)
	}
	if _, _, _, _, _, e := compileDeception(&deceptionSettings{DecoyResponse: decoyModeNotFound}); e == nil {
		t.Fatal("stored deception with neither traps nor robots_txt must fail compile")
	}
	fullTraps := make([]trapRuleInput, maxTrapRules)
	for i := range fullTraps {
		fullTraps[i] = trapRuleInput{PathPattern: fmt.Sprintf("/hand%d", i), Match: "prefix"}
	}
	if _, e := normalizeDeception(&deceptionSettingsInput{Traps: fullTraps, RobotsTxt: &robotsTxtSettings{Enabled: true}}); e == nil {
		t.Fatal("enabling robots_txt with a full 32-trap hand-picked list must be refused at save time")
	}
	traps, decoy, robots, _, _, e := compileDeception(&deceptionSettings{DecoyResponse: decoyModeNotFound, RobotsTxt: &robotsTxtSettings{Enabled: true, RefreshSeconds: 60}})
	if e != nil || len(traps) != 0 || decoy.Status != http.StatusNotFound || robots == nil || robots.Refresh != time.Minute {
		t.Fatalf("robots-only deception did not compile: traps=%v decoy=%+v robots=%+v err=%v", traps, decoy, robots, e)
	}
	if _, e := validateCachedRobots(&compiledRobots{Refresh: time.Second}); e == nil {
		t.Fatal("a cached robots interval below the bound must fail restore")
	}
	if robots, e := validateCachedRobots(&compiledRobots{Refresh: time.Minute}); e != nil || robots == nil {
		t.Fatalf("a valid cached robots interval must restore: %v", e)
	}
}

// TestRobotsMergeDedupeAndCap pins the merge contract: hand-picked traps win,
// identical rules are deduplicated, matched requests use the policy's decoy,
// and the merged list stays within the 32-trap cap.
func TestRobotsMergeDedupeAndCap(t *testing.T) {
	policy := &protectionPolicy{traps: []compiledTrap{{Pattern: "/.env"}}, decoy: compiledDecoy{Status: http.StatusNotFound}}
	robots := robotsRules{disallow: []compiledTrap{{Pattern: "/.env"}, {Pattern: "/admin/"}, {Pattern: "/gone", Exact: true}}}
	if _, _, hit := matchRobotsTraps(policy, robots, "GET", "/.env"); hit {
		t.Fatal("a robots rule identical to a hand-picked trap must be deduplicated")
	}
	if _, trap, hit := matchRobotsTraps(policy, robots, "GET", "/admin/users"); !hit || trap.Pattern != "/admin/" {
		t.Fatalf("robots prefix trap must match: %+v hit=%v", trap, hit)
	}
	if _, _, hit := matchRobotsTraps(policy, robots, "GET", "/gone/deeper"); hit {
		t.Fatal("an exact robots trap must not match a longer path")
	}
	if _, _, hit := matchRobotsTraps(policy, robots, "GET", "/gone"); !hit {
		t.Fatal("an exact robots trap must match its path")
	}
	full := &protectionPolicy{traps: []compiledTrap{}}
	for i := 0; i < maxTrapRules-2; i++ {
		full.traps = append(full.traps, compiledTrap{Pattern: fmt.Sprintf("/hand%d", i)})
	}
	room := robotsRules{disallow: []compiledTrap{{Pattern: "/robot0"}, {Pattern: "/robot1"}, {Pattern: "/robot2"}}}
	if _, _, hit := matchRobotsTraps(full, room, "GET", "/robot1"); !hit {
		t.Fatal("the first entries fitting the remaining room must match")
	}
	if _, _, hit := matchRobotsTraps(full, room, "GET", "/robot2"); hit {
		t.Fatal("an entry beyond the 32-trap merged cap must not match")
	}
	full.traps = append(full.traps, compiledTrap{Pattern: "/hand28"}, compiledTrap{Pattern: "/hand29"})
	if _, _, hit := matchRobotsTraps(full, room, "GET", "/robot0"); hit {
		t.Fatal("a full hand-picked list leaves no room for robots entries")
	}
}

// TestRobotsAllowExceptions pins longest-match-wins: a longer Allow under a
// Disallow prefix exempts the path, a shorter Allow does not, and an equal
// length Allow wins the tie.
func TestRobotsAllowExceptions(t *testing.T) {
	policy := &protectionPolicy{traps: []compiledTrap{}, decoy: compiledDecoy{Status: http.StatusNotFound}}
	wordpress := robotsRules{
		disallow: []compiledTrap{{Pattern: "/wp-admin/"}},
		allow:    []compiledTrap{{Pattern: "/wp-admin/admin-ajax.php"}},
	}
	if _, _, hit := matchRobotsTraps(policy, wordpress, "GET", "/wp-admin/admin-ajax.php"); hit {
		t.Fatal("a longer Allow must exempt the WordPress admin-ajax path")
	}
	if _, trap, hit := matchRobotsTraps(policy, wordpress, "GET", "/wp-admin/options.php"); !hit || trap.Pattern != "/wp-admin/" {
		t.Fatalf("a Disallow path not covered by the Allow must stay trapped: %+v hit=%v", trap, hit)
	}
	shortAllow := robotsRules{
		disallow: []compiledTrap{{Pattern: "/private/data/"}},
		allow:    []compiledTrap{{Pattern: "/private/"}},
	}
	if _, _, hit := matchRobotsTraps(policy, shortAllow, "GET", "/private/data/file"); !hit {
		t.Fatal("a shorter Allow must not exempt a longer Disallow")
	}
	tie := robotsRules{
		disallow: []compiledTrap{{Pattern: "/private/"}},
		allow:    []compiledTrap{{Pattern: "/private/"}},
	}
	if _, _, hit := matchRobotsTraps(policy, tie, "GET", "/private/data"); hit {
		t.Fatal("an equally specific Allow must win the tie")
	}
	exact := robotsRules{
		disallow: []compiledTrap{{Pattern: "/gone", Exact: true}},
		allow:    []compiledTrap{{Pattern: "/gone", Exact: true}},
	}
	if _, _, hit := matchRobotsTraps(policy, exact, "GET", "/gone"); hit {
		t.Fatal("an equally specific exact Allow must win the tie")
	}
}

// TestRobotsCacheBound pins the site cache bound: the oldest entry is evicted
// once the table is full.
func TestRobotsCacheBound(t *testing.T) {
	cache := robotsCache{}
	base := time.Unix(1000, 0)
	for i := 0; i < maxRobotsSites+5; i++ {
		cache.put(int64(i+1), robotsEntry{fetchedAt: base.Add(time.Duration(i) * time.Second), rules: robotsRules{disallow: []compiledTrap{{Pattern: fmt.Sprintf("/p%d", i)}}}})
	}
	cache.mu.Lock()
	size := len(cache.entries)
	cache.mu.Unlock()
	if size != maxRobotsSites {
		t.Fatalf("cache holds %d entries, want the %d-entry cap", size, maxRobotsSites)
	}
	if _, ok := cache.get(1); ok {
		t.Fatal("the oldest entry must be evicted at the cap")
	}
	if _, ok := cache.get(int64(maxRobotsSites + 5)); !ok {
		t.Fatal("the newest entry must be kept")
	}
}

// TestComposeDeceptionRobots pins stacked-scope composition: any enabling
// member enables robots.txt and the shorter refresh interval wins.
func TestComposeDeceptionRobots(t *testing.T) {
	off := scopeMember{Spec: policySpec{Deception: &deceptionSettings{DecoyResponse: decoyModeNotFound, Traps: []trapRule{{PathPattern: "/lead"}}}}}
	on := scopeMember{Spec: policySpec{Deception: &deceptionSettings{DecoyResponse: decoyModeNotFound, RobotsTxt: &robotsTxtSettings{Enabled: true, RefreshSeconds: 600}}}}
	composed, e := composeDeception([]scopeMember{off, on})
	if e != nil || composed == nil || composed.RobotsTxt == nil || !composed.RobotsTxt.Enabled || composed.RobotsTxt.RefreshSeconds != 600 {
		t.Fatalf("enabling member must enable robots.txt: %+v %v", composed, e)
	}
	longer := scopeMember{Spec: policySpec{Deception: &deceptionSettings{DecoyResponse: decoyModeNotFound, RobotsTxt: &robotsTxtSettings{Enabled: true, RefreshSeconds: 7200}}}}
	composed, e = composeDeception([]scopeMember{on, longer})
	if e != nil || composed == nil || composed.RobotsTxt == nil || composed.RobotsTxt.RefreshSeconds != 600 {
		t.Fatalf("the shorter refresh interval must win: %+v %v", composed, e)
	}
	plain, e := composeDeception([]scopeMember{off, {Spec: policySpec{Deception: &deceptionSettings{DecoyResponse: decoyModeNotFound, Traps: []trapRule{{PathPattern: "/second"}}}}}})
	if e != nil || plain == nil || plain.RobotsTxt != nil {
		t.Fatalf("members without robots_txt keep it off: %+v %v", plain, e)
	}
}

// TestRobotsFetchGuardsUpstream pins the fetch path: the guarded dialer
// refuses link-local destinations, redirects are not followed, and an
// oversized file is rejected.
func TestRobotsFetchGuardsUpstream(t *testing.T) {
	a := &App{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	linkLocal := robotsTarget{site: 1, upstream: "http://169.254.169.254", host: "169.254.169.254", refresh: time.Hour}
	if _, e := a.fetchRobots(ctx, linkLocal); e == nil {
		t.Fatal("a link-local robots.txt fetch must be refused by the forwarding guard")
	}
	var redirected atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		if _, e := io.WriteString(w, "Disallow: /elsewhere/\n"); e != nil {
			t.Errorf("write failed: %v", e)
		}
	}))
	t.Cleanup(other.Close)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/robots.txt", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)
	host, _ := strings.CutPrefix(redirect.URL, "http://")
	target := robotsTarget{site: 2, upstream: redirect.URL, host: host, refresh: time.Hour}
	rules, e := a.fetchRobots(ctx, target)
	if e == nil || len(rules.disallow) != 0 || redirected.Load() != 0 {
		t.Fatalf("a redirect must not be followed: rules=%+v err=%v redirected=%d", rules, e, redirected.Load())
	}
	large := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i < 8; i++ {
			if _, e := io.WriteString(w, "Disallow: /x/\n"+strings.Repeat("# padding\n", maxRobotsBytes/4)); e != nil {
				return
			}
		}
	}))
	t.Cleanup(large.Close)
	host, _ = strings.CutPrefix(large.URL, "http://")
	if _, e := a.fetchRobots(ctx, robotsTarget{site: 3, upstream: large.URL, host: host, refresh: time.Hour}); e == nil {
		t.Fatal("an oversized robots.txt must be rejected")
	}
}

// TestRobotsFetchUpstreamBasePath pins the fetch location: an upstream served
// under a base path has robots.txt requested under that path, matching the
// path the reverse proxy forwards to.
func TestRobotsFetchUpstreamBasePath(t *testing.T) {
	a := &App{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var requested atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested.Store(r.URL.Path)
		if r.URL.Path != "/app/robots.txt" {
			http.NotFound(w, r)
			return
		}
		if _, e := io.WriteString(w, "User-agent: *\nDisallow: /app-private/\n"); e != nil {
			t.Errorf("robots write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	host, _ := strings.CutPrefix(up.URL, "http://")
	rules, e := a.fetchRobots(ctx, robotsTarget{site: 4, upstream: up.URL + "/app", host: host, refresh: time.Hour})
	if e != nil {
		t.Fatalf("path-prefixed robots fetch failed: %v", e)
	}
	got, ok := requested.Load().(string)
	if !ok || got != "/app/robots.txt" {
		t.Fatalf("requested path = %q, want /app/robots.txt", got)
	}
	if len(rules.disallow) != 1 || rules.disallow[0].Pattern != "/app-private/" {
		t.Fatalf("path-prefixed robots rules not parsed: %+v", rules)
	}
	if got := robotsFetchPath("/"); got != "/robots.txt" {
		t.Fatalf("root base path joined to %q", got)
	}
}

// TestRobotsRefreshLogsStatusTransitions pins the operator-visible fetch
// state: an error is logged once on the ok-to-error transition, repeated
// failures stay quiet, and recovery logs once; a failed refresh keeps the
// last good rules.
func TestRobotsRefreshLogsStatusTransitions(t *testing.T) {
	var buf strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	var healthy atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/robots.txt" {
			http.NotFound(w, r)
			return
		}
		if healthy.Load() {
			if _, e := io.WriteString(w, "User-agent: *\nDisallow: /private/\n"); e != nil {
				t.Errorf("robots write failed: %v", e)
			}
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(up.Close)
	host, _ := strings.CutPrefix(up.URL, "http://")
	a := &App{}
	target := robotsTarget{site: 7, upstream: up.URL, host: host, refresh: time.Hour, source: "test-source"}
	now := time.Unix(1000, 0)
	a.refreshRobotSite(context.Background(), target, now)
	a.refreshRobotSite(context.Background(), target, now.Add(time.Hour))
	if got := strings.Count(buf.String(), "robots.txt fetch failed"); got != 1 {
		t.Fatalf("repeated failures must log once, got %d: %s", got, buf.String())
	}
	if entry, ok := a.robots.get(target.site); !ok || entry.status != "error" {
		t.Fatalf("failed entry status = %+v", entry)
	}
	healthy.Store(true)
	a.refreshRobotSite(context.Background(), target, now.Add(2*time.Hour))
	if got := strings.Count(buf.String(), "robots.txt fetch succeeded"); got != 1 {
		t.Fatalf("recovery must log once, got %d: %s", got, buf.String())
	}
	entry, ok := a.robots.get(target.site)
	if !ok || entry.status != "ok" || len(entry.rules.disallow) != 1 {
		t.Fatalf("recovered entry = %+v", entry)
	}
}

// TestRobotsTxtTrapsAnsweredAndSignal pins the end-to-end contract with a
// real replica: the application's robots.txt is fetched from its configured
// upstream through the forwarding path, Disallow paths become traps answered
// with the policy decoy without forwarding, the access row carries the
// distinct robots_ignored signal and the risk score records its weight 4,
// deduplicated hand-picked traps keep trap_path, and other paths forward.
func TestRobotsTxtTrapsAnsweredAndSignal(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	var robotsHits, upstreamHits atomic.Int32
	var fetchedHost atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			robotsHits.Add(1)
			fetchedHost.Store(r.Host)
			if _, e := io.WriteString(w, "User-agent: *\nDisallow: /private/\nAllow: /private/ok\nDisallow: /hand\nDisallow: /gone$\n"); e != nil {
				t.Errorf("robots write failed: %v", e)
			}
			return
		}
		upstreamHits.Add(1)
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	host, _ := strings.CutPrefix(up.URL, "http://")
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Robots app", "hostnames": []string{"robots.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	risk := map[string]any{"mode": "observe", "thresholds": map[string]any{"log": 100, "challenge": 200, "block": 300, "long_block": 400}}
	deception := map[string]any{"traps": []any{map[string]any{"path_pattern": "/hand"}}, "robots_txt": map[string]any{"enabled": true, "refresh_seconds": 60}}
	policy := mustID(t, api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("Robots policy", map[string]any{"deception": deception}, risk), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200))
	var stored struct {
		Spec policySpec `json:"spec"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d", policy), nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	if stored.Spec.Deception == nil || stored.Spec.Deception.RobotsTxt == nil || !stored.Spec.Deception.RobotsTxt.Enabled || stored.Spec.Deception.RobotsTxt.RefreshSeconds != 60 {
		t.Fatalf("robots_txt option did not round-trip through the policy view: %+v", stored.Spec.Deception)
	}
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	a.refreshRobots(context.Background())
	if robotsHits.Load() != 1 {
		t.Fatalf("robots.txt must be fetched once, got %d", robotsHits.Load())
	}
	if got, ok := fetchedHost.Load().(string); !ok || got != host {
		t.Fatalf("robots.txt fetch Host = %q, want the upstream host %q", got, host)
	}
	// A robots-disallowed path is answered by the gateway with the decoy and
	// records robots_ignored, never reaching the upstream.
	w, event := trapProbe(t, a, "robots.test", "/private/data")
	if w.Code != http.StatusNotFound {
		t.Fatalf("robots trap must be answered with the default decoy 404: %d", w.Code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("robots trap must never reach the upstream: %d hits", upstreamHits.Load())
	}
	if !containsSignal(event.signals, "robots_ignored") || containsSignal(event.signals, "trap_path") {
		t.Fatalf("robots trap must record only robots_ignored: %v", event.signals)
	}
	if event.blocked {
		t.Fatal("a robots trap answer is not a block")
	}
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 || listing.Clients[0].Contributions["robots_ignored"].Count != 1 || listing.Clients[0].Contributions["robots_ignored"].Points != defaultRobotsIgnoredWeight {
		t.Fatalf("robots_ignored contribution not recorded at weight %d: %+v", defaultRobotsIgnoredWeight, listing.Clients)
	}
	// The hand-picked trap wins over an identical robots rule.
	w, event = trapProbe(t, a, "robots.test", "/hand/check")
	if w.Code != http.StatusNotFound || !containsSignal(event.signals, "trap_path") || containsSignal(event.signals, "robots_ignored") {
		t.Fatalf("hand-picked trap must keep precedence: code=%d signals=%v", w.Code, event.signals)
	}
	// A longer Allow under the Disallow prefix is forwarded to the upstream.
	w, _ = trapProbe(t, a, "robots.test", "/private/ok")
	if w.Code != http.StatusOK || w.Body.String() != "application" || upstreamHits.Load() != 1 {
		t.Fatalf("an Allow-excepted path must forward: code=%d body=%q hits=%d", w.Code, w.Body.String(), upstreamHits.Load())
	}
	// An exact robots entry matches its path only; another path forwards.
	w, _ = trapProbe(t, a, "robots.test", "/gone/elsewhere")
	if w.Code != http.StatusOK || w.Body.String() != "application" || upstreamHits.Load() != 2 {
		t.Fatalf("paths outside the exact robots entry must forward: code=%d body=%q hits=%d", w.Code, w.Body.String(), upstreamHits.Load())
	}
	// The refresh interval is respected: a second pass inside 60 seconds does
	// not refetch the file.
	a.refreshRobots(context.Background())
	if robotsHits.Load() != 1 {
		t.Fatalf("robots.txt must not be refetched before its refresh interval: %d", robotsHits.Load())
	}
}
