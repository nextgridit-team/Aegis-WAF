package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestParseRobotsTxt pins the parser's acceptance and bounds: comments,
// case-insensitive Disallow, trailing-$ exact entries, path normalization,
// skipped wildcard/root/empty entries, deduplication and the entry cap.
func TestParseRobotsTxt(t *testing.T) {
	body := "\ufeff# robots for the example site\r\nUser-agent: *\r\nDisallow: /private/\r\nDISALLOW: /secret # inline comment\r\nDisallow:\r\nDisallow: /\r\nDisallow: /*\r\nDisallow: /images/*.png\r\nDisallow: /gone$\r\nDisallow: //private//\r\nDisallow: /private/\r\nAllow: /private/ok\r\nDisallow: /encoded%20path/\r\n"
	traps := parseRobotsTxt([]byte(body))
	want := []compiledTrap{
		{Pattern: "/private/"},
		{Pattern: "/secret"},
		{Pattern: "/gone", Exact: true},
		{Pattern: "/encoded%20path/"},
	}
	if len(traps) != len(want) {
		t.Fatalf("parsed %d traps, want %d: %+v", len(traps), len(want), traps)
	}
	for i := range want {
		if traps[i] != want[i] {
			t.Fatalf("trap %d = %+v, want %+v", i, traps[i], want[i])
		}
	}
	many := []string{"User-agent: *"}
	for i := 0; i < maxRobotsDisallow+10; i++ {
		many = append(many, fmt.Sprintf("Disallow: /path%d/", i))
	}
	if capped := parseRobotsTxt([]byte(strings.Join(many, "\n"))); len(capped) != maxRobotsDisallow {
		t.Fatalf("parsed %d entries, want the %d-entry cap", len(capped), maxRobotsDisallow)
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
	if _, _, _, e := compileDeception(&deceptionSettings{DecoyResponse: decoyModeNotFound}); e == nil {
		t.Fatal("stored deception with neither traps nor robots_txt must fail compile")
	}
	fullTraps := make([]trapRuleInput, maxTrapRules)
	for i := range fullTraps {
		fullTraps[i] = trapRuleInput{PathPattern: fmt.Sprintf("/hand%d", i), Match: "prefix"}
	}
	if _, e := normalizeDeception(&deceptionSettingsInput{Traps: fullTraps, RobotsTxt: &robotsTxtSettings{Enabled: true}}); e == nil {
		t.Fatal("enabling robots_txt with a full 32-trap hand-picked list must be refused at save time")
	}
	traps, decoy, robots, e := compileDeception(&deceptionSettings{DecoyResponse: decoyModeNotFound, RobotsTxt: &robotsTxtSettings{Enabled: true, RefreshSeconds: 60}})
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
	robots := []compiledTrap{{Pattern: "/.env"}, {Pattern: "/admin/"}, {Pattern: "/gone", Exact: true}}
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
	room := []compiledTrap{{Pattern: "/robot0"}, {Pattern: "/robot1"}, {Pattern: "/robot2"}}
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

// TestRobotsCacheBound pins the site cache bound: the oldest entry is evicted
// once the table is full.
func TestRobotsCacheBound(t *testing.T) {
	cache := robotsCache{}
	base := time.Unix(1000, 0)
	for i := 0; i < maxRobotsSites+5; i++ {
		cache.put(int64(i+1), robotsEntry{fetchedAt: base.Add(time.Duration(i) * time.Second), traps: []compiledTrap{{Pattern: fmt.Sprintf("/p%d", i)}}})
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
	traps, e := a.fetchRobots(ctx, target)
	if e != nil || len(traps) != 0 || redirected.Load() != 0 {
		t.Fatalf("a redirect must not be followed: traps=%+v err=%v redirected=%d", traps, e, redirected.Load())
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
			if _, e := io.WriteString(w, "User-agent: *\nDisallow: /private/\nDisallow: /hand\nDisallow: /gone$\n"); e != nil {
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
	// An exact robots entry matches its path only; another path forwards.
	w, _ = trapProbe(t, a, "robots.test", "/gone/elsewhere")
	if w.Code != http.StatusOK || w.Body.String() != "application" || upstreamHits.Load() != 1 {
		t.Fatalf("paths outside the exact robots entry must forward: code=%d body=%q hits=%d", w.Code, w.Body.String(), upstreamHits.Load())
	}
	// The refresh interval is respected: a second pass inside 60 seconds does
	// not refetch the file.
	a.refreshRobots(context.Background())
	if robotsHits.Load() != 1 {
		t.Fatalf("robots.txt must not be refetched before its refresh interval: %d", robotsHits.Load())
	}
}
