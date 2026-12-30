package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Deception robots.txt traps (docs/policies.md, Deception). A policy may opt
// into honoring the application's own robots.txt: the file is fetched from
// the configured upstream through the guarded forwarding dialer, bounded in
// size and entries, cached per site and periodically refreshed. Paths the site
// declares Disallow become deception traps answered with the policy's decoy,
// except paths a more specific Allow entry exempts, and a hit records the
// distinct robots_ignored client-risk signal.

// robots.txt bounds: response size, cached site entries, and fetch timeout.
const (
	maxRobotsBytes       = 64 << 10
	maxRobotsSites       = 256
	robotsFetchTimeout   = 10 * time.Second
	robotsWorkerInterval = time.Second
)

// robotsRules is the parsed robots.txt form the matcher reads: the Disallow
// prefixes that become traps and the Allow exceptions that exempt a path when
// their match is at least as specific.
type robotsRules struct {
	disallow []compiledTrap
	allow    []compiledTrap
}

// robotsCache holds each site's last parsed robots.txt rules in memory. The
// table is bounded by maxRobotsSites; the oldest entry is evicted when full.
// Stored slices are immutable, so a reader may use one without holding the
// lock.
type robotsCache struct {
	mu      sync.Mutex
	entries map[int64]robotsEntry
}

// robotsEntry is one cached robots.txt file for a site.
type robotsEntry struct {
	source      string
	rules       robotsRules
	fetchedAt   time.Time
	nextRefresh time.Time
	status      string
}

// get returns the site's cached entry.
func (c *robotsCache) get(site int64) (robotsEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[site]
	return entry, ok
}

// rules returns the site's cached robots-derived rules, or an empty rule set
// when the site has none cached.
func (c *robotsCache) rules(site int64) robotsRules {
	entry, ok := c.get(site)
	if !ok {
		return robotsRules{}
	}
	return entry.rules
}

// put stores one site's entry, evicting the oldest fetched entry when the
// table is full and the site is not already present.
func (c *robotsCache) put(site int64, entry robotsEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[int64]robotsEntry{}
	}
	if _, exists := c.entries[site]; !exists && len(c.entries) >= maxRobotsSites {
		var oldest int64
		var oldestAt time.Time
		first := true
		for id, candidate := range c.entries {
			if first || candidate.fetchedAt.Before(oldestAt) {
				oldest, oldestAt, first = id, candidate.fetchedAt, false
			}
		}
		if !first {
			delete(c.entries, oldest)
		}
	}
	c.entries[site] = entry
}

// robotsTarget describes one application whose robots.txt should be fetched.
type robotsTarget struct {
	site     int64
	upstream string
	tls      upstreamTLSSettings
	host     string
	refresh  time.Duration
	source   string
}

// robotsTargets lists the active snapshot's applications whose effective
// policy enables robots.txt traps, in stable site-id order. A site shared by
// several scopes fetches once, with the shortest refresh interval among its
// enabling bindings.
func robotsTargets(s *snapshot) []robotsTarget {
	if s == nil {
		return nil
	}
	sites := map[int64]Site{}
	for _, rt := range s.routes {
		sites[rt.site.ID] = rt.site
	}
	targets := make([]robotsTarget, 0, len(sites))
	for id, site := range sites {
		refresh := robotsRefreshFor(s.policyBindings[id])
		if refresh <= 0 {
			continue
		}
		target, ok := newRobotsTarget(id, site, refresh)
		if ok {
			targets = append(targets, target)
		}
	}
	sortRobotsTargets(targets)
	return targets
}

func sortRobotsTargets(targets []robotsTarget) {
	sort.Slice(targets, func(i, j int) bool { return targets[i].site < targets[j].site })
}

// robotsRefreshFor returns the shortest refresh interval among a site's
// policy bindings that enable robots.txt traps, or zero when none does.
func robotsRefreshFor(bindings []compiledPolicyBinding) time.Duration {
	var shortest time.Duration
	for n := range bindings {
		robots := bindings[n].Protection.robots
		if robots == nil || robots.Refresh <= 0 {
			continue
		}
		if shortest == 0 || robots.Refresh < shortest {
			shortest = robots.Refresh
		}
	}
	return shortest
}

// newRobotsTarget builds the fetch target for one application. The Host
// header follows the site's proxy setting: the site's primary hostname when
// PreserveHost is on, the upstream host otherwise.
func newRobotsTarget(id int64, site Site, refresh time.Duration) (robotsTarget, bool) {
	base, e := url.Parse(site.Upstream)
	if e != nil || base.Scheme == "" || base.Host == "" {
		return robotsTarget{}, false
	}
	host := base.Host
	if site.PreserveHost && len(site.Hostnames) > 0 {
		host = site.Hostnames[0]
	}
	source := strings.Join([]string{site.Upstream, site.UpstreamTLS.ServerName, site.UpstreamTLS.TrustedCertsPEM, host}, "\x00")
	return robotsTarget{site: id, upstream: site.Upstream, tls: site.UpstreamTLS, host: host, refresh: refresh, source: source}, true
}

// robotsWorker periodically refreshes the cached robots.txt files of active
// applications whose policy opted in.
func (a *App) robotsWorker(ctx context.Context) {
	ticker := time.NewTicker(robotsWorkerInterval)
	defer ticker.Stop()
	for {
		a.refreshRobots(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// refreshRobots fetches every due robots.txt once, sequentially, with each
// fetch bounded by robotsFetchTimeout.
func (a *App) refreshRobots(ctx context.Context) {
	s := a.active.Load()
	if s == nil {
		return
	}
	now := time.Now()
	for _, target := range robotsTargets(s) {
		if ctx.Err() != nil {
			return
		}
		a.refreshRobotSite(ctx, target, now)
	}
}

// refreshRobotSite refreshes one site's cached robots.txt when it is absent,
// its source changed, or its refresh interval elapsed. A failed refresh keeps
// the last good rules for the same source until the next attempt, and every
// ok/error transition is logged with the site id so an operator can see a
// fetch failure and its recovery.
func (a *App) refreshRobotSite(ctx context.Context, target robotsTarget, now time.Time) {
	previous, exists := a.robots.get(target.site)
	if exists && previous.source == target.source && now.Before(previous.nextRefresh) {
		return
	}
	rules, e := a.fetchRobots(ctx, target)
	status := "ok"
	if e != nil {
		status = "error"
		if exists && previous.source == target.source {
			rules = previous.rules
		} else {
			rules = robotsRules{}
		}
	}
	previousStatus := ""
	if exists {
		previousStatus = previous.status
	}
	if status != previousStatus {
		if status == "ok" {
			slog.Info("robots.txt fetch succeeded", "site_id", target.site, "disallow_rules", len(rules.disallow), "allow_rules", len(rules.allow))
		} else {
			slog.Warn("robots.txt fetch failed; keeping previous rules when available", "site_id", target.site, "error", e)
		}
	}
	a.robots.put(target.site, robotsEntry{source: target.source, rules: rules, fetchedAt: now, nextRefresh: now.Add(target.refresh), status: status})
}

// fetchRobots requests robots.txt under the site's configured upstream path
// only, through the same guarded dialer, proxy setting and TLS trust the
// forwarding path uses. Redirects are not followed, the body is read up to
// maxRobotsBytes, a 404/410 answer means no robots file, and any other
// non-200 answer or fetch error is reported as an error.
func (a *App) fetchRobots(ctx context.Context, target robotsTarget) (robotsRules, error) {
	base, e := url.Parse(target.upstream)
	if e != nil || base.Scheme == "" || base.Host == "" {
		return robotsRules{}, errors.New("invalid upstream URL")
	}
	cfg, e := upstreamTLSConfig(target.tls)
	if e != nil {
		return robotsRules{}, e
	}
	transport := &http.Transport{Proxy: forwardingProxySetting(), DialContext: auditForwardingRefusals(forwardingGuardedDialContext(), a, target.site), TLSClientConfig: cfg, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: robotsFetchTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	location := url.URL{Scheme: base.Scheme, Host: base.Host, Path: robotsFetchPath(base.Path)}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if e != nil {
		return robotsRules{}, e
	}
	req.Host = target.host
	req.Header.Set("User-Agent", "Aegis-Robots/1.0")
	req.Header.Set("Accept", "text/plain, */*;q=0.1")
	response, e := client.Do(req)
	if e != nil {
		return robotsRules{}, e
	}
	return readRobotsRules(response)
}

// readRobotsRules turns one upstream robots.txt response into parsed rules.
// A 404/410 answer means the site publishes no robots file; any other
// non-200 status is an error so the last good rules stay cached.
func readRobotsRules(response *http.Response) (robotsRules, error) {
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
		return robotsRules{}, nil
	}
	if response.StatusCode != http.StatusOK {
		return robotsRules{}, fmt.Errorf("robots.txt fetch returned HTTP %d", response.StatusCode)
	}
	body, e := io.ReadAll(io.LimitReader(response.Body, maxRobotsBytes+1))
	if e != nil {
		return robotsRules{}, e
	}
	if len(body) > maxRobotsBytes {
		return robotsRules{}, errors.New("robots.txt exceeds the size limit")
	}
	return parseRobotsTxt(body), nil
}

// robotsFetchPath joins robots.txt under the upstream URL's base path so an
// application served at /app has /app/robots.txt requested, matching the
// path the reverse proxy forwards to.
func robotsFetchPath(basePath string) string {
	basePath = strings.TrimRight(basePath, "/")
	if basePath == "" {
		return "/robots.txt"
	}
	return basePath + "/robots.txt"
}

// robotsParser accumulates the applicable rules of one robots.txt file. Only
// rules in the `User-agent: *` group and ungrouped rules before the first
// User-agent line are honored; a group naming only specific crawlers is
// skipped because robots.txt does not govern human visitors.
type robotsParser struct {
	rules        robotsRules
	seenDisallow map[string]bool
	seenAllow    map[string]bool
	started      bool
	agentPhase   bool
	applies      bool
}

// parseRobotsTxt extracts bounded Disallow and Allow rules from a robots.txt
// body. Comments, empty values, wildcard entries, the root path and malformed
// lines are skipped; Disallow and Allow entries are each capped at 32.
func parseRobotsTxt(body []byte) robotsRules {
	p := robotsParser{seenDisallow: map[string]bool{}, seenAllow: map[string]bool{}, applies: true}
	text := strings.TrimPrefix(string(body), "\ufeff")
	for _, line := range strings.Split(text, "\n") {
		p.parseLine(line)
	}
	return p.rules
}

// parseLine reads one robots.txt line, tracking User-agent group state so
// rules for a named crawler group do not trap ordinary visitors.
func (p *robotsParser) parseLine(raw string) {
	line := raw
	if index := strings.IndexByte(line, '#'); index >= 0 {
		line = line[:index]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		p.agentPhase = false
		return
	}
	name, value, ok := strings.Cut(line, ":")
	if !ok {
		return
	}
	key := strings.ToLower(strings.TrimSpace(name))
	value = strings.TrimSpace(value)
	switch key {
	case "user-agent":
		p.applyUserAgent(value)
	case "disallow":
		p.agentPhase = false
		p.addRule(&p.rules.disallow, p.seenDisallow, maxRobotsDisallow, value)
	case "allow":
		p.agentPhase = false
		p.addRule(&p.rules.allow, p.seenAllow, maxRobotsAllow, value)
	}
}

// applyUserAgent updates the group state for one User-agent line. Consecutive
// User-agent lines share one group; a User-agent line after a rule starts a
// new group.
func (p *robotsParser) applyUserAgent(value string) {
	if !p.started || !p.agentPhase {
		p.started = true
		p.applies = false
	}
	p.agentPhase = true
	if value == "*" {
		p.applies = true
	}
}

// addRule appends one applicable rule to the chosen list, deduplicated and
// capped at limit.
func (p *robotsParser) addRule(list *[]compiledTrap, seen map[string]bool, limit int, value string) {
	if p.started && !p.applies {
		return
	}
	trap, ok := parseRobotsValue(value)
	if !ok || len(*list) >= limit {
		return
	}
	key := trapRuleKey(trap)
	if seen[key] {
		return
	}
	seen[key] = true
	*list = append(*list, trap)
}

// validRobotsValue reports whether a decoded robots.txt rule value fits the
// trap pattern bounds and uses no wildcard spelling.
func validRobotsValue(value string) bool {
	if value == "" || !strings.HasPrefix(value, "/") || len(value) > maxTrapPattern {
		return false
	}
	return !strings.ContainsAny(value, "*$\x00\r\n")
}

// parseRobotsValue percent-decodes one Disallow or Allow value (request paths
// arrive decoded, so the rule is compared in the same spelling), drops a
// trailing `$` into exact mode, and normalizes the path through matchPath.
func parseRobotsValue(value string) (compiledTrap, bool) {
	if value == "" {
		return compiledTrap{}, false
	}
	exact := strings.HasSuffix(value, "$")
	if exact {
		value = strings.TrimSuffix(value, "$")
	}
	decoded, e := url.PathUnescape(value)
	if e != nil || !validRobotsValue(decoded) {
		return compiledTrap{}, false
	}
	normalized, e := normalizeTrapPattern(decoded)
	if e != nil {
		return compiledTrap{}, false
	}
	return compiledTrap{Pattern: normalized, Exact: exact}, true
}

// trapRuleKey identifies a trap rule for deduplication: the method, the match
// mode and the normalized pattern.
func trapRuleKey(trap compiledTrap) string {
	match := "prefix"
	if trap.Exact {
		match = "exact"
	}
	return trap.Method + "\x00" + match + "\x00" + trap.Pattern
}

// trapMatches reports whether one trap applies to the request.
func trapMatches(trap compiledTrap, method, path string) bool {
	if trap.Method != "" && trap.Method != method {
		return false
	}
	if trap.Exact {
		return path == trap.Pattern
	}
	return strings.HasPrefix(path, trap.Pattern)
}

// matchRobotsTraps matches the request against the site's robots-derived
// rules after the policy's hand-picked traps. Hand-picked traps keep
// precedence, identical rules are deduplicated, and the merged list stays
// within the 32-trap cap: only as many robots Disallow entries as fit beside
// the hand-picked list are considered, in file order. The most specific
// matching rule wins (longest pattern; Allow wins a tie), so a longer Allow
// under a Disallow prefix exempts the request.
func matchRobotsTraps(policy *protectionPolicy, rules robotsRules, method, path string) (compiledDecoy, compiledTrap, bool) {
	if policy == nil || len(rules.disallow) == 0 {
		return compiledDecoy{}, compiledTrap{}, false
	}
	room := maxTrapRules - len(policy.traps)
	if room <= 0 {
		return compiledDecoy{}, compiledTrap{}, false
	}
	path = matchPath(path)
	trap, trapLen, hit := bestRobotsMatch(robotsRoomTraps(policy, rules.disallow, room), method, path)
	if !hit {
		return compiledDecoy{}, compiledTrap{}, false
	}
	if _, allowLen, exempt := bestRobotsMatch(rules.allow, method, path); exempt && allowLen >= trapLen {
		return compiledDecoy{}, compiledTrap{}, false
	}
	return policy.decoy, trap, true
}

// robotsRoomTraps returns the robots Disallow entries that fit under the
// 32-trap cap beside the policy's hand-picked traps, deduplicated against
// them in file order.
func robotsRoomTraps(policy *protectionPolicy, robots []compiledTrap, room int) []compiledTrap {
	seen := make(map[string]bool, len(policy.traps)+len(robots))
	for _, trap := range policy.traps {
		seen[trapRuleKey(trap)] = true
	}
	out := make([]compiledTrap, 0, room)
	for _, trap := range robots {
		key := trapRuleKey(trap)
		if seen[key] {
			continue
		}
		if len(out) >= room {
			break
		}
		seen[key] = true
		out = append(out, trap)
	}
	return out
}

// bestRobotsMatch returns the most specific rule matching the request and
// its specificity length (pattern length, plus one for an exact rule). Ties
// keep the first rule in file order.
func bestRobotsMatch(traps []compiledTrap, method, path string) (compiledTrap, int, bool) {
	var best compiledTrap
	bestLen := 0
	found := false
	for _, trap := range traps {
		if !trapMatches(trap, method, path) {
			continue
		}
		length := len(trap.Pattern)
		if trap.Exact {
			length++
		}
		if !found || length > bestLen {
			best, bestLen, found = trap, length, true
		}
	}
	return best, bestLen, found
}

// robotsRules returns the cached robots-derived rules for a site.
func (a *App) robotsRules(site int64) robotsRules {
	if a == nil {
		return robotsRules{}
	}
	return a.robots.rules(site)
}
