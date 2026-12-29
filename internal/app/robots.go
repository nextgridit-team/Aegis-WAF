package app

import (
	"context"
	"errors"
	"io"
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
// and a hit records the distinct robots_ignored client-risk signal.

// robots.txt bounds: response size, cached site entries, and fetch timeout.
const (
	maxRobotsBytes       = 64 << 10
	maxRobotsSites       = 256
	robotsFetchTimeout   = 10 * time.Second
	robotsWorkerInterval = time.Second
)

// robotsCache holds each site's last parsed robots.txt traps in memory. The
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
	traps       []compiledTrap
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

// traps returns the site's cached robots-derived traps, or nil when the site
// has none cached.
func (c *robotsCache) traps(site int64) []compiledTrap {
	entry, ok := c.get(site)
	if !ok {
		return nil
	}
	return entry.traps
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
// the last good traps for the same source until the next attempt.
func (a *App) refreshRobotSite(ctx context.Context, target robotsTarget, now time.Time) {
	previous, exists := a.robots.get(target.site)
	if exists && previous.source == target.source && now.Before(previous.nextRefresh) {
		return
	}
	traps, e := a.fetchRobots(ctx, target)
	status := "ok"
	if e != nil {
		status = "error"
		if exists && previous.source == target.source {
			traps = previous.traps
		} else {
			traps = nil
		}
	}
	a.robots.put(target.site, robotsEntry{source: target.source, traps: traps, fetchedAt: now, nextRefresh: now.Add(target.refresh), status: status})
}

// fetchRobots requests /robots.txt from the site's configured upstream only,
// through the same guarded dialer, proxy setting and TLS trust the forwarding
// path uses. Redirects are not followed, the body is read up to
// maxRobotsBytes, and a non-200 answer yields no traps.
func (a *App) fetchRobots(ctx context.Context, target robotsTarget) ([]compiledTrap, error) {
	base, e := url.Parse(target.upstream)
	if e != nil || base.Scheme == "" || base.Host == "" {
		return nil, errors.New("invalid upstream URL")
	}
	cfg, e := upstreamTLSConfig(target.tls)
	if e != nil {
		return nil, e
	}
	transport := &http.Transport{Proxy: forwardingProxySetting(), DialContext: auditForwardingRefusals(forwardingGuardedDialContext(), a, target.site), TLSClientConfig: cfg, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: robotsFetchTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	location := url.URL{Scheme: base.Scheme, Host: base.Host, Path: "/robots.txt"}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if e != nil {
		return nil, e
	}
	req.Host = target.host
	req.Header.Set("User-Agent", "Aegis-Robots/1.0")
	req.Header.Set("Accept", "text/plain, */*;q=0.1")
	response, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, nil
	}
	body, e := io.ReadAll(io.LimitReader(response.Body, maxRobotsBytes+1))
	if e != nil {
		return nil, e
	}
	if len(body) > maxRobotsBytes {
		return nil, errors.New("robots.txt exceeds the size limit")
	}
	return parseRobotsTxt(body), nil
}

// parseRobotsTxt extracts bounded Disallow traps from a robots.txt body.
// Every Disallow line applies (the file's user-agent groups are not
// separated); comments, empty values, wildcard entries, the root path and
// malformed lines are skipped, and at most maxRobotsDisallow entries are kept.
func parseRobotsTxt(body []byte) []compiledTrap {
	traps := []compiledTrap{}
	seen := map[string]bool{}
	text := strings.TrimPrefix(string(body), "\ufeff")
	for _, line := range strings.Split(text, "\n") {
		trap, ok := parseRobotsLine(line)
		if !ok {
			continue
		}
		key := trapRuleKey(trap)
		if seen[key] {
			continue
		}
		seen[key] = true
		traps = append(traps, trap)
		if len(traps) >= maxRobotsDisallow {
			break
		}
	}
	return traps
}

// parseRobotsLine parses one robots.txt line into a trap. A trailing `$`
// marks an exact path; wildcard spellings are skipped because the trap
// matcher supports prefix and exact matching only.
func parseRobotsLine(line string) (compiledTrap, bool) {
	if index := strings.IndexByte(line, '#'); index >= 0 {
		line = line[:index]
	}
	line = strings.TrimSpace(line)
	name, value, ok := strings.Cut(line, ":")
	if !ok || !strings.EqualFold(strings.TrimSpace(name), "disallow") {
		return compiledTrap{}, false
	}
	return parseDisallowValue(strings.TrimSpace(value))
}

// validDisallowValue reports whether a Disallow value fits the trap pattern
// bounds and uses no wildcard spelling.
func validDisallowValue(value string) bool {
	if value == "" || !strings.HasPrefix(value, "/") || len(value) > maxTrapPattern {
		return false
	}
	return !strings.ContainsAny(value, "*\x00\r\n")
}

// parseDisallowValue turns one Disallow value into a compiled trap, dropping
// a trailing `$` into exact mode.
func parseDisallowValue(value string) (compiledTrap, bool) {
	if !validDisallowValue(value) {
		return compiledTrap{}, false
	}
	exact := strings.HasSuffix(value, "$")
	if exact {
		value = strings.TrimSuffix(value, "$")
	}
	if strings.Contains(value, "$") {
		return compiledTrap{}, false
	}
	normalized, e := normalizeTrapPattern(value)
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
// traps after the policy's hand-picked traps. Hand-picked traps keep
// precedence, identical rules are deduplicated, and the merged list stays
// within the 32-trap cap: only as many robots entries as fit beside the
// hand-picked list are considered, in file order.
func matchRobotsTraps(policy *protectionPolicy, robots []compiledTrap, method, path string) (compiledDecoy, compiledTrap, bool) {
	if policy == nil || len(robots) == 0 {
		return compiledDecoy{}, compiledTrap{}, false
	}
	room := maxTrapRules - len(policy.traps)
	if room <= 0 {
		return compiledDecoy{}, compiledTrap{}, false
	}
	path = matchPath(path)
	seen := make(map[string]bool, len(policy.traps)+len(robots))
	for _, trap := range policy.traps {
		seen[trapRuleKey(trap)] = true
	}
	used := 0
	for _, trap := range robots {
		key := trapRuleKey(trap)
		if seen[key] {
			continue
		}
		if used >= room {
			break
		}
		seen[key] = true
		used++
		if trapMatches(trap, method, path) {
			return policy.decoy, trap, true
		}
	}
	return compiledDecoy{}, compiledTrap{}, false
}

// robotsTraps returns the cached robots-derived traps for a site.
func (a *App) robotsTraps(site int64) []compiledTrap {
	if a == nil {
		return nil
	}
	return a.robots.traps(site)
}
