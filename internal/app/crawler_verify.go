package app

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Verified crawler identities (issue #240, stage 1). A client that claims a
// known crawler's user agent is verified two ways, cheapest first: the
// vendor's published IP ranges, and forward-confirmed reverse DNS. A client
// that claims a crawler user agent but fails verification is a strong risk
// signal; a verified crawler can be allowed or rate-shaped by policy.
//
// Privacy boundaries: the verification state is a bounded IP-keyed cache with
// a documented retention (the cache TTL), nothing is exported, there is no
// cross-application profiling, and the operator controls the whole signal
// through the policy's verified-crawler mode.

// crawlerVerifyCacheTTL bounds how long a verified or refuted address is
// remembered. This is the documented retention for verification state.
const crawlerVerifyCacheTTL = 6 * time.Hour

// crawlerVerifyCacheEntries bounds the cache; an overflow evicts the oldest
// entry wholesale rather than growing without bound.
const crawlerVerifyCacheEntries = 8192

// crawlerLookupTimeout time-boxes every DNS lookup. A lookup that fails or
// times out is never treated as verified.
const crawlerLookupTimeout = 3 * time.Second

// crawlerLookupRate bounds the DNS lookups one replica issues per second;
// published ranges answer without DNS at all.
const crawlerLookupRate = time.Second / 4

// knownCrawler is one vendor's crawler identity.
type knownCrawler struct {
	// agent names a substring of the user agent, lower case.
	agent string
	// rdns is the reverse-DNS suffix the vendor's crawlers resolve to.
	rdns string
	// ranges are the vendor's published address prefixes.
	ranges []netip.Prefix
}

// knownCrawlers lists the major vendors' crawlers with their published
// verification data. Ranges and suffixes follow the vendors' documentation;
// an address outside every range and a name outside every suffix is not
// verified, whatever the user agent claims.
var knownCrawlers = []knownCrawler{
	{agent: "googlebot", rdns: "googlebot.com", ranges: []netip.Prefix{
		prefixOrZero("64.233.160.0/19"), prefixOrZero("66.249.64.0/19"), prefixOrZero("72.14.192.0/18"),
		prefixOrZero("209.85.128.0/17"), prefixOrZero("216.239.32.0/19"),
		prefixOrZero("2001:4860:4801:10::/48"), prefixOrZero("2001:4860:4801:11::/48"),
	}},
	{agent: "bingbot", rdns: "search.msn.com", ranges: []netip.Prefix{
		prefixOrZero("157.55.39.0/24"), prefixOrZero("207.46.13.0/24"), prefixOrZero("40.77.167.0/24"),
		prefixOrZero("199.30.24.0/23"),
	}},
	{agent: "petalbot", rdns: "petalsearch.com", ranges: []netip.Prefix{
		prefixOrZero("114.119.128.0/19"),
	}},
}

// prefixOrZero parses a published prefix; an unparsable entry disables that
// one prefix rather than failing the whole registry at init.
func prefixOrZero(raw string) netip.Prefix {
	prefix, e := netip.ParsePrefix(raw)
	if e != nil {
		return netip.Prefix{}
	}
	return prefix
}

// crawlerClaim reports the known crawler a user agent claims to be, if any.
func crawlerClaim(ua string) *knownCrawler {
	ua = strings.ToLower(ua)
	for i := range knownCrawlers {
		if strings.Contains(ua, knownCrawlers[i].agent) {
			return &knownCrawlers[i]
		}
	}
	return nil
}

// crawlerVerification is the cached verdict for one address.
type crawlerVerification struct {
	// verified names the crawler the address confirmed, or "" when the claim
	// was refuted. A failed lookup is stored as refuted, never verified.
	verified string
	// method is "range" or "rdns" for a verified entry.
	method string
	at     time.Time
}

// crawlerResolver is the DNS surface the verifier needs; *net.Resolver
// implements it, and tests substitute a stub.
type crawlerResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// crawlerVerifier answers verified-crawler lookups: published ranges first,
// then forward-confirmed reverse DNS, cached, rate-limited and time-boxed.
type crawlerVerifier struct {
	mu    sync.Mutex
	cache map[netip.Addr]crawlerVerification
	// nextLookup bounds the DNS lookup rate.
	nextLookup time.Time
	resolver   crawlerResolver
	// now is swappable for tests.
	now func() time.Time
}

func newCrawlerVerifier() *crawlerVerifier {
	return &crawlerVerifier{cache: map[netip.Addr]crawlerVerification{}, resolver: net.DefaultResolver, now: time.Now}
}

// verify returns the cached verdict for one address claiming one crawler.
// The second return is false when nothing is cached.
func (v *crawlerVerifier) cached(ip netip.Addr, claim *knownCrawler) (crawlerVerification, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	entry, ok := v.cache[ip]
	if !ok || v.now().Sub(entry.at) > crawlerVerifyCacheTTL || (entry.verified != "" && entry.verified != claim.agent) {
		return crawlerVerification{}, false
	}
	return entry, true
}

// store records one verdict, evicting the oldest entry on overflow.
func (v *crawlerVerifier) store(ip netip.Addr, verdict crawlerVerification) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cache) >= crawlerVerifyCacheEntries {
		var oldest netip.Addr
		var oldestAt time.Time
		first := true
		for key, entry := range v.cache {
			if first || entry.at.Before(oldestAt) {
				oldest, oldestAt, first = key, entry.at, false
			}
		}
		delete(v.cache, oldest)
	}
	v.cache[ip] = verdict
}

// inRange reports whether the address sits in the crawler's published ranges.
func (c *knownCrawler) inRange(ip netip.Addr) bool {
	for _, prefix := range c.ranges {
		if prefix.IsValid() && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// verifier returns the app's crawler verifier, initializing it on first use
// so every construction path (including test replicas) is covered.
func (a *App) verifier() *crawlerVerifier {
	a.crawlersOnce.Do(func() {
		if a.crawlers == nil {
			a.crawlers = newCrawlerVerifier()
		}
	})
	return a.crawlers
}

// verify checks one address against the claim: published ranges first (no
// DNS), then forward-confirmed reverse DNS within the lookup budget. A lookup
// that fails, times out or does not confirm is a refutation — a client that
// claims a crawler identity it cannot prove.
func (v *crawlerVerifier) verify(ctx context.Context, ip netip.Addr, claim *knownCrawler) crawlerVerification {
	if verdict, ok := v.cached(ip, claim); ok {
		return verdict
	}
	verdict := crawlerVerification{at: v.now()}
	if claim.inRange(ip) {
		verdict.verified, verdict.method = claim.agent, "range"
		v.store(ip, verdict)
		return verdict
	}
	// One rate-limited, time-boxed forward-confirmed reverse DNS attempt.
	v.mu.Lock()
	now := v.now()
	if now.Before(v.nextLookup) {
		v.mu.Unlock()
		// Out of lookup budget: not verified, and not cached as refuted —
		// the next request may retry within the rate.
		return verdict
	}
	v.nextLookup = now.Add(crawlerLookupRate)
	v.mu.Unlock()
	lookupCtx, cancel := context.WithTimeout(ctx, crawlerLookupTimeout)
	defer cancel()
	if v.confirmReverseDNS(lookupCtx, ip, claim) {
		verdict.verified, verdict.method = claim.agent, "rdns"
	}
	v.store(ip, verdict)
	return verdict
}

// confirmReverseDNS resolves the address, requires a name that is the
// vendor's domain or a subdomain of it and forward-confirms it back to the
// address. A failure anywhere is a refutation, never a verification.
func (v *crawlerVerifier) confirmReverseDNS(ctx context.Context, ip netip.Addr, claim *knownCrawler) bool {
	names, e := v.resolver.LookupAddr(ctx, ip.String())
	if e != nil {
		return false
	}
	for _, name := range names {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if name != claim.rdns && !strings.HasSuffix(name, "."+claim.rdns) {
			continue
		}
		addrs, e := v.resolver.LookupHost(ctx, name)
		if e != nil {
			continue
		}
		for _, raw := range addrs {
			if confirmed, e := netip.ParseAddr(raw); e == nil && confirmed == ip {
				return true
			}
		}
	}
	return false
}

// lookupBudgetGate is the rate limiter's state for tests.
func (v *crawlerVerifier) lookupBudget() time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.nextLookup
}
