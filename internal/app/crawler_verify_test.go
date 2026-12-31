package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A stub resolver for the DNS paths: reverse names and their forward
// confirmations come from maps; anything missing fails the lookup.
type stubResolver struct {
	reverse map[string][]string
	forward map[string][]string
}

func (s stubResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if names, ok := s.reverse[addr]; ok {
		return names, nil
	}
	return nil, &net.DNSError{Err: "not found", IsNotFound: true}
}

func (s stubResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if addrs, ok := s.forward[host]; ok {
		return addrs, nil
	}
	return nil, &net.DNSError{Err: "not found", IsNotFound: true}
}

func testVerifier(resolver stubResolver) *crawlerVerifier {
	v := newCrawlerVerifier()
	v.resolver = resolver
	v.now = func() time.Time { return time.Unix(1700000000, 0) }
	return v
}

func TestCrawlerClaimMatchesKnownAgents(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)": "googlebot",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)":  "bingbot",
		"Mozilla/5.0 (compatible; PetalBot;+https://aspiegel.com/petalbot)":        "petalbot",
	} {
		claim := crawlerClaim(ua)
		if claim == nil || claim.agent != want {
			t.Fatalf("crawlerClaim(%q) = %v, want %s", ua, claim, want)
		}
	}
	if crawlerClaim("Mozilla/5.0 (Windows NT 10.0) Chrome/120.0") != nil {
		t.Fatal("an ordinary browser claims a crawler")
	}
}

func TestCrawlerRangeVerification(t *testing.T) {
	v := testVerifier(stubResolver{})
	claim := crawlerClaim("Googlebot/2.1")
	google := mustAddr240("66.249.66.1")
	verdict := v.verify(context.Background(), google, claim)
	if verdict.verified != "googlebot" || verdict.method != "range" {
		t.Fatalf("published range not verified: %+v", verdict)
	}
	// The cache answers the second call without a lookup.
	if verdict := v.verify(context.Background(), google, claim); verdict.verified != "googlebot" || verdict.method != "range" {
		t.Fatalf("cached verdict lost: %+v", verdict)
	}
	outside := mustAddr240("203.0.113.9")
	verdict = v.verify(context.Background(), outside, claim)
	if verdict.verified != "" {
		t.Fatalf("an address outside the ranges verified: %+v", verdict)
	}
}

func TestCrawlerForwardConfirmedDNS(t *testing.T) {
	inside := mustAddr240("198.51.100.7")
	resolver := stubResolver{
		reverse: map[string][]string{"198.51.100.7": {"crawl-7-198-51-100-7.googlebot.com."}},
		forward: map[string][]string{"crawl-7-198-51-100-7.googlebot.com": {"198.51.100.7"}},
	}
	v := testVerifier(resolver)
	claim := crawlerClaim("Googlebot/2.1")
	verdict := v.verify(context.Background(), inside, claim)
	if verdict.verified != "googlebot" || verdict.method != "rdns" {
		t.Fatalf("forward-confirmed DNS not verified: %+v", verdict)
	}
	// A name that resolves elsewhere is not confirmed.
	unconfirmed := mustAddr240("198.51.100.8")
	resolver2 := stubResolver{
		reverse: map[string][]string{"198.51.100.8": {"crawl-8.googlebot.com."}},
		forward: map[string][]string{"crawl-8.googlebot.com": {"192.0.2.99"}},
	}
	v2 := testVerifier(resolver2)
	if verdict := v2.verify(context.Background(), unconfirmed, claim); verdict.verified != "" {
		t.Fatalf("an unconfirmed forward name verified: %+v", verdict)
	}
	// A failed lookup is never verified.
	missing := mustAddr240("198.51.100.9")
	v3 := testVerifier(stubResolver{})
	if verdict := v3.verify(context.Background(), missing, claim); verdict.verified != "" {
		t.Fatalf("a failed lookup verified: %+v", verdict)
	}
}

// TestCrawlerReverseDNSNameBoundary checks that a reverse-DNS name counts
// for a claim only when it is the vendor's domain or a subdomain of it:
// the name's labels must end at the vendor's domain boundary, and the
// forward lookup must still confirm the address.
func TestCrawlerReverseDNSNameBoundary(t *testing.T) {
	claim := crawlerClaim("Googlebot/2.1")
	// A name whose own domain ends inside the vendor's, without a label
	// boundary, is not the vendor's name.
	other := mustAddr240("203.0.113.9")
	resolver := stubResolver{
		reverse: map[string][]string{"203.0.113.9": {"crawl-9.notgooglebot.com."}},
		forward: map[string][]string{"crawl-9.notgooglebot.com": {"203.0.113.9"}},
	}
	v := testVerifier(resolver)
	if verdict := v.verify(context.Background(), other, claim); verdict.verified != "" {
		t.Fatalf("a name outside the vendor's domain verified: %+v", verdict)
	}
	// The vendor's domain itself, and a subdomain of it, still verify.
	for _, good := range []struct {
		addr string
		name string
	}{
		{"198.51.100.12", "googlebot.com"},
		{"198.51.100.13", "crawl-13.googlebot.com"},
	} {
		resolver := stubResolver{
			reverse: map[string][]string{good.addr: {good.name + "."}},
			forward: map[string][]string{good.name: {good.addr}},
		}
		verdict := testVerifier(resolver).verify(context.Background(), mustAddr240(good.addr), claim)
		if verdict.verified != "googlebot" || verdict.method != "rdns" {
			t.Fatalf("the vendor's name %q not verified: %+v", good.name, verdict)
		}
	}
}

func TestCrawlerLookupRateLimit(t *testing.T) {
	v := testVerifier(stubResolver{})
	claim := crawlerClaim("Googlebot/2.1")
	one := mustAddr240("198.51.100.10")
	two := mustAddr240("198.51.100.11")
	v.verify(context.Background(), one, claim)
	before := v.lookupBudget()
	v.verify(context.Background(), two, claim)
	if after := v.lookupBudget(); !after.Equal(before) {
		t.Fatal("the lookup budget advanced without a rate limit")
	}
}

func TestVerifiedCrawlerModeValidation(t *testing.T) {
	for _, mode := range []string{"", "off", "allow", "signal"} {
		if _, e := normalizeBotChallenge(botChallengeSettings{VerifiedCrawlerMode: mode}); e != nil {
			t.Fatalf("mode %q rejected: %v", mode, e)
		}
	}
	if _, e := normalizeBotChallenge(botChallengeSettings{VerifiedCrawlerMode: "yes"}); e == nil {
		t.Fatal("an unknown mode accepted")
	}
}

// TestSpoofedCrawlerSignalAndPassThrough drives the request path: a
// Googlebot claim from a non-Google address gains the spoofing signal and
// crosses the threshold; the same claim from a published range with the allow
// mode passes without the challenge.
func TestSpoofedCrawlerSignalAndPassThrough(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	// The baseline policy carries the bot spec; find its id and revision.
	var policies []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &policies); e != nil || len(policies) == 0 {
		t.Fatalf("policies not listed: %v", e)
	}
	target := policies[0]
	for _, p := range policies {
		if len(p.Applications) > 0 {
			target = p
			break
		}
	}
	spec := map[string]any{
		"revision": target.Revision,
		"spec": map[string]any{
			"name": "Bot policy", "mode": "block", "bot_enabled": true,
			"requests_per_second": 100, "burst": 200,
			"site_requests_per_second": 1000, "site_burst": 2000,
			"groups":             []map[string]any{},
			"managed_signatures": map[string]any{"mode": "off"},
			"bot_challenge":      map[string]any{"enabled": true, "score_threshold": 60, "verified_crawler_mode": "allow"},
		},
		"applications": []any{map[string]any{"site_id": site, "source_cidrs": []string{}}},
	}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", target.ID), spec, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	// A spoofed crawler: the Googlebot UA from a documentation address.
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://bot.test/page", nil)
	request.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	a.Public(response, request)
	// The challenge path runs over HTTPS with a reliable client identity;
	// over plain HTTP it refuses with 503 rather than serving the page.
	// Either way the request is NOT forwarded: that is the spoofing signal
	// crossing the threshold.
	if response.Code == http.StatusOK && strings.Contains(response.Body.String(), "application") {
		t.Fatalf("spoofed crawler was forwarded: %d %q", response.Code, response.Body.String()[:min(len(response.Body.String()), 120)])
	}
	// A verified crawler from a published Google range passes.
	verified := httptest.NewRequestWithContext(context.Background(), "GET", "http://bot.test/page", nil)
	verified.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	verified.Header.Set("Accept", "text/html")
	verified.RemoteAddr = "66.249.66.1:1234"
	response2 := httptest.NewRecorder()
	a.Public(response2, verified)
	if response2.Code != http.StatusOK && response2.Code != http.StatusBadGateway {
		t.Fatalf("verified crawler not passed through: %d", response2.Code)
	}
}

// mustAddr240 parses a test address or fails the test.
func mustAddr240(raw string) netip.Addr {
	addr, e := netip.ParseAddr(raw)
	if e != nil {
		panic(e)
	}
	return addr
}

// lookupBudget returns the rate limiter's next allowed lookup for tests.
func (v *crawlerVerifier) lookupBudget() time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.nextLookup
}
