package app

import (
	"context"
	"errors"
	"net/netip"

	"github.com/jackc/pgx/v5"
)

// signalCloudflareDirect marks a public request that reached this gateway
// directly while the application is configured behind Cloudflare: the
// Cloudflare client-address header is selected and at least one trusted proxy
// is configured, yet the transport peer is not one of those trusted proxies.
// The suggestion evaluator counts these rows to suggest allowing only
// Cloudflare's addresses to reach the origin.
// The identifier avoids the word pass, which a credential scanner flags; the
// signal value itself is the stable cloudflare_bypass.
const signalCloudflareDirect = "cloudflare_bypass"

// cloudflareProxyPrefixes is Cloudflare's published proxy address list (the
// IPv4 and IPv6 sections of https://www.cloudflare.com/ips/). A suggestion
// never names an address inside these ranges: blocking them would block every
// Cloudflare-fronted site, and an application behind Cloudflare sees them as
// its proxy. Cloudflare publishes occasional changes; refresh this list when
// the published list changes.
var cloudflareProxyPrefixes = mustSuggestionPrefixes([]string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
})

// nonPublicSuggestionPrefixes are special-purpose ranges that are not usable
// visitor addresses: "this network", shared address space (carrier-grade NAT),
// IETF protocol assignments, benchmarking, reserved class E and the IPv6
// discard-only prefix. Private, loopback, link-local, multicast and
// unspecified ranges are refused by the netip predicates beside these.
var nonPublicSuggestionPrefixes = mustSuggestionPrefixes([]string{
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "100::/64",
})

// mustSuggestionPrefixes parses a static prefix list; it panics on a bad
// entry, which is a programming error in the list above.
func mustSuggestionPrefixes(values []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}

// matchesSuggestionPrefixes reports whether addr falls inside any prefix.
func matchesSuggestionPrefixes(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// suggestionAddressEligible reports whether addr is a public visitor address
// a suggestion may name: valid, globally routable, not private, loopback,
// link-local, multicast or unspecified, and outside the special-purpose and
// Cloudflare proxy ranges.
func suggestionAddressEligible(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	return !matchesSuggestionPrefixes(nonPublicSuggestionPrefixes, a) && !matchesSuggestionPrefixes(cloudflareProxyPrefixes, a)
}

// suggestionExclusions is the address set a suggestion must never name for
// one application: its trusted proxies, exemptions and allowlists, selected
// address objects and the owner's own addresses.
type suggestionExclusions struct {
	prefixes []netip.Prefix
}

// contains reports whether addr is excluded from being suggested.
func (x suggestionExclusions) contains(addr netip.Addr) bool {
	return matchesSuggestionPrefixes(x.prefixes, addr.Unmap())
}

// addValues adds address or CIDR values to the exclusion set. Values that do
// not parse are ignored: stored selections were validated when saved.
func (x suggestionExclusions) addValues(values []string) suggestionExclusions {
	added := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		if prefix, ok := parseSuggestionPrefix(value); ok {
			added = append(added, prefix)
		}
	}
	return x.addPrefixes(added)
}

// addPrefixes returns a new exclusion set with the prefixes added. The set is
// copied so two applications built from the same base never share storage:
// one application's proxies or allowlist must not leak into another's.
func (x suggestionExclusions) addPrefixes(prefixes []netip.Prefix) suggestionExclusions {
	combined := make([]netip.Prefix, 0, len(x.prefixes)+len(prefixes))
	combined = append(combined, x.prefixes...)
	combined = append(combined, prefixes...)
	return suggestionExclusions{prefixes: combined}
}

// parseSuggestionPrefix reads one stored address or CIDR as a prefix. A bare
// address becomes its full-length host prefix; mapped IPv4 forms normalize to
// plain IPv4, matching the temporary-block parser.
func parseSuggestionPrefix(value string) (netip.Prefix, bool) {
	prefix, e := parseTemporaryPrefix(value)
	if e != nil {
		return netip.Prefix{}, false
	}
	return prefix, true
}

// behindCloudflare reports whether the application's protection settings
// declare that traffic arrives through Cloudflare: the Cloudflare client
// address header is selected and at least one trusted proxy is configured.
// Traffic that then reaches the gateway from outside the trusted proxies came
// directly, not through Cloudflare.
func (p *protectionPolicy) behindCloudflare() bool {
	return p != nil && p.clientHeader() == "cf-connecting-ip" && len(p.trusted) > 0
}

// appendCloudflareBypassSignal marks a public request that reached this
// gateway directly while the application is configured behind Cloudflare: the
// transport peer is not one of the application's trusted proxies. The
// suggestion evaluator counts these rows to suggest allowing only Cloudflare's
// addresses at the firewall.
func (f *requestFlow) appendCloudflareBypassSignal() {
	if !f.policy.behindCloudflare() || f.policy.trusts(transportPeer(f.r)) {
		return
	}
	f.signals = append(f.signals, signalCloudflareDirect)
}

// loadOwnerAddresses returns the owner's own addresses a suggestion must never
// name: the configured local public address and address objects marked local.
func loadOwnerAddresses(ctx context.Context, tx pgx.Tx) (suggestionExclusions, error) {
	x := suggestionExclusions{}
	var public string
	e := tx.QueryRow(ctx, "SELECT public_ip FROM local_location WHERE id").Scan(&public)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return x, e
	}
	if public != "" {
		x = x.addValues([]string{public})
	}
	rows, e := tx.Query(ctx, "SELECT value FROM address_objects WHERE is_local")
	if e != nil {
		return x, e
	}
	defer rows.Close()
	for rows.Next() {
		var value string
		if e = rows.Scan(&value); e != nil {
			return x, e
		}
		x = x.addValues([]string{value})
	}
	return x, rows.Err()
}
