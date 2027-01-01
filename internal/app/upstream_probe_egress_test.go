package app

import (
	"context"
	"net/netip"
	"testing"
)

// The upstream probe is a diagnostic for configured upstreams, which are
// routinely private backends. It must never honor HTTP(S)_PROXY, and it must
// refuse destinations no legitimate upstream uses: link-local addresses
// (including cloud metadata endpoints), multicast and unspecified addresses —
// as URL literals and after DNS resolution.
func TestUpstreamProbeRefusesLinkLocalMetadata(t *testing.T) {
	for _, target := range []string{"http://169.254.169.254/", "http://[fe80::1]/"} {
		result := probeUpstream(context.Background(), target, upstreamTLSSettings{}, "")
		if result.Reachable || result.Stage != "refused" {
			t.Fatalf("probe of %s not refused: %+v", target, result)
		}
	}
}

// The probe transport must be free of the environment proxy hook entirely:
// net/http caches HTTP(S)_PROXY at first use per process, so the only reliable
// assertion is on the constructed transport itself.
func TestUpstreamProbeTransportHasNoProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	transport := upstreamProbeTransport(nil)
	defer transport.CloseIdleConnections()
	if transport.Proxy != nil {
		t.Fatal("upstream probe transport honors environment proxies")
	}
}

// A translating NAT64 gateway reaches refused IPv4 destinations through
// their embedded forms; the probe must refuse them, while NAT64 forms of
// legitimate upstreams and IPv6 loopback stay reachable.
func TestUpstreamProbeRefusesNAT64Metadata(t *testing.T) {
	for _, raw := range []string{"64:ff9b::a9fe:a9fe", "64:ff9b:1::a9fe:a9fe", "64:ff9b::f000:0"} {
		if !probeAddressRefused(netip.MustParseAddr(raw)) {
			t.Fatalf("NAT64 form not refused: %s", raw)
		}
	}
	if probeAddressRefused(netip.MustParseAddr("64:ff9b::808:808")) {
		t.Fatal("NAT64 form of a public upstream refused")
	}
	if probeAddressRefused(netip.MustParseAddr("::1")) {
		t.Fatal("IPv6 loopback refused like a NAT64 address")
	}
	result := probeUpstream(context.Background(), "http://[64:ff9b::a9fe:a9fe]/", upstreamTLSSettings{}, "")
	if result.Reachable || result.Stage != "refused" {
		t.Fatalf("NAT64 metadata probe not refused: %+v", result)
	}
}

// RFC 6052 places the embedded IPv4 address at bits 48-63 and 72-87 for the
// local-use 64:ff9b:1::/48 prefix — around the mandatory-zero u octet at byte
// 8, with a zero suffix — not in the final 32 bits like the well-known /96.
// Reading the final 32 bits for both prefixes gets both directions wrong:
// canonical /48 forms of public upstreams look like 0.0.0.0 and are refused,
// while suffix-padded /48 forms of metadata endpoints can smuggle a public
// reading in the suffix.
func TestUpstreamProbeNAT64Prefix48Positions(t *testing.T) {
	// Canonical /48 form of 8.8.8.8: bits 48-63 carry 0x0808, byte 8 is the
	// zero u octet, bits 72-87 carry 0x0808, and the suffix is zero.
	canonical := netip.MustParseAddr("64:ff9b:1:808:8:800::")
	if probeAddressRefused(canonical) {
		t.Fatal("canonical /48 form of a public upstream refused")
	}
	if embedded, ok := nat64Embedded(canonical); !ok || embedded.String() != "8.8.8.8" {
		t.Fatalf("canonical /48 form did not unwrap to 8.8.8.8: %v %v", embedded, ok)
	}
	// A suffix-padded /48 form of the metadata endpoint: the embedded
	// address sits at the RFC 6052 positions while junk fills the bytes a
	// final-32-bits reading mistakes for a public upstream.
	if !probeAddressRefused(netip.MustParseAddr("64:ff9b:1:a9fe:a9:fe00:808:808")) {
		t.Fatal("suffix-padded /48 form of the metadata endpoint not refused")
	}
	// Canonical /48 form of the metadata endpoint stays refused.
	if !probeAddressRefused(netip.MustParseAddr("64:ff9b:1:a9fe:a9:fe00::")) {
		t.Fatal("canonical /48 form of the metadata endpoint not refused")
	}
	// A nonzero u octet is non-canonical and must not smuggle a public read.
	if !probeAddressRefused(netip.MustParseAddr("64:ff9b:1:808:108:800::")) {
		t.Fatal("nonzero u octet not refused")
	}
	// A marker-shaped suffix inside the /48 is still a non-canonical NAT64
	// form: the NAT64 ranges keep their own reading and its refusal.
	if !probeAddressRefused(netip.MustParseAddr("64:ff9b:1::5efe:808:808")) {
		t.Fatal("marker-shaped non-canonical /48 form not refused")
	}
	// The well-known /96 behavior is unchanged.
	if embedded, ok := nat64Embedded(netip.MustParseAddr("64:ff9b::808:808")); !ok || embedded.String() != "8.8.8.8" {
		t.Fatalf("/96 form did not unwrap to 8.8.8.8: %v %v", embedded, ok)
	}
	if !probeAddressRefused(netip.MustParseAddr("64:ff9b::a9fe:a9fe")) {
		t.Fatal("/96 metadata form not refused")
	}
}

// Every wrapped spelling the shared unwrap covers is judged by every IPv4
// address it embeds: wrapped forms of refused destinations are refused, while
// wrapped forms of legitimate upstreams and the IPv6 loopback stay reachable.
func TestUpstreamProbeRefusesWrappedTranslationSpellings(t *testing.T) {
	for _, raw := range []string{
		"2002:a9fe:a9fe::",              // 6to4 form of the metadata endpoint
		"2002:a9fe:a9fe::1",             // 6to4 host suffix
		"2001::5601:5601",               // Teredo form of the metadata endpoint
		"::a9fe:a9fe",                   // IPv4-compatible form of the metadata endpoint
		"::5efe:a9fe:a9fe",              // wrapped metadata endpoint, marker under a zero prefix
		"::0200:5efe:a9fe:a9fe",         // marker spelling, identifier bits set
		"::0300:5efe:a9fe:a9fe",         // marker spelling, identifier bits set
		"2001:db8::5efe:a9fe:a9fe",      // marker under a global prefix
		"2001:db8::0100:5efe:a9fe:a9fe", // marker under a global prefix, identifier bit set
		"fd00::5efe:a9fe:a9fe",          // marker under a unique-local prefix
		"::ffff:0:a9fe:a9fe",            // translated form of the metadata endpoint
		"2002:808:808::5efe:a9fe:a9fe",  // marker reading of the metadata endpoint under a 6to4 prefix
		"2002:a9fe:a9fe::5efe:808:808",  // 6to4 reading of the metadata endpoint beside an allowed marker reading
		"2001::5efe:5601:5601",          // Teredo reading of the metadata endpoint beside an allowed marker reading
		"2001:0:0:0:0:5efe:5601:5601",   // Teredo form of the metadata endpoint with a marker suffix
	} {
		if !probeAddressRefused(netip.MustParseAddr(raw)) {
			t.Fatalf("wrapped form not refused: %s", raw)
		}
	}
	for _, raw := range []string{
		"2002:808:808::",              // 6to4 form of a public upstream
		"2002:c0a8:101::",             // 6to4 form of a private upstream
		"2001::f7f7:f7f7",             // Teredo form of a public upstream
		"::808:808",                   // IPv4-compatible form of a public upstream
		"::1",                         // IPv6 loopback keeps its own verdict
		"::5efe:808:808",              // public upstream, marker spelling
		"::0200:5efe:808:808",         // public upstream, marker spelling, identifier bits set
		"fd00::5efe:a00:1",            // private upstream, marker spelling
		"::ffff:0:808:808",            // public upstream, translated spelling
		"2002:808:808::5efe:c0a8:101", // 6to4 and marker readings both allowed
		"2002:808:808::5efe:808:808",  // public upstream, 6to4 spelling with a marker suffix
		"2001:0:0:0:0:5efe:9600:1",    // public upstream, Teredo spelling with a marker suffix
	} {
		if probeAddressRefused(netip.MustParseAddr(raw)) {
			t.Fatalf("wrapped form of a legitimate upstream refused: %s", raw)
		}
	}
	result := probeUpstream(context.Background(), "http://[2002:a9fe:a9fe::]/", upstreamTLSSettings{}, "")
	if result.Reachable || result.Stage != "refused" {
		t.Fatalf("wrapped metadata probe not refused: %+v", result)
	}
	result = probeUpstream(context.Background(), "http://[::a9fe:a9fe]/", upstreamTLSSettings{}, "")
	if result.Reachable || result.Stage != "refused" {
		t.Fatalf("wrapped metadata probe not refused: %+v", result)
	}
	result = probeUpstream(context.Background(), "http://[::5efe:a9fe:a9fe]/", upstreamTLSSettings{}, "")
	if result.Reachable || result.Stage != "refused" {
		t.Fatalf("wrapped metadata probe not refused: %+v", result)
	}
	result = probeUpstream(context.Background(), "http://[::0200:5efe:a9fe:a9fe]/", upstreamTLSSettings{}, "")
	if result.Reachable || result.Stage != "refused" {
		t.Fatalf("wrapped metadata probe not refused: %+v", result)
	}
	result = probeUpstream(context.Background(), "http://[::ffff:0:a9fe:a9fe]/", upstreamTLSSettings{}, "")
	if result.Reachable || result.Stage != "refused" {
		t.Fatalf("wrapped metadata probe not refused: %+v", result)
	}
}

// An unresolvable hostname must be diagnosed at the DNS stage, not reported
// as a connection failure.
func TestUpstreamProbeReportsDNSStage(t *testing.T) {
	result := probeUpstream(context.Background(), "http://aegis-probe-nonexistent.invalid./", upstreamTLSSettings{}, "")
	if result.Reachable || result.Stage != "dns" {
		t.Fatalf("unresolvable host not reported at the dns stage: %+v", result)
	}
}
