package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

func identityPolicy(t *testing.T, header string, trusted ...string) *protectionPolicy {
	t.Helper()
	settings := defaultProtection()
	settings.TrustedProxies = trusted
	if header != "" {
		settings.ClientIPHeader = header
	}
	p, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func identityRequest(peer string, headers map[string][]string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://identity.test/", nil)
	r.RemoteAddr = peer
	for name, values := range headers {
		for _, value := range values {
			r.Header.Add(name, value)
		}
	}
	return r
}

func identityResolved(t *testing.T, p *protectionPolicy, r *http.Request) (string, bool) {
	t.Helper()
	ip, reliable := p.resolveClientIP(r)
	return ip.String(), reliable
}

// TestDefaultConfigurationTrustsNoForwardingHeaders pins the default: without
// a trusted-proxy entry no forwarding header, alternate vendor header, RFC
// 7239 Forwarded header or PROXY protocol claim changes the client address or
// the protocol, and choosing a header alone does not turn trust on.
func TestDefaultConfigurationTrustsNoForwardingHeaders(t *testing.T) {
	settings := defaultProtection()
	if len(settings.TrustedProxies) != 0 || len(settings.TrustedAddresses.ObjectIDs)+len(settings.TrustedAddresses.GroupIDs) != 0 {
		t.Fatalf("default configuration trusts proxies: %+v", settings)
	}
	p, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	request := func(r *http.Request) {
		t.Helper()
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set("X-Real-IP", "203.0.113.9")
		r.Header.Set("CF-Connecting-IP", "203.0.113.9")
		r.Header.Set("True-Client-IP", "203.0.113.9")
		r.Header.Set("Forwarded", "for=203.0.113.9;proto=https")
		r.Header.Set("X-Forwarded-Proto", "https")
		r = r.WithContext(context.WithValue(r.Context(), connectionKey{}, claimedProxyProtocolConn("203.0.113.50")))
		if ip, reliable := p.resolveClientIP(r); ip.String() != "198.51.100.5" || !reliable {
			t.Fatalf("default policy resolved %s (%v), want the transport peer", ip, reliable)
		}
		if proto := p.forwardedProto(r); proto != "http" {
			t.Fatalf("default policy used forwarded proto %q", proto)
		}
	}
	request(identityRequest("198.51.100.5:1234", nil))
	// Selecting a header without naming a trusted proxy leaves trust off.
	for _, header := range []string{"x-real-ip", "cf-connecting-ip"} {
		selected := identityPolicy(t, header)
		r := identityRequest("198.51.100.5:1234", nil)
		r.Header.Set("X-Real-IP", "203.0.113.9")
		r.Header.Set("CF-Connecting-IP", "203.0.113.9")
		if ip, _ := selected.resolveClientIP(r); ip.String() != "198.51.100.5" {
			t.Fatalf("header %s trusted without a trusted proxy: %s", header, ip)
		}
	}
}

func TestTrustedProxyForwardedForChains(t *testing.T) {
	p := identityPolicy(t, "", "10.0.0.1/32", "10.0.0.2/32")
	thirtyTwo := strings.TrimSuffix(strings.Repeat("10.0.0.2, ", 31)+"203.0.113.9", " ")
	for _, tc := range []struct {
		name, peer, header string
		want               string
		reliable           bool
	}{
		{"untrusted peer spoof ignored", "198.51.100.5:1234", "203.0.113.9", "198.51.100.5", true},
		{"single hop", "10.0.0.1:1234", "203.0.113.9", "203.0.113.9", true},
		{"multi-hop stops at first untrusted", "10.0.0.1:1234", "198.51.100.4, 203.0.113.9, 10.0.0.2", "203.0.113.9", true},
		{"appending proxy keeps forged prefix out", "10.0.0.1:1234", "198.51.100.4, 203.0.113.9", "203.0.113.9", true},
		{"all hops trusted resolves leftmost", "10.0.0.1:1234", "10.0.0.2, 10.0.0.2", "10.0.0.2", true},
		{"ipv6 value", "10.0.0.1:1234", "2001:db8::7", "2001:db8::7", true},
		{"ipv4 mapped value unmaps", "10.0.0.1:1234", "::ffff:203.0.113.9", "203.0.113.9", true},
		{"malformed element rejects whole chain", "10.0.0.1:1234", "203.0.113.9, garbage", "10.0.0.1", false},
		{"trailing comma rejects whole chain", "10.0.0.1:1234", "203.0.113.9,", "10.0.0.1", false},
		{"malformed prefix beyond the untrusted hop is not read", "10.0.0.1:1234", ",203.0.113.9", "203.0.113.9", true},
		{"port suffix rejected", "10.0.0.1:1234", "203.0.113.9:8080", "10.0.0.1", false},
		{"zone identifier rejected", "10.0.0.1:1234", "fe80::1%eth0", "10.0.0.1", false},
		{"thirty-two hops accepted", "10.0.0.1:1234", thirtyTwo, "203.0.113.9", true},
		{"thirty-three hops rejected", "10.0.0.1:1234", thirtyTwo + ", 10.0.0.2", "10.0.0.1", false},
		{"oversized single value rejected", "10.0.0.1:1234", strings.Repeat("9", 4096), "10.0.0.1", false},
		{"missing header is unreliable", "10.0.0.1:1234", "", "10.0.0.1", false},
		{"mixed Forwarded header is ignored", "10.0.0.1:1234", "203.0.113.9", "203.0.113.9", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := identityRequest(tc.peer, nil)
			if tc.header != "" {
				r.Header.Set("X-Forwarded-For", tc.header)
			}
			if tc.name == "mixed Forwarded header is ignored" {
				r.Header.Set("Forwarded", "for=192.0.2.99;proto=https")
			}
			got, reliable := identityResolved(t, p, r)
			if got != tc.want || reliable != tc.reliable {
				t.Fatalf("resolved %s (%v), want %s (%v)", got, reliable, tc.want, tc.reliable)
			}
		})
	}
	t.Run("multiple X-Forwarded-For lines appended by the proxy", func(t *testing.T) {
		r := identityRequest("10.0.0.1:1234", map[string][]string{"X-Forwarded-For": {"198.51.100.4", "203.0.113.9"}})
		if got, reliable := identityResolved(t, p, r); got != "203.0.113.9" || !reliable {
			t.Fatalf("resolved %s (%v), want appended client", got, reliable)
		}
	})
	t.Run("Forwarded alone never becomes the identity", func(t *testing.T) {
		r := identityRequest("10.0.0.1:1234", map[string][]string{"Forwarded": {"for=203.0.113.9"}})
		if got, reliable := identityResolved(t, p, r); got != "10.0.0.1" || reliable {
			t.Fatalf("resolved %s (%v), want unreliable peer", got, reliable)
		}
	})
	t.Run("ipv6 peer and trusted proxy", func(t *testing.T) {
		v6 := identityPolicy(t, "", "2001:db8::1/128")
		r := identityRequest("[2001:db8::1]:1234", map[string][]string{"X-Forwarded-For": {"2001:db8::7"}})
		if got, reliable := identityResolved(t, v6, r); got != "2001:db8::7" || !reliable {
			t.Fatalf("resolved %s (%v)", got, reliable)
		}
	})
	t.Run("ipv4-mapped peer matches IPv4 trust entry", func(t *testing.T) {
		r := identityRequest("[::ffff:10.0.0.1]:1234", map[string][]string{"X-Forwarded-For": {"203.0.113.9"}})
		if got, reliable := identityResolved(t, p, r); got != "203.0.113.9" || !reliable {
			t.Fatalf("resolved %s (%v)", got, reliable)
		}
	})
}

func TestTrustedProxySingleAddressHeaders(t *testing.T) {
	for _, header := range []string{"x-real-ip", "cf-connecting-ip"} {
		t.Run(header, func(t *testing.T) {
			name := http.CanonicalHeaderKey(header)
			p := identityPolicy(t, header, "10.0.0.1/32")
			valid := identityRequest("10.0.0.1:1234", map[string][]string{name: {"203.0.113.9"}})
			if got, reliable := identityResolved(t, p, valid); got != "203.0.113.9" || !reliable {
				t.Fatalf("trusted single header resolved %s (%v)", got, reliable)
			}
			// A populated X-Forwarded-For chain is never a fallback.
			noHeader := identityRequest("10.0.0.1:1234", map[string][]string{"X-Forwarded-For": {"203.0.113.9"}})
			if got, reliable := identityResolved(t, p, noHeader); got != "10.0.0.1" || reliable {
				t.Fatalf("fell back to another header: %s (%v)", got, reliable)
			}
			ambiguous := identityRequest("10.0.0.1:1234", map[string][]string{name: {"203.0.113.9", "198.51.100.4"}})
			if got, _ := identityResolved(t, p, ambiguous); got != "10.0.0.1" {
				t.Fatalf("ambiguous single-IP header accepted as %s", got)
			}
			listValue := identityRequest("10.0.0.1:1234", map[string][]string{name: {"203.0.113.9, 198.51.100.4"}})
			if got, _ := identityResolved(t, p, listValue); got != "10.0.0.1" {
				t.Fatalf("comma list accepted in single-IP header as %s", got)
			}
			malformed := identityRequest("10.0.0.1:1234", map[string][]string{name: {"garbage"}})
			if got, reliable := identityResolved(t, p, malformed); got != "10.0.0.1" || reliable {
				t.Fatalf("malformed single header resolved %s (%v)", got, reliable)
			}
			untrusted := identityRequest("198.51.100.5:1234", map[string][]string{name: {"203.0.113.9"}})
			if got, _ := identityResolved(t, p, untrusted); got != "198.51.100.5" {
				t.Fatalf("untrusted peer spoofed %s through %s", got, header)
			}
			ipv6 := identityRequest("10.0.0.1:1234", map[string][]string{name: {"2001:db8::7"}})
			if got, reliable := identityResolved(t, p, ipv6); got != "2001:db8::7" || !reliable {
				t.Fatalf("IPv6 value resolved %s (%v)", got, reliable)
			}
		})
	}
}

func TestProxyProtocolClaimRequiresTrustedPeer(t *testing.T) {
	withClaim := func(r *http.Request, claimed string) *http.Request {
		return r.WithContext(context.WithValue(r.Context(), connectionKey{}, claimedProxyProtocolConn(claimed)))
	}
	p := identityPolicy(t, "", "10.0.0.1/32", "10.0.0.2/32")
	for _, tc := range []struct {
		name, peer, claim, header, want string
		reliable                        bool
	}{
		{"trusted peer claim is the client", "10.0.0.1:1234", "198.51.100.7", "", "198.51.100.7", true},
		{"untrusted peer claim is ignored", "198.51.100.5:1234", "198.51.100.7", "", "198.51.100.5", true},
		{"untrusted claim hop ignores header", "10.0.0.1:1234", "203.0.113.50", "198.51.100.4", "203.0.113.50", true},
		{"trusted claim hop continues into header", "10.0.0.1:1234", "10.0.0.2", "198.51.100.4, 203.0.113.9", "203.0.113.9", true},
		{"trusted claim without header resolves the claim hop", "10.0.0.1:1234", "10.0.0.2", "", "10.0.0.2", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := identityRequest(tc.peer, nil)
			if tc.header != "" {
				r.Header.Set("X-Forwarded-For", tc.header)
			}
			r = withClaim(r, tc.claim)
			got, reliable := identityResolved(t, p, r)
			if got != tc.want || reliable != tc.reliable {
				t.Fatalf("resolved %s (%v), want %s (%v)", got, reliable, tc.want, tc.reliable)
			}
		})
	}
}

// TestAddresslessProxyProtocolHeaderStopsAtPeer pins that a trusted peer's
// PROXY protocol header that named no client address (v1 UNKNOWN, v2 LOCAL,
// v2 AF_UNSPEC) ends resolution at the transport peer, unreliable for CIDR
// exemptions, and never reads any client-address header: the TCP load balancer
// forwards HTTP bytes untouched, so a forwarding header on that connection was
// written by the client.
func TestAddresslessProxyProtocolHeaderStopsAtPeer(t *testing.T) {
	ipv4 := proxyProtocolV2IPv4Payload([4]byte{198, 51, 100, 7}, [4]byte{10, 0, 0, 1}, 51234, 8080)
	shapes := []struct{ name, wire string }{
		{"v1 UNKNOWN", "PROXY UNKNOWN\r\n"},
		{"v2 LOCAL", proxyProtocolV2Wire(0, 0x11, ipv4)},
		{"v2 AF_UNSPEC", proxyProtocolV2Wire(1, 0x00, nil)},
	}
	headers := []struct{ name, header, value string }{
		{"x-forwarded-for", "X-Forwarded-For", "203.0.113.9"},
		{"x-real-ip", "X-Real-IP", "203.0.113.9"},
		{"cf-connecting-ip", "CF-Connecting-IP", "203.0.113.9"},
	}
	for _, shape := range shapes {
		for _, header := range headers {
			t.Run(shape.name+"/"+header.name, func(t *testing.T) {
				p := identityPolicy(t, header.name, "10.0.0.1/32")
				r := identityRequest("10.0.0.1:1234", map[string][]string{header.header: {header.value}})
				r = r.WithContext(context.WithValue(r.Context(), connectionKey{}, parsedProxyProtocolTestConn(t, shape.wire)))
				got, reliable := identityResolved(t, p, r)
				if got != "10.0.0.1" || reliable {
					t.Fatalf("addressless header resolved %s (%v), want the transport peer (false)", got, reliable)
				}
			})
		}
	}
}

// TestForwardedProtoIgnoresClientHeaderOnProxyProtocolConnection pins that
// X-Forwarded-Proto counts only from a trusted HTTP proxy. On a PROXY protocol
// connection whose claim supplied the client address or named no address, the
// HTTP bytes came from the client across a TCP load balancer that cannot write
// headers, so the protocol is taken from Aegis's own TLS state. In the chained
// shape, where the claimed hop is itself a trusted proxy, the header read
// stays legitimate.
func TestForwardedProtoIgnoresClientHeaderOnProxyProtocolConnection(t *testing.T) {
	p := identityPolicy(t, "", "10.0.0.1/32", "10.0.0.2/32")
	for _, tc := range []struct {
		name, peer, header, want string
		claim                    *proxyProtocolConn
		tls                      bool
	}{
		{"claim supplies the client", "10.0.0.1:1234", "https", "http", claimedProxyProtocolConn("203.0.113.50"), false},
		{"claim supplies the client over tls", "10.0.0.1:1234", "http", "https", claimedProxyProtocolConn("203.0.113.50"), true},
		{"addressless header", "10.0.0.1:1234", "https", "http", addresslessProxyProtocolConn(), false},
		{"addressless header over tls", "10.0.0.1:1234", "http", "https", addresslessProxyProtocolConn(), true},
		{"chained trusted claim hop honours the header", "10.0.0.1:1234", "https", "https", claimedProxyProtocolConn("10.0.0.2"), false},
		{"chained trusted claim hop honours the header over tls", "10.0.0.1:1234", "http", "http", claimedProxyProtocolConn("10.0.0.2"), true},
		{"trusted peer without proxy protocol honours the header", "10.0.0.1:1234", "https", "https", nil, false},
		{"untrusted peer ignores the header", "198.51.100.5:1234", "https", "http", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := identityRequest(tc.peer, map[string][]string{"X-Forwarded-Proto": {tc.header}})
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.claim != nil {
				r = r.WithContext(context.WithValue(r.Context(), connectionKey{}, tc.claim))
			}
			if got := p.forwardedProto(r); got != tc.want {
				t.Fatalf("forwardedProto = %q, want %q", got, tc.want)
			}
		})
	}
}

func identityUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(up.Close)
	return up
}

func identityFlowApp(t *testing.T, upstreamURL string, settings ProtectionSettings, configure func(*snapshot, *protectionPolicy)) *App {
	t.Helper()
	policy, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	target, e := url.Parse(upstreamURL)
	if e != nil {
		t.Fatal(e)
	}
	s := &snapshot{version: 1,
		routes:     map[string]*route{"identity.test": {site: Site{ID: 1, Name: "Identity"}, proxy: newProxy(target, true)}},
		protection: map[int64]*protectionPolicy{1: policy},
		rules:      map[int64][]compiledRule{},
		capture:    map[int64]*capturePolicy{},
	}
	if configure != nil {
		configure(s, policy)
	}
	a := &App{access: make(chan accessEvent, 64)}
	a.active.Store(s)
	return a
}

func identityFlowRequest(t *testing.T, a *App, peer string, headers map[string]string) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://identity.test/", nil)
	r.RemoteAddr = peer
	for name, value := range headers {
		r.Header.Set(name, value)
	}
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

func TestVerifiedIdentityDrivesRateLimits(t *testing.T) {
	up := identityUpstream(t)
	settings := defaultProtection()
	settings.Mode = "block"
	settings.RequestsPerSecond = 1
	settings.Burst = 1
	settings.SiteRequestsPerSecond = 1000
	settings.SiteBurst = 2000
	settings.TrustedProxies = []string{"10.0.0.1/32"}
	a := identityFlowApp(t, up.URL, settings, nil)
	trusted := "10.0.0.1:1234"
	untrusted := "203.0.113.9:1234"
	if w, _ := identityFlowRequest(t, a, trusted, map[string]string{"X-Forwarded-For": "198.51.100.7"}); w.Code != 200 {
		t.Fatalf("first verified client rejected: %d", w.Code)
	}
	if w, event := identityFlowRequest(t, a, trusted, map[string]string{"X-Forwarded-For": "198.51.100.7"}); w.Code != 429 || !containsSignal(event.signals, "client_rate") {
		t.Fatalf("verified client budget not exhausted: %d %v", w.Code, event.signals)
	}
	if w, _ := identityFlowRequest(t, a, trusted, map[string]string{"X-Forwarded-For": "198.51.100.8"}); w.Code != 200 {
		t.Fatalf("separate verified client shared the exhausted budget: %d", w.Code)
	}
	// An untrusted peer cannot rotate spoofed identities to dodge its own bucket.
	if w, _ := identityFlowRequest(t, a, untrusted, map[string]string{"X-Forwarded-For": "198.51.100.7"}); w.Code != 200 {
		t.Fatalf("untrusted peer first request rejected: %d", w.Code)
	}
	if w, _ := identityFlowRequest(t, a, untrusted, map[string]string{"X-Forwarded-For": "198.51.100.8"}); w.Code != 429 {
		t.Fatalf("spoofed header changed the rate-limit key: %d", w.Code)
	}
}

func TestVerifiedIdentityDrivesRules(t *testing.T) {
	up := identityUpstream(t)
	settings := defaultProtection()
	settings.TrustedProxies = []string{"10.0.0.1/32"}
	rule := mustCompileRule(t, probeRule("client_ip", "", "cidr", "198.51.100.7/32"))
	rule.Expires = time.Now().Add(time.Hour)
	a := identityFlowApp(t, up.URL, settings, func(s *snapshot, _ *protectionPolicy) {
		s.rules[1] = []compiledRule{rule}
	})
	if w, _ := identityFlowRequest(t, a, "10.0.0.1:1234", map[string]string{"X-Forwarded-For": "198.51.100.7"}); w.Code != 403 {
		t.Fatalf("client_ip rule did not match the verified client: %d", w.Code)
	}
	if w, _ := identityFlowRequest(t, a, "10.0.0.1:1234", map[string]string{"X-Forwarded-For": "198.51.100.8"}); w.Code != 200 {
		t.Fatalf("client_ip rule matched the wrong verified client: %d", w.Code)
	}
	if w, _ := identityFlowRequest(t, a, "203.0.113.9:1234", map[string]string{"X-Forwarded-For": "198.51.100.7"}); w.Code != 200 {
		t.Fatalf("client_ip rule matched a spoofed header from an untrusted peer: %d", w.Code)
	}
}

func TestVerifiedIdentityDrivesGeolocationAndLogs(t *testing.T) {
	raw, e := os.ReadFile("testdata/geolocation/GeoIP2-City-Test.mmdb")
	if e != nil {
		t.Fatal(e)
	}
	db, e := maxminddb.OpenBytes(raw)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := db.Close(); e != nil {
			t.Errorf("close geolocation database: %v", e)
		}
	})
	up := identityUpstream(t)
	settings := defaultProtection()
	settings.TrustedProxies = []string{"10.0.0.1/32"}
	a := identityFlowApp(t, up.URL, settings, func(s *snapshot, _ *protectionPolicy) { s.geo = db })
	_, trustedEvent := identityFlowRequest(t, a, "10.0.0.1:1234", map[string]string{"X-Forwarded-For": "216.160.83.56"})
	trustedEvent.enrich()
	if trustedEvent.peer != "216.160.83.56" || trustedEvent.country != "US" {
		t.Fatalf("trusted client identity/location wrong: peer %q country %q", trustedEvent.peer, trustedEvent.country)
	}
	_, untrustedEvent := identityFlowRequest(t, a, "203.0.113.9:1234", map[string]string{"X-Forwarded-For": "216.160.83.56"})
	untrustedEvent.enrich()
	if untrustedEvent.peer != "203.0.113.9" || untrustedEvent.country != "" {
		t.Fatalf("spoofed client changed identity/location: peer %q country %q", untrustedEvent.peer, untrustedEvent.country)
	}
}

func TestVerifiedIdentityDrivesBotScoring(t *testing.T) {
	up := identityUpstream(t)
	settings := defaultProtection()
	settings.BotMode = "observe"
	settings.BotChallenge = botChallengeSettings{Enabled: true, Threshold: 100, ClearanceMinutes: 30, RequestsPerSecond: 1, Burst: 1}
	settings.TrustedProxies = []string{"10.0.0.1/32"}
	a := identityFlowApp(t, up.URL, settings, nil)
	probe := func(peer, forwarded string) []string {
		t.Helper()
		w, event := identityFlowRequest(t, a, peer, map[string]string{"X-Forwarded-For": forwarded, "User-Agent": "sqlmap"})
		if w.Code != 200 {
			t.Fatalf("bot observe request answered %d", w.Code)
		}
		return event.signals
	}
	if signals := probe("10.0.0.1:1234", "198.51.100.7"); containsSignal(signals, "bot_would_challenge") {
		t.Fatalf("first request scored the bot budget twice: %v", signals)
	}
	if signals := probe("10.0.0.1:1234", "198.51.100.7"); !containsSignal(signals, "bot_would_challenge") {
		t.Fatalf("verified client did not consume the bot budget: %v", signals)
	}
	if signals := probe("10.0.0.1:1234", "198.51.100.8"); containsSignal(signals, "bot_would_challenge") {
		t.Fatalf("separate verified client shared the bot budget: %v", signals)
	}
	if signals := probe("203.0.113.9:1234", "198.51.100.7"); containsSignal(signals, "bot_would_challenge") {
		t.Fatalf("spoofed header shared the verified client's bot budget: %v", signals)
	}
}

func TestVerifiedIdentityDrivesCapturedEvidence(t *testing.T) {
	up := identityUpstream(t)
	settings := defaultProtection()
	settings.TrustedProxies = []string{"10.0.0.1/32"}
	a := identityFlowApp(t, up.URL, settings, func(s *snapshot, _ *protectionPolicy) {
		capture := defaultTrafficSettings()
		capture.Enabled = true
		s.capture[1] = &capturePolicy{Settings: capture, budget: &captureBudget{}}
	})
	a.captureSlots = make(chan struct{}, 8)
	evidenceIP := func(peer, forwarded string) string {
		t.Helper()
		_, event := identityFlowRequest(t, a, peer, map[string]string{"X-Forwarded-For": forwarded})
		event.enrich()
		if event.evidence == nil {
			t.Fatal("no evidence captured")
		}
		var evidence TrafficEvidence
		if e := json.Unmarshal(event.evidence.data, &evidence); e != nil {
			t.Fatal(e)
		}
		return evidence.Facts[factKey("client_ip", "")].Values[0]
	}
	if got := evidenceIP("10.0.0.1:1234", "198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("captured evidence recorded %q, want the verified client", got)
	}
	if got := evidenceIP("203.0.113.9:1234", "198.51.100.7"); got != "203.0.113.9" {
		t.Fatalf("captured evidence trusted a spoofed header: %q", got)
	}
}

func TestVerifiedIdentityDrivesConnectionLimits(t *testing.T) {
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(up.Close)
	settings := defaultProtection()
	settings.TrustedProxies = []string{"10.0.0.1/32"}
	a := identityFlowApp(t, up.URL, settings, func(_ *snapshot, p *protectionPolicy) {
		p.connectionLimits = &connectionLimitSettings{Enabled: true, MaxConcurrent: 4, MaxPerClient: 1, MaxDurationSeconds: 60, IdleTimeoutSeconds: 30}
		p.connectionMode = "block"
	})
	first := make(chan int, 1)
	go func() {
		w, _ := identityFlowRequest(t, a, "10.0.0.1:1234", map[string]string{"X-Forwarded-For": "198.51.100.7"})
		first <- w.Code
	}()
	<-entered
	w, event := identityFlowRequest(t, a, "10.0.0.1:1234", map[string]string{"X-Forwarded-For": "198.51.100.7"})
	if w.Code != 429 || !containsSignal(event.signals, "connection_limit_exceeded") {
		t.Fatalf("same verified client exceeded its limit: %d %v", w.Code, event.signals)
	}
	third := make(chan int, 1)
	go func() {
		w, _ := identityFlowRequest(t, a, "10.0.0.1:1234", map[string]string{"X-Forwarded-For": "198.51.100.8"})
		third <- w.Code
	}()
	<-entered
	close(release)
	if code := <-first; code != 200 {
		t.Fatalf("first verified client answered %d", code)
	}
	if code := <-third; code != 200 {
		t.Fatalf("separate verified client shared the connection limit: %d", code)
	}
}

// TestApplicationAuthLogUsesVerifiedClientAddress pins the application access
// gate's access rows to the identity the request path resolved, while a
// request without a resolved identity (no site policy) keeps its peer.
func TestApplicationAuthLogUsesVerifiedClientAddress(t *testing.T) {
	a := &App{access: make(chan accessEvent, 4)}
	base := httptest.NewRequestWithContext(context.Background(), "POST", "http://identity.test/aegis-auth/login", nil)
	base.RemoteAddr = "10.0.0.1:1234"
	verified := base.WithContext(context.WithValue(base.Context(), applicationClientIPKey{}, "198.51.100.7"))
	a.logApplicationAuthRequest(verified, Site{ID: 1, Name: "Identity"}, time.Now(), http.StatusUnauthorized, "request-1")
	if event := <-a.access; event.peer != "198.51.100.7" || event.responseSource != "application_auth" {
		t.Fatalf("application auth row used %q, want the verified client", event.peer)
	}
	a.logApplicationAuthRequest(base, Site{ID: 1, Name: "Identity"}, time.Now(), http.StatusUnauthorized, "request-2")
	if event := <-a.access; event.peer != "10.0.0.1" {
		t.Fatalf("application auth row without a resolved identity used %q, want the peer", event.peer)
	}
	// The helper's own contract: a context identity always wins over the peer.
	if got := verifiedClientIP(verified); got != "198.51.100.7" {
		t.Fatalf("verifiedClientIP returned %q", got)
	}
	if got := verifiedClientIP(base); got != "10.0.0.1" {
		t.Fatalf("verifiedClientIP fallback returned %q", got)
	}
}
