package app

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// earlyIdentityFixture builds the routed test replica and, when trusted is not
// empty, gives the one routed application a protection policy trusting those
// proxy CIDRs. No location database is needed.
func earlyIdentityFixture(t *testing.T, trusted ...string) *App {
	t.Helper()
	a := earlyFixture(t, nil, "", 64)
	if len(trusted) > 0 {
		a.active.Load().protection[1] = identityPolicy(t, "", trusted...)
	}
	return a
}

// earlyIdentityRequest builds one early-row request of the given kind, with
// the transport peer and any headers the case supplies.
func earlyIdentityRequest(kind, remote string, headers map[string][]string) *http.Request {
	var r *http.Request
	switch kind {
	case "unknown_hostname":
		r = httptest.NewRequestWithContext(context.Background(), "GET", "http://unknown.test/", nil)
	case "sni_host_mismatch":
		r = httptest.NewRequestWithContext(context.Background(), "GET", "https://known.test/", nil)
		r.TLS = &tls.ConnectionState{ServerName: "other.test"}
	case "acme":
		r = httptest.NewRequestWithContext(context.Background(), "POST", "http://known.test/.well-known/acme-challenge/token", nil)
	}
	r.RemoteAddr = remote
	for name, values := range headers {
		for _, value := range values {
			r.Header.Add(name, value)
		}
	}
	return r
}

// earlyIdentityRow serves one request through the public handler and returns
// the status and access row it produced.
func earlyIdentityRow(t *testing.T, a *App, r *http.Request) (int, accessEvent) {
	t.Helper()
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return w.Code, event
	case <-time.After(2 * time.Second):
		t.Fatal("missing early access event")
		return 0, accessEvent{}
	}
}

// TestEarlyAccessClientAddressBehindTrustedProxy pins the client address on
// early rows: a routed host (ACME challenge, SNI/Host mismatch) resolves
// through the application's trusted-proxy policy, while an unknown hostname
// has no policy and keeps the transport peer. Untrusted peers, spoofed headers
// and a configuration trusting no proxy always record the peer.
func TestEarlyAccessClientAddressBehindTrustedProxy(t *testing.T) {
	spoofed := map[string][]string{"X-Forwarded-For": {"203.0.113.9"}}
	chained := map[string][]string{"X-Forwarded-For": {"198.51.100.4, 203.0.113.9"}}
	malformed := map[string][]string{"X-Forwarded-For": {"203.0.113.9, garbage"}}
	cases := []struct {
		name    string
		trusted []string
		kind    string
		remote  string
		headers map[string][]string
		want    string
	}{
		{"acme behind trusted proxy", []string{"10.0.0.1/32"}, "acme", "10.0.0.1:1234", spoofed, "203.0.113.9"},
		{"sni mismatch behind trusted proxy", []string{"10.0.0.1/32"}, "sni_host_mismatch", "10.0.0.1:1234", spoofed, "203.0.113.9"},
		{"unknown hostname behind trusted proxy", []string{"10.0.0.1/32"}, "unknown_hostname", "10.0.0.1:1234", spoofed, "10.0.0.1"},
		{"acme chained header stops at untrusted hop", []string{"10.0.0.1/32"}, "acme", "10.0.0.1:1234", chained, "203.0.113.9"},
		{"acme missing header falls back to peer", []string{"10.0.0.1/32"}, "acme", "10.0.0.1:1234", nil, "10.0.0.1"},
		{"acme malformed header falls back to peer", []string{"10.0.0.1/32"}, "acme", "10.0.0.1:1234", malformed, "10.0.0.1"},
		{"acme spoofed from untrusted peer", []string{"10.0.0.1/32"}, "acme", "198.51.100.5:1234", spoofed, "198.51.100.5"},
		{"sni mismatch spoofed from untrusted peer", []string{"10.0.0.1/32"}, "sni_host_mismatch", "198.51.100.5:1234", spoofed, "198.51.100.5"},
		{"unknown hostname spoofed from untrusted peer", []string{"10.0.0.1/32"}, "unknown_hostname", "198.51.100.5:1234", spoofed, "198.51.100.5"},
		{"acme with no trusted proxy configured", nil, "acme", "10.0.0.1:1234", spoofed, "10.0.0.1"},
		{"sni mismatch with no trusted proxy configured", nil, "sni_host_mismatch", "10.0.0.1:1234", spoofed, "10.0.0.1"},
		{"unknown hostname with no trusted proxy configured", nil, "unknown_hostname", "10.0.0.1:1234", spoofed, "10.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := earlyIdentityFixture(t, tc.trusted...)
			status, event := earlyIdentityRow(t, a, earlyIdentityRequest(tc.kind, tc.remote, tc.headers))
			if status == 0 || event.site != 0 {
				t.Fatalf("unexpected early row: status=%d site=%d", status, event.site)
			}
			if event.peer != tc.want || event.clientIP != netip.MustParseAddr(tc.want) {
				t.Fatalf("client address = %q/%v, want %s", event.peer, event.clientIP, tc.want)
			}
		})
	}
}

// TestEarlyAccessClientAddressFromProxyProtocolClaim pins the PROXY protocol
// claim on early rows: honoured only when the host names a configured
// application whose policy trusts the transport peer.
func TestEarlyAccessClientAddressFromProxyProtocolClaim(t *testing.T) {
	claim := claimedProxyProtocolConn("203.0.113.50")
	for _, tc := range []struct {
		name, kind, remote, want string
		trusted                  []string
	}{
		{"acme trusted claim", "acme", "10.0.0.1:1234", "203.0.113.50", []string{"10.0.0.1/32"}},
		{"sni mismatch trusted claim", "sni_host_mismatch", "10.0.0.1:1234", "203.0.113.50", []string{"10.0.0.1/32"}},
		{"unknown hostname ignores claim", "unknown_hostname", "10.0.0.1:1234", "10.0.0.1", []string{"10.0.0.1/32"}},
		{"untrusted peer claim ignored", "acme", "198.51.100.5:1234", "198.51.100.5", []string{"10.0.0.1/32"}},
		{"no trusted proxy claim ignored", "acme", "10.0.0.1:1234", "10.0.0.1", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := earlyIdentityFixture(t, tc.trusted...)
			r := earlyIdentityRequest(tc.kind, tc.remote, nil)
			r = r.WithContext(context.WithValue(r.Context(), connectionKey{}, claim))
			_, event := earlyIdentityRow(t, a, r)
			if event.peer != tc.want || event.clientIP != netip.MustParseAddr(tc.want) {
				t.Fatalf("client address = %q/%v, want %s", event.peer, event.clientIP, tc.want)
			}
		})
	}
}

// TestEarlyAccessClientAddressWithoutConfiguration pins that with no loaded
// configuration there is no policy to consult, so a spoofed header from a
// proxy-looking peer is never read.
func TestEarlyAccessClientAddressWithoutConfiguration(t *testing.T) {
	a := &App{access: make(chan accessEvent, 32), replicaID: "no-config"}
	for _, kind := range []string{"unknown_hostname", "acme"} {
		r := earlyIdentityRequest(kind, "10.0.0.1:1234", map[string][]string{"X-Forwarded-For": {"203.0.113.9"}})
		_, event := earlyIdentityRow(t, a, r)
		if event.peer != "10.0.0.1" || event.clientIP != netip.MustParseAddr("10.0.0.1") {
			t.Fatalf("%s: client address = %q/%v, want the transport peer", kind, event.peer, event.clientIP)
		}
	}
}
