package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// scriptedConn is a net.Conn whose reads come from a fixed byte string and
// whose deadline calls are recorded, enough to drive the PROXY protocol parse
// without a socket.
type scriptedConn struct {
	net.Conn
	reader   *bytes.Reader
	deadline time.Time
}

func (c *scriptedConn) Read(p []byte) (int, error)        { return c.reader.Read(p) }
func (c *scriptedConn) SetReadDeadline(t time.Time) error { c.deadline = t; return nil }

func newProxyProtocolTestConn(wire string) *proxyProtocolConn {
	base := &scriptedConn{reader: bytes.NewReader([]byte(wire))}
	return &proxyProtocolConn{Conn: base, reader: bufio.NewReaderSize(base, proxyProtocolBufferSize)}
}

// parsedProxyProtocolTestConn parses the wire-shaped header on a scripted
// connection, consuming it, so the connection reports what the header said.
func parsedProxyProtocolTestConn(t *testing.T, wire string) *proxyProtocolConn {
	t.Helper()
	conn := newProxyProtocolTestConn(wire + "GET / HTTP/1.1\r\n")
	if _, e := io.ReadFull(conn, make([]byte, 1)); e != nil {
		t.Fatalf("parse PROXY protocol header: %v", e)
	}
	return conn
}

// claimedProxyProtocolConn is a connection whose header named a client
// address.
func claimedProxyProtocolConn(addr string) *proxyProtocolConn {
	return &proxyProtocolConn{parsed: true, claimed: netip.MustParseAddr(addr)}
}

// addresslessProxyProtocolConn is a connection whose header parsed cleanly
// but named no client address (v1 UNKNOWN, v2 LOCAL, v2 AF_UNSPEC).
func addresslessProxyProtocolConn() *proxyProtocolConn {
	return &proxyProtocolConn{parsed: true}
}

func proxyProtocolV2WireLength(command, family byte, length uint16, payload []byte) string {
	out := append([]byte{}, proxyProtocolV2Signature...)
	out = append(out, 0x20|command, family, byte(length>>8), byte(length))
	return string(append(out, payload...))
}

func proxyProtocolV2Wire(command, family byte, payload []byte) string {
	return proxyProtocolV2WireLength(command, family, uint16(len(payload)), payload)
}

func proxyProtocolV2IPv4Payload(src, dst [4]byte, sport, dport uint16) []byte {
	payload := append([]byte{}, src[:]...)
	payload = append(payload, dst[:]...)
	payload = append(payload, byte(sport>>8), byte(sport), byte(dport>>8), byte(dport))
	return append(payload, 0x04, 0x00, 0x02, 0xAA, 0xBB) // one bounded TLV
}

func proxyProtocolV2IPv6Payload(src, dst string, sport, dport uint16) []byte {
	src16, dst16 := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	payload := append([]byte{}, src16[:]...)
	payload = append(payload, dst16[:]...)
	return append(payload, byte(sport>>8), byte(sport), byte(dport>>8), byte(dport))
}

func TestProxyProtocolV1Header(t *testing.T) {
	for _, tc := range []struct {
		name, wire, claimed, rest string
	}{
		{"tcp4", "PROXY TCP4 198.51.100.7 10.0.0.1 51234 8080\r\nGET / HTTP/1.1\r\n", "198.51.100.7", "GET / HTTP/1.1\r\n"},
		{"tcp6", "PROXY TCP6 2001:db8::7 2001:db8::1 4444 443\r\nrest", "2001:db8::7", "rest"},
		{"tcp6 mapped source unmaps to IPv4", "PROXY TCP6 ::ffff:198.51.100.7 ::ffff:10.0.0.1 1 2\r\nrest", "198.51.100.7", "rest"},
		{"unknown claims nothing", "PROXY UNKNOWN\r\nrest", "", "rest"},
		{"unknown with family fields claims nothing", "PROXY UNKNOWN ffff::1 ffff::2 1 2\r\nrest", "", "rest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newProxyProtocolTestConn(tc.wire)
			if claim := conn.ProxyProtocolClaim(); claim.parsed || claim.addr.IsValid() {
				t.Fatal("claim visible before the header was parsed")
			}
			data, e := io.ReadAll(conn)
			if e != nil {
				t.Fatal(e)
			}
			if string(data) != tc.rest {
				t.Fatalf("replayed %q, want %q", data, tc.rest)
			}
			claim := conn.ProxyProtocolClaim()
			if !claim.parsed {
				t.Fatal("a valid header did not report a parsed header")
			}
			if tc.claimed == "" {
				if claim.addr.IsValid() {
					t.Fatalf("claimed %v, want none", claim.addr)
				}
			} else if claim.addr.String() != tc.claimed {
				t.Fatalf("claimed %v, want %s", claim.addr, tc.claimed)
			}
		})
	}
}

func TestProxyProtocolV1RejectsMalformedHeaders(t *testing.T) {
	overlong := "PROXY TCP4 198.51.100.7 10.0.0.1 1234 5678" + strings.Repeat(" ", 100) + "\r\n"
	for _, tc := range []struct{ name, wire string }{
		{"bare line feed", "PROXY TCP4 198.51.100.7 10.0.0.1 1234 5678\nrest"},
		{"family mismatch", "PROXY TCP4 2001:db8::7 10.0.0.1 1234 5678\r\nrest"},
		{"bad port", "PROXY TCP4 198.51.100.7 10.0.0.1 99999 443\r\nrest"},
		{"missing field", "PROXY TCP4 198.51.100.7 10.0.0.1 443\r\nrest"},
		{"unknown family", "PROXY UDP4 198.51.100.7 10.0.0.1 443 443\r\nrest"},
		{"over 107 bytes", overlong},
		{"missing prefix", "GET / HTTP/1.1\r\nHost: proxy.test\r\n\r\n"},
		{"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newProxyProtocolTestConn(tc.wire)
			if _, e := io.ReadAll(conn); !errors.Is(e, errProxyProtocol) {
				t.Fatalf("got error %v, want %v", e, errProxyProtocol)
			}
			if claim := conn.ProxyProtocolClaim(); claim.parsed || claim.addr.IsValid() {
				t.Fatalf("malformed header claimed %v", claim)
			}
		})
	}
}

func TestProxyProtocolV2Header(t *testing.T) {
	ipv4 := proxyProtocolV2IPv4Payload([4]byte{198, 51, 100, 7}, [4]byte{10, 0, 0, 1}, 4321, 8080)
	for _, tc := range []struct {
		name, wire, claimed, rest string
	}{
		{"tcp4 with tlv", proxyProtocolV2Wire(1, 0x11, ipv4) + "GET / HTTP/1.1\r\n", "198.51.100.7", "GET / HTTP/1.1\r\n"},
		{"tcp6", proxyProtocolV2Wire(1, 0x21, proxyProtocolV2IPv6Payload("2001:db8::7", "2001:db8::1", 4444, 443)) + "rest", "2001:db8::7", "rest"},
		{"tcp6 mapped source unmaps to IPv4", proxyProtocolV2Wire(1, 0x21, proxyProtocolV2IPv6Payload("::ffff:198.51.100.7", "::ffff:10.0.0.1", 1, 2)) + "rest", "198.51.100.7", "rest"},
		{"local command claims nothing", proxyProtocolV2Wire(0, 0x11, ipv4) + "rest", "", "rest"},
		{"unspecified family claims nothing", proxyProtocolV2Wire(1, 0x00, nil) + "rest", "", "rest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newProxyProtocolTestConn(tc.wire)
			data, e := io.ReadAll(conn)
			if e != nil {
				t.Fatal(e)
			}
			if string(data) != tc.rest {
				t.Fatalf("replayed %q, want %q", data, tc.rest)
			}
			claim := conn.ProxyProtocolClaim()
			if !claim.parsed {
				t.Fatal("a valid header did not report a parsed header")
			}
			if tc.claimed == "" {
				if claim.addr.IsValid() {
					t.Fatalf("claimed %v, want none", claim.addr)
				}
			} else if claim.addr.String() != tc.claimed {
				t.Fatalf("claimed %v, want %s", claim.addr, tc.claimed)
			}
		})
	}
}

func TestProxyProtocolV2RejectsMalformedHeaders(t *testing.T) {
	ipv4 := proxyProtocolV2IPv4Payload([4]byte{198, 51, 100, 7}, [4]byte{10, 0, 0, 1}, 4321, 8080)
	overBound := append([]byte{}, proxyProtocolV2Signature...)
	length := proxyProtocolV2MaxPayload + 1
	overBound = append(overBound, 0x21, 0x11, byte(length>>8), byte(length))
	for _, tc := range []struct{ name, wire string }{
		{"truncated address block", proxyProtocolV2Wire(1, 0x11, ipv4[:8]) + "rest"},
		{"truncated tlv after address block", proxyProtocolV2WireLength(1, 0x11, 20, ipv4)},
		{"payload over bound", string(overBound)},
		{"datagram transport", proxyProtocolV2Wire(1, 0x12, ipv4)},
		{"unix family", proxyProtocolV2Wire(1, 0x31, ipv4)},
		{"unsupported version", string(append(append(append([]byte{}, proxyProtocolV2Signature...), 0x11, 0x11, 0, 0), ipv4...))},
		{"unsupported command", proxyProtocolV2Wire(2, 0x11, ipv4)},
		{"truncated header", string(proxyProtocolV2Signature)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newProxyProtocolTestConn(tc.wire)
			if _, e := io.ReadAll(conn); !errors.Is(e, errProxyProtocol) {
				t.Fatalf("got error %v, want %v", e, errProxyProtocol)
			}
			if claim := conn.ProxyProtocolClaim(); claim.parsed || claim.addr.IsValid() {
				t.Fatalf("malformed header claimed %v", claim)
			}
		})
	}
}

// TestProxyProtocolParserLeavesServerDeadline pins that header parsing never
// sets or clears a read deadline: the HTTP server's TLS handshake and header
// read timeouts must stay in force across the parse.
func TestProxyProtocolParserLeavesServerDeadline(t *testing.T) {
	base := &scriptedConn{reader: bytes.NewReader([]byte("PROXY TCP4 198.51.100.7 10.0.0.1 51234 8080\r\nGET / HTTP/1.1\r\n"))}
	deadline := time.Now().Add(10 * time.Second)
	if e := base.SetReadDeadline(deadline); e != nil {
		t.Fatal(e)
	}
	conn := &proxyProtocolConn{Conn: base, reader: bufio.NewReaderSize(base, proxyProtocolBufferSize)}
	if _, e := io.ReadAll(conn); e != nil {
		t.Fatal(e)
	}
	if !base.deadline.Equal(deadline) {
		t.Fatalf("parse changed the read deadline to %v, want %v", base.deadline, deadline)
	}
}

// TestProxyProtocolClaimUnwrapsConnectionLayers pins the unwrap path through
// the TLS capture wrapper the public HTTPS listener stacks above this layer.
func TestProxyProtocolClaimUnwrapsConnectionLayers(t *testing.T) {
	claim := netip.MustParseAddr("198.51.100.7")
	layered := &fingerprintConn{Conn: claimedProxyProtocolConn(claim.String())}
	got := connProxyProtocolClaim(layered)
	if !got.parsed || got.addr != claim {
		t.Fatalf("unwrapped %+v, want %s", got, claim)
	}
	addressless := &fingerprintConn{Conn: addresslessProxyProtocolConn()}
	if got := connProxyProtocolClaim(addressless); !got.parsed || got.addr.IsValid() {
		t.Fatalf("addressless header reported %+v", got)
	}
	if got := connProxyProtocolClaim(&scriptedConn{}); got.parsed {
		t.Fatal("a connection without a PROXY protocol header reported a parsed header")
	}
}

func listenLocalTCP(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	l, e := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	return l
}

// proxyProtocolPublicRequest starts a public HTTPS listener wrapped in the same
// layers main uses (PROXY protocol below TLS fingerprint capture), sends one
// connection through it with the given PROXY protocol header line and extra
// request headers, and returns the upstream-visible X-Forwarded-For,
// X-Forwarded-Proto and recorded access event.
func proxyProtocolPublicRequest(t *testing.T, trusted []string, headerLine string, extra map[string]string) (string, string, accessEvent) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Forwarded-For", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("X-Seen-Forwarded-Proto", r.Header.Get("X-Forwarded-Proto"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	settings := defaultProtection()
	settings.TrustedProxies = trusted
	policy, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	target, e := url.Parse(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 8)}
	a.active.Store(&snapshot{version: 1, routes: map[string]*route{"proxy.test": {site: Site{ID: 1}, proxy: newProxy(target, true)}}, protection: map[int64]*protectionPolicy{1: policy}})
	base := listenLocalTCP(t)
	chain, key := testCertificate(t, []string{"proxy.test"}, 1, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	pair, e := tls.X509KeyPair([]byte(chain), []byte(key))
	if e != nil {
		t.Fatal(e)
	}
	srv := &http.Server{Handler: http.HandlerFunc(a.Public), ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, connectionKey{}, c)
	}, TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}}
	served := make(chan error, 1)
	go func() { served <- srv.ServeTLS(NewFingerprintListener(NewProxyProtocolListener(base)), "", "") }()
	t.Cleanup(func() {
		if e := srv.Close(); e != nil {
			t.Errorf("close listener: %v", e)
		}
		if e := <-served; e != nil && !errors.Is(e, http.ErrServerClosed) {
			t.Errorf("public listener stopped: %v", e)
		}
	})
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	raw, e := dialer.DialContext(context.Background(), "tcp", base.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := raw.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			t.Errorf("close client connection: %v", e)
		}
	})
	if _, e = raw.Write([]byte(headerLine)); e != nil {
		t.Fatal(e)
	}
	client := tls.Client(raw, &tls.Config{ServerName: "proxy.test", InsecureSkipVerify: true}) //nolint:gosec // test listener with an ephemeral self-signed certificate
	if e = client.HandshakeContext(context.Background()); e != nil {
		t.Fatal(e)
	}
	var request strings.Builder
	request.WriteString("GET / HTTP/1.1\r\nHost: proxy.test\r\nX-Forwarded-For: 203.0.113.99\r\n")
	for name, value := range extra {
		request.WriteString(name + ": " + value + "\r\n")
	}
	request.WriteString("Connection: close\r\n\r\n")
	if _, e = client.Write([]byte(request.String())); e != nil {
		t.Fatal(e)
	}
	response, e := http.ReadResponse(bufio.NewReader(client), nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := response.Body.Close(); e != nil {
			t.Errorf("close response body: %v", e)
		}
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status %d", response.StatusCode)
	}
	select {
	case event := <-a.access:
		return response.Header.Get("X-Seen-Forwarded-For"), response.Header.Get("X-Seen-Forwarded-Proto"), event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
		return "", "", accessEvent{}
	}
}

func TestProxyProtocolListenerHonoursTrustedProxyOnly(t *testing.T) {
	seen, _, event := proxyProtocolPublicRequest(t, []string{"127.0.0.1/32"}, "PROXY TCP4 198.51.100.7 127.0.0.1 54321 443\r\n", nil)
	if seen != "198.51.100.7" || event.peer != "198.51.100.7" {
		t.Fatalf("trusted proxy claim not used: forwarded %q peer %q", seen, event.peer)
	}
	seen, _, event = proxyProtocolPublicRequest(t, nil, "PROXY TCP4 198.51.100.7 127.0.0.1 54321 443\r\n", nil)
	if seen != "127.0.0.1" || event.peer != "127.0.0.1" {
		t.Fatalf("untrusted peer claim was honoured: forwarded %q peer %q", seen, event.peer)
	}
}

// TestProxyProtocolAddresslessHeaderIgnoresForwardingHeader pins the
// end-to-end behaviour of a header that named no client address (v1 UNKNOWN,
// v2 LOCAL, v2 AF_UNSPEC) from a trusted peer: the request keeps the transport
// peer as its identity and the client-supplied X-Forwarded-For is neither
// resolved nor forwarded upstream, because the TCP load balancer does not
// write HTTP headers.
func TestProxyProtocolAddresslessHeaderIgnoresForwardingHeader(t *testing.T) {
	ipv4 := proxyProtocolV2IPv4Payload([4]byte{198, 51, 100, 7}, [4]byte{127, 0, 0, 1}, 54321, 443)
	for _, tc := range []struct{ name, header string }{
		{"v1 UNKNOWN", "PROXY UNKNOWN\r\n"},
		{"v2 LOCAL", proxyProtocolV2Wire(0, 0x11, ipv4)},
		{"v2 AF_UNSPEC", proxyProtocolV2Wire(1, 0x00, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen, _, event := proxyProtocolPublicRequest(t, []string{"127.0.0.1/32"}, tc.header, nil)
			if seen != "127.0.0.1" || event.peer != "127.0.0.1" {
				t.Fatalf("addressless header let a forwarding header choose the client: forwarded %q peer %q", seen, event.peer)
			}
		})
	}
}

// TestProxyProtocolListenerIgnoresClientForwardedProto pins end to end that a
// client-supplied X-Forwarded-Proto on a PROXY protocol connection is not
// trusted where the claim supplied the client or named no address: the TCP
// load balancer forwards HTTP bytes untouched and cannot write headers, so the
// protocol Aegis sends upstream comes from its own TLS state. In the chained
// shape, where the claimed hop is itself a trusted proxy, the header still
// counts.
func TestProxyProtocolListenerIgnoresClientForwardedProto(t *testing.T) {
	ipv4 := proxyProtocolV2IPv4Payload([4]byte{198, 51, 100, 7}, [4]byte{127, 0, 0, 1}, 54321, 443)
	for _, tc := range []struct{ name, header, want string }{
		{"claim supplies the client", "PROXY TCP4 198.51.100.7 127.0.0.1 54321 443\r\n", "https"},
		{"v1 UNKNOWN", "PROXY UNKNOWN\r\n", "https"},
		{"v2 LOCAL", proxyProtocolV2Wire(0, 0x11, ipv4), "https"},
		{"chained trusted claim hop", "PROXY TCP4 127.0.0.1 127.0.0.1 54321 443\r\n", "http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, proto, _ := proxyProtocolPublicRequest(t, []string{"127.0.0.1/32"}, tc.header, map[string]string{"X-Forwarded-Proto": "http"})
			if proto != tc.want {
				t.Fatalf("upstream X-Forwarded-Proto = %q, want %q", proto, tc.want)
			}
		})
	}
}

func TestProxyProtocolListenerRefusesHeaderlessConnection(t *testing.T) {
	var handlerCalled atomic.Bool
	srv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { handlerCalled.Store(true) })}
	base := listenLocalTCP(t)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(NewProxyProtocolListener(base)) }()
	t.Cleanup(func() {
		if e := srv.Close(); e != nil {
			t.Errorf("close listener: %v", e)
		}
		if e := <-served; e != nil && !errors.Is(e, http.ErrServerClosed) {
			t.Errorf("listener stopped: %v", e)
		}
	})
	conn, e := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", base.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := conn.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			t.Errorf("close connection: %v", e)
		}
	})
	if _, e = conn.Write([]byte("GET / HTTP/1.1\r\nHost: proxy.test\r\n\r\n")); e != nil {
		t.Fatal(e)
	}
	if e = conn.SetReadDeadline(time.Now().Add(2 * time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadAll(conn); e != nil && !errors.Is(e, io.EOF) {
		t.Fatalf("headerless connection was not refused cleanly: %v", e)
	}
	if handlerCalled.Load() {
		t.Fatal("handler ran for a connection without a PROXY protocol header")
	}
}

func TestProxyProtocolConfigParsing(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://configured")
	t.Setenv("BOOTSTRAP_SECRET", "bootstrap-secret-of-at-least-32-chars")
	t.Setenv("ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	cfg, e := LoadConfig()
	if e != nil {
		t.Fatal(e)
	}
	if cfg.ProxyProtocol {
		t.Fatal("PROXY protocol enabled without configuration")
	}
	t.Setenv("PROXY_PROTOCOL", "true")
	cfg, e = LoadConfig()
	if e != nil || !cfg.ProxyProtocol {
		t.Fatalf("PROXY_PROTOCOL=true was not parsed: %v", e)
	}
	t.Setenv("PROXY_PROTOCOL", "sometimes")
	if _, e = LoadConfig(); e == nil || !strings.Contains(e.Error(), "PROXY_PROTOCOL") {
		t.Fatalf("invalid PROXY_PROTOCOL accepted: %v", e)
	}
}
