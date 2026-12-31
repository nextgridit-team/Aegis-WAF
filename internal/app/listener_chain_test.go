package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

const (
	chainHost  = "chain.example"
	chainClaim = "198.51.100.7"
)

// chainFixture is a minimal App fixture for the listener-chain tests: one site
// proxied to an upstream, trusted loopback proxy, TLS certificate, access log
// channel and client fingerprinting enabled.
type chainFixture struct {
	app      *App
	upstream *httptest.Server
	hits     *atomic.Int32
}

func newChainFixture(t *testing.T, trusted []string) *chainFixture {
	t.Helper()
	return newChainFixtureWithUpstream(t, trusted, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Forwarded-For", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("X-Seen-Forwarded-Proto", r.Header.Get("X-Forwarded-Proto"))
		w.WriteHeader(http.StatusOK)
		if _, e := io.WriteString(w, "ok"); e != nil {
			t.Errorf("write upstream response: %v", e)
		}
	})
}

func newChainFixtureWithUpstream(t *testing.T, trusted []string, handler http.HandlerFunc) *chainFixture {
	t.Helper()
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(upstream.Close)
	settings := defaultProtection()
	settings.TrustedProxies = trusted
	settings.ClientFingerprinting = true
	policy, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	target, e := url.Parse(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	chain, key := testCertificate(t, []string{chainHost}, 1, now.Add(-time.Hour), now.Add(time.Hour))
	pair, _, e := parseCertificate(chain, key, now)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 32)}
	a.active.Store(&snapshot{
		version:      1,
		routes:       map[string]*route{chainHost: {site: Site{ID: 1}, proxy: newProxy(target, true), cert: &pair}},
		certificates: map[int64]*tls.Certificate{1: &pair},
		protection:   map[int64]*protectionPolicy{1: policy},
	})
	return &chainFixture{app: a, upstream: upstream, hits: &hits}
}

func listenChain(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	base, e := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	return base
}

func startChainServer(t *testing.T, f *chainFixture, cfg ServerListenerConfig) string {
	t.Helper()
	base := listenChain(t)
	listener, srv := NewServerListener(base, f.app, cfg)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	t.Cleanup(func() {
		if cerr := srv.Close(); cerr != nil && !errors.Is(cerr, http.ErrServerClosed) {
			t.Errorf("close test server: %v", cerr)
		}
		select {
		case serveErr := <-done:
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				t.Errorf("serve: %v", serveErr)
			}
		case <-time.After(2 * time.Second):
			t.Error("test server did not stop")
		}
	})
	return base.Addr().String()
}

// startMainShapeHTTPS mirrors the pre-existing public HTTPS listener stack
// (PROXY protocol beneath the fingerprint capture, ServeTLS above it) for
// comparing client addresses and fingerprints with the full production chain.
func startMainShapeHTTPS(t *testing.T, a *App, cfg ServerListenerConfig) string {
	t.Helper()
	base := listenChain(t)
	if cfg.ProxyProtocol {
		base = NewProxyProtocolListener(base)
	}
	listener := NewFingerprintListener(base)
	tlsConfig := a.TLSConfig()
	tlsConfig.NextProtos = []string{"h2", "http/1.1"}
	srv := &http.Server{
		Handler:           http.HandlerFunc(a.Public),
		ConnContext:       a.ConnectionContext,
		ConnState:         a.ConnectionState,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         tlsConfig,
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		if cerr := srv.Close(); cerr != nil && !errors.Is(cerr, http.ErrServerClosed) {
			t.Errorf("close baseline server: %v", cerr)
		}
		select {
		case serveErr := <-done:
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				t.Errorf("serve baseline: %v", serveErr)
			}
		case <-time.After(2 * time.Second):
			t.Error("baseline server did not stop")
		}
	})
	return base.Addr().String()
}

func chainProxyHeaderV1() string {
	return "PROXY TCP4 " + chainClaim + " 127.0.0.1 54321 443\r\n"
}

func chainProxyHeaderV2() string {
	src := netip.MustParseAddr(chainClaim).As4()
	payload := proxyProtocolV2IPv4Payload(src, [4]byte{127, 0, 0, 1}, 54321, 443)
	return proxyProtocolV2Wire(1, 0x11, payload)
}

func dialChain(t *testing.T, addr, preface string) net.Conn {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, e := dialer.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	if e = conn.SetDeadline(time.Now().Add(5 * time.Second)); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			t.Errorf("close client connection: %v", cerr)
		}
	})
	if preface != "" {
		if _, e = io.WriteString(conn, preface); e != nil {
			t.Fatal(e)
		}
	}
	return conn
}

func chainTLSConfig(nextProtos []string) *tls.Config {
	return &tls.Config{ //nolint:gosec // test listener with an ephemeral self-signed certificate
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		ServerName:         chainHost,
		NextProtos:         nextProtos,
	}
}

func dialChainTLS(t *testing.T, addr, preface string, cfg *tls.Config) *tls.Conn {
	t.Helper()
	raw := dialChain(t, addr, preface)
	conn := tls.Client(raw, cfg)
	if e := conn.HandshakeContext(t.Context()); e != nil {
		t.Fatalf("TLS handshake: %v", e)
	}
	t.Cleanup(func() {
		if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			t.Errorf("close TLS connection: %v", cerr)
		}
	})
	return conn
}

// chainResponse holds the parsed result of one test request.
type chainResponse struct {
	status       int
	protoMajor   int
	forwardedFor string
	body         string
}

func chainHTTP1Get(t *testing.T, conn net.Conn, reader *bufio.Reader, path, connectionToken string) chainResponse {
	t.Helper()
	request := "GET " + path + " HTTP/1.1\r\nHost: " + chainHost + "\r\nConnection: " + connectionToken + "\r\n\r\n"
	if _, e := io.WriteString(conn, request); e != nil {
		t.Fatal(e)
	}
	res, e := http.ReadResponse(reader, nil)
	if e != nil {
		t.Fatalf("read response: %v", e)
	}
	body, e := io.ReadAll(res.Body)
	if e != nil {
		t.Fatal(e)
	}
	if e = res.Body.Close(); e != nil {
		t.Errorf("close response body: %v", e)
	}
	return chainResponse{status: res.StatusCode, protoMajor: res.ProtoMajor, forwardedFor: res.Header.Get("X-Seen-Forwarded-For"), body: string(body)}
}

func chainNextEvent(t *testing.T, a *App) accessEvent {
	t.Helper()
	select {
	case event := <-a.access:
		return event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
		return accessEvent{}
	}
}

func chainAssertClaim(t *testing.T, res chainResponse, event accessEvent, want string) {
	t.Helper()
	if res.status != http.StatusOK {
		t.Fatalf("status %d, want 200", res.status)
	}
	if res.forwardedFor != want {
		t.Fatalf("upstream forwarded-for %q, want %q", res.forwardedFor, want)
	}
	if event.peer != want || event.clientIP.String() != want {
		t.Fatalf("access log client address peer=%q clientIP=%q, want %q", event.peer, event.clientIP, want)
	}
}

func chainH2Client(t *testing.T, addr, preface string, cfg *tls.Config) *http.Client {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	transport := &http.Transport{
		TLSClientConfig:   cfg,
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			raw, e := dialer.DialContext(ctx, network, addr)
			if e != nil {
				return nil, e
			}
			if preface != "" {
				if _, e = io.WriteString(raw, preface); e != nil {
					if cerr := raw.Close(); cerr != nil {
						return nil, errors.Join(e, cerr)
					}
					return nil, e
				}
			}
			secured := tls.Client(raw, cfg)
			if e = secured.HandshakeContext(ctx); e != nil {
				if cerr := secured.Close(); cerr != nil {
					return nil, errors.Join(e, cerr)
				}
				return nil, e
			}
			return secured, nil
		},
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: transport}
}

func chainClientGet(t *testing.T, client *http.Client) chainResponse {
	t.Helper()
	req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+chainHost+"/", nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(res.Body)
	if e != nil {
		t.Fatal(e)
	}
	if e = res.Body.Close(); e != nil {
		t.Errorf("close response body: %v", e)
	}
	return chainResponse{status: res.StatusCode, protoMajor: res.ProtoMajor, forwardedFor: res.Header.Get("X-Seen-Forwarded-For"), body: string(body)}
}

func TestProxyProtocolPublicHTTPListenerChain(t *testing.T) {
	for _, tc := range []struct{ name, header string }{
		{"version 1 header", chainProxyHeaderV1()},
		{"version 2 header", chainProxyHeaderV2()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainFixture(t, []string{"127.0.0.1/32"})
			addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, ProxyProtocol: true, MaxHeaderBytes: 1 << 20})
			conn := dialChain(t, addr, tc.header)
			res := chainHTTP1Get(t, conn, bufio.NewReader(conn), "/one", "close")
			chainAssertClaim(t, res, chainNextEvent(t, f.app), chainClaim)

			reused := dialChain(t, addr, tc.header)
			reader := bufio.NewReader(reused)
			for _, token := range []string{"keep-alive", "close"} {
				res = chainHTTP1Get(t, reused, reader, "/reused", token)
				chainAssertClaim(t, res, chainNextEvent(t, f.app), chainClaim)
			}
		})
	}
}

func TestProxyProtocolPublicHTTPSListenerChainHTTP1(t *testing.T) {
	for _, tc := range []struct{ name, header string }{
		{"version 1 header", chainProxyHeaderV1()},
		{"version 2 header", chainProxyHeaderV2()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainFixture(t, []string{"127.0.0.1/32"})
			addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTPS, ProxyProtocol: true, MaxHeaderBytes: 1 << 20})
			conn := dialChainTLS(t, addr, tc.header, chainTLSConfig([]string{"http/1.1"}))
			res := chainHTTP1Get(t, conn, bufio.NewReader(conn), "/one", "close")
			chainAssertClaim(t, res, chainNextEvent(t, f.app), chainClaim)

			reused := dialChainTLS(t, addr, tc.header, chainTLSConfig([]string{"http/1.1"}))
			reader := bufio.NewReader(reused)
			for _, token := range []string{"keep-alive", "close"} {
				res = chainHTTP1Get(t, reused, reader, "/reused", token)
				chainAssertClaim(t, res, chainNextEvent(t, f.app), chainClaim)
			}
		})
	}
}

func TestProxyProtocolPublicHTTPSListenerChainHTTP2(t *testing.T) {
	for _, tc := range []struct{ name, header string }{
		{"version 1 header", chainProxyHeaderV1()},
		{"version 2 header", chainProxyHeaderV2()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainFixture(t, []string{"127.0.0.1/32"})
			addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTPS, ProxyProtocol: true, MaxHeaderBytes: 1 << 20})
			client := chainH2Client(t, addr, tc.header, chainTLSConfig([]string{"h2"}))
			for range 2 {
				res := chainClientGet(t, client)
				if res.protoMajor != 2 {
					t.Fatalf("negotiated HTTP/%d, want HTTP/2", res.protoMajor)
				}
				chainAssertClaim(t, res, chainNextEvent(t, f.app), chainClaim)
			}
		})
	}
}

func chainAssertNothingServed(t *testing.T, f *chainFixture) {
	t.Helper()
	time.Sleep(100 * time.Millisecond)
	select {
	case event := <-f.app.access:
		t.Fatalf("access event recorded for a refused connection: %+v", event)
	default:
	}
	if got := f.hits.Load(); got != 0 {
		t.Fatalf("upstream received %d requests, want 0", got)
	}
}

func chainExpectClientError(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	if _, e := io.WriteString(conn, payload); e != nil {
		return
	}
	res, e := http.ReadResponse(bufio.NewReader(conn), nil)
	if e != nil {
		return
	}
	if e = res.Body.Close(); e != nil {
		t.Errorf("close response body: %v", e)
	}
	if res.StatusCode < 400 || res.StatusCode >= 500 {
		t.Fatalf("status %d for a request the listener should not serve", res.StatusCode)
	}
}

func chainExpectRefused(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	if _, e := io.WriteString(conn, payload); e != nil {
		return
	}
	buf := make([]byte, 1)
	_, e := conn.Read(buf)
	if e == nil {
		t.Fatal("connection answered a request that should have been refused")
	}
	var netErr net.Error
	if errors.As(e, &netErr) && netErr.Timeout() {
		t.Fatal("refused connection was left open")
	}
}

func TestProxyProtocolOffListenerChain(t *testing.T) {
	t.Run("public HTTP serves the transport peer", func(t *testing.T) {
		f := newChainFixture(t, []string{"127.0.0.1/32"})
		addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, MaxHeaderBytes: 1 << 20})
		conn := dialChain(t, addr, "")
		res := chainHTTP1Get(t, conn, bufio.NewReader(conn), "/", "close")
		chainAssertClaim(t, res, chainNextEvent(t, f.app), "127.0.0.1")
	})
	t.Run("public HTTPS serves the transport peer", func(t *testing.T) {
		f := newChainFixture(t, []string{"127.0.0.1/32"})
		addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTPS, MaxHeaderBytes: 1 << 20})
		conn := dialChainTLS(t, addr, "", chainTLSConfig([]string{"http/1.1"}))
		res := chainHTTP1Get(t, conn, bufio.NewReader(conn), "/", "close")
		chainAssertClaim(t, res, chainNextEvent(t, f.app), "127.0.0.1")
	})
	t.Run("public HTTP does not parse a PROXY protocol header", func(t *testing.T) {
		f := newChainFixture(t, []string{"127.0.0.1/32"})
		addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, MaxHeaderBytes: 1 << 20})
		conn := dialChain(t, addr, "")
		chainExpectClientError(t, conn, chainProxyHeaderV1()+"GET / HTTP/1.1\r\nHost: "+chainHost+"\r\n\r\n")
		chainAssertNothingServed(t, f)
	})
	t.Run("public HTTPS does not parse a PROXY protocol header", func(t *testing.T) {
		f := newChainFixture(t, []string{"127.0.0.1/32"})
		addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTPS, MaxHeaderBytes: 1 << 20})
		raw := dialChain(t, addr, chainProxyHeaderV1())
		secured := tls.Client(raw, chainTLSConfig([]string{"http/1.1"}))
		if e := secured.HandshakeContext(t.Context()); e == nil {
			t.Fatal("TLS handshake succeeded for a client that sent a PROXY protocol header without the feature enabled")
		}
		chainAssertNothingServed(t, f)
	})
}

func TestProxyProtocolListenerChainRefusesMissingOrMalformedHeader(t *testing.T) {
	cases := []struct {
		name   string
		role   ListenerRole
		prefix string
	}{
		{name: "public HTTP missing header", role: RolePublicHTTP, prefix: ""},
		{name: "public HTTP malformed version 1 header", role: RolePublicHTTP, prefix: "PROXY TCP4 not-an-address 127.0.0.1 1 2\r\n"},
		{name: "public HTTPS missing header", role: RolePublicHTTPS, prefix: ""},
		{name: "public HTTPS malformed version 2 header", role: RolePublicHTTPS, prefix: string(proxyProtocolV2Signature) + "short"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newChainFixture(t, []string{"127.0.0.1/32"})
			addr := startChainServer(t, f, ServerListenerConfig{Role: tc.role, ProxyProtocol: true, MaxHeaderBytes: 1 << 20})
			conn := dialChain(t, addr, "")
			payload := tc.prefix + "GET / HTTP/1.1\r\nHost: " + chainHost + "\r\n\r\n"
			chainExpectRefused(t, conn, payload)
			chainAssertNothingServed(t, f)
		})
	}
}

func TestManagementListenerTakesNoProxyProtocolHeader(t *testing.T) {
	t.Run("plaintext management", func(t *testing.T) {
		f := newChainFixture(t, []string{"127.0.0.1/32"})
		addr := startChainServer(t, f, ServerListenerConfig{Role: RoleManagement, ProxyProtocol: true, MaxHeaderBytes: 1 << 20})
		conn := dialChain(t, addr, "")
		res := chainHTTP1Get(t, conn, bufio.NewReader(conn), "/livez", "close")
		if res.status != http.StatusOK {
			t.Fatalf("management /livez status %d, want 200", res.status)
		}
		other := dialChain(t, addr, "")
		chainExpectClientError(t, other, chainProxyHeaderV1()+"GET /livez HTTP/1.1\r\nHost: "+chainHost+"\r\n\r\n")
	})
	t.Run("TLS management", func(t *testing.T) {
		f := newChainFixture(t, []string{"127.0.0.1/32"})
		addr := startChainServer(t, f, ServerListenerConfig{Role: RoleManagement, ProxyProtocol: true, ManagementTLS: ManagementTLSStored, MaxHeaderBytes: 1 << 20})
		conn := dialChainTLS(t, addr, "", chainTLSConfig([]string{"http/1.1"}))
		res := chainHTTP1Get(t, conn, bufio.NewReader(conn), "/livez", "close")
		if res.status != http.StatusOK {
			t.Fatalf("management /livez status %d, want 200", res.status)
		}
		raw := dialChain(t, addr, chainProxyHeaderV1())
		secured := tls.Client(raw, chainTLSConfig([]string{"http/1.1"}))
		if e := secured.HandshakeContext(t.Context()); e == nil {
			t.Fatal("management TLS handshake accepted a PROXY protocol header")
		}
	})
}

type chainClientMode uint8

const (
	chainHTTP1Client chainClientMode = iota
	chainHTTP2Client
)

type chainFingerprintCase struct {
	name      string
	header    string
	withProxy bool
	mode      chainClientMode
}

func TestTLSFingerprintThroughFullListenerChain(t *testing.T) {
	cases := []chainFingerprintCase{
		{name: "proxy off HTTP/1.1", withProxy: false},
		{name: "proxy off HTTP/2", withProxy: false, mode: chainHTTP2Client},
		{name: "proxy on version 1 HTTP/1.1", header: chainProxyHeaderV1(), withProxy: true},
		{name: "proxy on version 1 HTTP/2", header: chainProxyHeaderV1(), withProxy: true, mode: chainHTTP2Client},
		{name: "proxy on version 2 HTTP/1.1", header: chainProxyHeaderV2(), withProxy: true},
		{name: "proxy on version 2 HTTP/2", header: chainProxyHeaderV2(), withProxy: true, mode: chainHTTP2Client},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prod := newChainFixture(t, []string{"127.0.0.1/32"})
			base := newChainFixture(t, []string{"127.0.0.1/32"})
			prodAddr := startChainServer(t, prod, ServerListenerConfig{Role: RolePublicHTTPS, ProxyProtocol: tc.withProxy, MaxHeaderBytes: 1 << 20})
			baseAddr := startMainShapeHTTPS(t, base.app, ServerListenerConfig{ProxyProtocol: tc.withProxy})
			wantClaim := "127.0.0.1"
			if tc.withProxy {
				wantClaim = chainClaim
			}
			prodRes, prodEvent := chainFingerprintRequest(t, prodAddr, tc, prod)
			baseRes, baseEvent := chainFingerprintRequest(t, baseAddr, tc, base)
			if prodRes.status != http.StatusOK || baseRes.status != http.StatusOK {
				t.Fatalf("statuses production=%d baseline=%d, want 200", prodRes.status, baseRes.status)
			}
			if prodEvent.fingerprint == "" {
				t.Fatal("full listener chain recorded no client fingerprint")
			}
			if prodEvent.fingerprint != baseEvent.fingerprint {
				t.Fatalf("fingerprint through full chain %q differs from the pre-existing chain %q", prodEvent.fingerprint, baseEvent.fingerprint)
			}
			if prodEvent.peer != wantClaim || baseEvent.peer != wantClaim {
				t.Fatalf("client address production=%q baseline=%q, want %q", prodEvent.peer, baseEvent.peer, wantClaim)
			}
		})
	}
}

func chainFingerprintRequest(t *testing.T, addr string, tc chainFingerprintCase, f *chainFixture) (chainResponse, accessEvent) {
	t.Helper()
	if tc.mode == chainHTTP2Client {
		client := chainH2Client(t, addr, tc.header, chainTLSConfig([]string{"h2"}))
		res := chainClientGet(t, client)
		if res.protoMajor != 2 {
			t.Fatalf("negotiated HTTP/%d, want HTTP/2", res.protoMajor)
		}
		return res, chainNextEvent(t, f.app)
	}
	conn := dialChainTLS(t, addr, tc.header, chainTLSConfig([]string{"http/1.1"}))
	res := chainHTTP1Get(t, conn, bufio.NewReader(conn), "/", "close")
	return res, chainNextEvent(t, f.app)
}

func TestProxyProtocolClaimUnwrapsFramingWrappers(t *testing.T) {
	claim := netip.MustParseAddr(chainClaim)
	inner := claimedProxyProtocolConn(claim.String())
	plain := newFramingConn(inner, nil, framingDefaultHeaderLimit)
	if got := connProxyProtocolClaim(plain); !got.parsed || got.addr != claim {
		t.Fatalf("plain framing wrapper reported %+v, want %s", got, claim)
	}
	secured := tls.Server(&fingerprintConn{Conn: inner}, &tls.Config{MinVersion: tls.VersionTLS12})
	guarded := &tlsFramingConn{framingConn: newFramingConn(secured, secured, framingDefaultHeaderLimit), secured: secured}
	if got := connProxyProtocolClaim(guarded); !got.parsed || got.addr != claim {
		t.Fatalf("TLS framing wrapper reported %+v, want %s", got, claim)
	}
}
