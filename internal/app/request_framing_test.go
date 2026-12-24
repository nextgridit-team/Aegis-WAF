package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// framingTestServer runs an HTTP server over the request framing listener in
// the same shape as the production listeners.
func framingTestServer(t *testing.T, handler http.Handler, tlsConfig *tls.Config) string {
	t.Helper()
	var lc net.ListenConfig
	raw, e := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listener := NewRequestFramingListener(raw)
	if tlsConfig != nil {
		listener = NewTLSRequestFramingListener(raw, tlsConfig)
	}
	srv := &http.Server{Handler: WithTLSState(handler), ReadHeaderTimeout: 5 * time.Second, TLSConfig: tlsConfig, ConnContext: (&App{}).ConnectionContext}
	if tlsConfig != nil {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		srv.Protocols = protocols
	}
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
	return raw.Addr().String()
}

func framingEchoHandler(t *testing.T, seen *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		body, e := io.ReadAll(r.Body)
		if e != nil {
			t.Errorf("read request body: %v", e)
			http.Error(w, "read body", http.StatusInternalServerError)
			return
		}
		if _, e := w.Write(body); e != nil {
			t.Errorf("write response: %v", e)
		}
	})
}

func framingRoundTrip(t *testing.T, reader *bufio.Reader, conn net.Conn, raw string) (int, string) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, e := io.WriteString(conn, raw); e != nil {
		t.Fatal(e)
	}
	res, e := http.ReadResponse(reader, nil)
	if e != nil {
		t.Fatalf("read response: %v", e)
	}
	defer func() {
		if cerr := res.Body.Close(); cerr != nil {
			t.Errorf("close response body: %v", cerr)
		}
	}()
	body, e := io.ReadAll(res.Body)
	if e != nil {
		t.Fatal(e)
	}
	return res.StatusCode, string(body)
}

func dialFraming(t *testing.T, addr string, tlsConfig *tls.Config) net.Conn {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var conn net.Conn
	var e error
	if tlsConfig == nil {
		conn, e = dialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, e = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", addr)
	}
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			t.Errorf("close conn: %v", cerr)
		}
	})
	return conn
}

// TestRequestFramingRejectsAmbiguousFraming pins the acceptance criterion:
// a request carrying both Content-Length and Transfer-Encoding, or more than
// one Content-Length header, is refused before any handler sees it.
func TestRequestFramingRejectsAmbiguousFraming(t *testing.T) {
	var seen atomic.Int32
	addr := framingTestServer(t, framingEchoHandler(t, &seen), nil)
	cases := map[string]string{
		"content-length with chunked":          "POST / HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		"http/1.0 content-length with chunked": "POST / HTTP/1.0\r\nHost: frame.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello",
		"duplicate identical content-length":   "POST / HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
		"duplicate conflicting content-length": "POST / HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhelloX",
		"http/1.0 duplicate content-length":    "POST / HTTP/1.0\r\nHost: frame.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
		"obsolete folded header line":          "GET / HTTP/1.1\r\nHost: frame.example\r\nX-Fold: a\r\n b\r\n\r\n",
		"obsolete folded transfer-encoding":    "POST / HTTP/1.1\r\nHost: frame.example\r\nTransfer-Encoding: chunk\r\n ed\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		"obsolete folded framing header":       "POST / HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 5\r\n Transfer-Encoding: chunked\r\n\r\nhello",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			seen.Store(0)
			conn := dialFraming(t, addr, nil)
			status, body := framingRoundTrip(t, bufio.NewReader(conn), conn, raw)
			if status != http.StatusBadRequest {
				t.Fatalf("status %d, want 400", status)
			}
			if !strings.Contains(body, "ambiguous request framing") {
				t.Fatalf("body %q does not name the rejection", body)
			}
			if seen.Load() != 0 {
				t.Fatalf("handler saw %d requests, want 0", seen.Load())
			}
		})
	}
}

// TestRequestFramingForwardsUnambiguousRequests proves the guard is
// transparent for ordinary HTTP/1.1 and HTTP/1.0 traffic: bodies, chunking,
// pipelining, bare LF headers and upgraded tunnels all reach the handler
// byte-for-byte.
func TestRequestFramingForwardsUnambiguousRequests(t *testing.T) {
	var seen atomic.Int32
	addr := framingTestServer(t, framingEchoHandler(t, &seen), nil)
	conn := dialFraming(t, addr, nil)
	reader := bufio.NewReader(conn)
	if status, body := framingRoundTrip(t, reader, conn, "POST /a HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 5\r\n\r\nhello"); status != 200 || body != "hello" {
		t.Fatalf("content-length request: %d %q", status, body)
	}
	chunked := "POST /b HTTP/1.1\r\nHost: frame.example\r\nTransfer-Encoding: Chunked\r\n\r\n0005;name=value\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n"
	if status, body := framingRoundTrip(t, reader, conn, chunked); status != 200 || body != "hello" {
		t.Fatalf("chunked request: %d %q", status, body)
	}
	pipelined := "GET /one HTTP/1.1\r\nHost: frame.example\r\n\r\nGET /two HTTP/1.1\r\nHost: frame.example\r\n\r\n"
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, e := io.WriteString(conn, pipelined); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		res, e := http.ReadResponse(reader, nil)
		if e != nil {
			t.Fatal(e)
		}
		if cerr := res.Body.Close(); cerr != nil {
			t.Error(cerr)
		}
		if res.StatusCode != 200 {
			t.Fatalf("pipelined response %d: status %d", i, res.StatusCode)
		}
	}
	if status, body := framingRoundTrip(t, reader, conn, "GET /lf HTTP/1.1\nHost: frame.example\n\n"); status != 200 || body != "" {
		t.Fatalf("bare LF request: %d %q", status, body)
	}
	// net/http accepts CR/LF bytes before a request that follows a POST; the
	// guard mirrors that so the following request is still framed.
	if _, e := io.WriteString(conn, "POST /p HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 0\r\n\r\n\r\nGET /after HTTP/1.1\r\nHost: frame.example\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		res, e := http.ReadResponse(reader, nil)
		if e != nil {
			t.Fatal(e)
		}
		if cerr := res.Body.Close(); cerr != nil {
			t.Error(cerr)
		}
		if res.StatusCode != 200 {
			t.Fatalf("post-then-get response %d: status %d", i, res.StatusCode)
		}
	}
	if seen.Load() != 7 {
		t.Fatalf("handler saw %d requests, want 7", seen.Load())
	}
}

func TestRequestFramingKeepsUpgradedConnectionOpen(t *testing.T) {
	addr := framingTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "not an upgrade", http.StatusBadRequest)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "cannot hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, e := hijacker.Hijack()
		if e != nil {
			return
		}
		defer func() {
			if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
				t.Errorf("close hijacked conn: %v", cerr)
			}
		}()
		if _, e := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"); e != nil {
			t.Errorf("write 101: %v", e)
			return
		}
		line, e := rw.ReadString('\n')
		if e != nil {
			t.Errorf("read tunnel: %v", e)
			return
		}
		if _, e := io.WriteString(conn, "echo:"+line); e != nil {
			t.Errorf("write tunnel: %v", e)
		}
	}), nil)
	conn := dialFraming(t, addr, nil)
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, e := io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: frame.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	reader := bufio.NewReader(conn)
	status, e := reader.ReadString('\n')
	if e != nil || !strings.Contains(status, "101") {
		t.Fatalf("upgrade status %q: %v", status, e)
	}
	for {
		line, e := reader.ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, e := io.WriteString(conn, "ping\n"); e != nil {
		t.Fatal(e)
	}
	reply, e := reader.ReadString('\n')
	if e != nil || reply != "echo:ping\n" {
		t.Fatalf("tunnel reply %q: %v", reply, e)
	}
}

func framingTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	now := time.Now()
	chain, key := testCertificate(t, []string{"frame.example"}, 1, now.Add(-time.Hour), now.Add(time.Hour))
	pair, e := tls.X509KeyPair([]byte(chain), []byte(key))
	if e != nil {
		t.Fatal(e)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}}
}

func tlsCheckingEchoHandler(t *testing.T, seen *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != "frame.example" {
			t.Errorf("request TLS state missing or wrong SNI: %+v", r.TLS)
		}
		seen.Add(1)
		body, e := io.ReadAll(r.Body)
		if e != nil {
			t.Errorf("read request body: %v", e)
			http.Error(w, "read body", http.StatusInternalServerError)
			return
		}
		if _, e := w.Write(body); e != nil {
			t.Errorf("write response: %v", e)
		}
	})
}

func TestTLSRequestFramingRejectsAmbiguousFraming(t *testing.T) {
	var seen atomic.Int32
	config := framingTLSConfig(t)
	addr := framingTestServer(t, tlsCheckingEchoHandler(t, &seen), config)
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, ServerName: "frame.example"}
	conn := dialFraming(t, addr, clientTLS)
	status, body := framingRoundTrip(t, bufio.NewReader(conn), conn, "POST / HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	if status != http.StatusBadRequest || !strings.Contains(body, "ambiguous request framing") {
		t.Fatalf("TLS content-length with chunked: %d %q", status, body)
	}
	if seen.Load() != 0 {
		t.Fatalf("TLS handler saw %d requests, want 0", seen.Load())
	}
	conn = dialFraming(t, addr, clientTLS)
	status, body = framingRoundTrip(t, bufio.NewReader(conn), conn, "POST / HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello")
	if status != http.StatusBadRequest || !strings.Contains(body, "ambiguous request framing") {
		t.Fatalf("TLS duplicate content-length: %d %q", status, body)
	}
	if seen.Load() != 0 {
		t.Fatalf("TLS handler saw %d requests, want 0", seen.Load())
	}
	conn = dialFraming(t, addr, clientTLS)
	if status, body := framingRoundTrip(t, bufio.NewReader(conn), conn, "POST /ok HTTP/1.1\r\nHost: frame.example\r\nContent-Length: 5\r\n\r\nhello"); status != 200 || body != "hello" {
		t.Fatalf("TLS ordinary request: %d %q", status, body)
	}
}

func TestTLSRequestFramingKeepsHTTP2(t *testing.T) {
	var seen atomic.Int32
	config := framingTLSConfig(t)
	addr := framingTestServer(t, tlsCheckingEchoHandler(t, &seen), config)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, ServerName: "frame.example"},
		ForceAttemptHTTP2: true,
	}}
	req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/h2", nil)
	if e != nil {
		t.Fatal(e)
	}
	req.Host = "frame.example"
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if cerr := res.Body.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	if res.ProtoMajor != 2 {
		t.Fatalf("negotiated HTTP/%d, want HTTP/2", res.ProtoMajor)
	}
	if res.StatusCode != 200 || seen.Load() != 1 {
		t.Fatalf("HTTP/2 request: status %d, handler seen %d", res.StatusCode, seen.Load())
	}
}

func TestUnwrapConnectionFindsFingerprintConn(t *testing.T) {
	client, server := net.Pipe()
	defer func() {
		if e := client.Close(); e != nil {
			t.Error(e)
		}
		if e := server.Close(); e != nil {
			t.Error(e)
		}
	}()
	secured := tls.Server(&fingerprintConn{Conn: server}, &tls.Config{MinVersion: tls.VersionTLS12})
	guarded := &tlsFramingConn{framingConn: newFramingConn(secured, secured), secured: secured}
	conn, ok := unwrapConnection(guarded).(*tls.Conn)
	if !ok {
		t.Fatalf("unwrap produced %T, want *tls.Conn", unwrapConnection(guarded))
	}
	if _, ok := conn.NetConn().(*fingerprintConn); !ok {
		t.Fatalf("TLS connection wraps %T, want *fingerprintConn", conn.NetConn())
	}
}
