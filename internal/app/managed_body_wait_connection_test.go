package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// Frame and flag constants of RFC 7540 used by the minimal HTTP/2 test client.
const (
	h2FrameData         byte = 0
	h2FrameHeaders      byte = 1
	h2FrameRSTStream    byte = 3
	h2FrameSettings     byte = 4
	h2FrameContinuation byte = 9
	h2FlagEndStream     byte = 0x1
	h2FlagEndHeaders    byte = 0x4
)

// h2TestConn is a minimal HTTP/2 client over one TLS connection. It opens
// request streams, sends DATA and RST_STREAM frames, and records the response
// status each stream received, so the body-wait bounds can be exercised over a
// real HTTP/2 connection.
type h2TestConn struct {
	t       *testing.T
	conn    net.Conn
	reader  *bufio.Reader
	encoder *hpack.Encoder
	block   bytes.Buffer
	decoder *hpack.Decoder
	fields  []hpack.HeaderField
	partial map[uint32][]byte
	next    uint32

	mu       sync.Mutex
	statuses map[uint32]int
	resets   map[uint32]uint32
	finished chan struct{}
}

// startManagedH2TestServer serves the app over TLS with HTTP/2 enabled for
// managed.test, matching the public HTTPS listener.
func startManagedH2TestServer(t *testing.T, a *App) string {
	t.Helper()
	public := httptest.NewUnstartedServer(http.HandlerFunc(a.Public))
	chain, key := testCertificate(t, []string{"managed.test"}, 731, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	pair, e := tls.X509KeyPair([]byte(chain), []byte(key))
	if e != nil {
		t.Fatal(e)
	}
	public.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	public.EnableHTTP2 = true
	public.StartTLS()
	t.Cleanup(public.Close)
	return public.Listener.Addr().String()
}

// dialManagedH2Conn opens one TLS connection negotiating h2. localIP selects
// the loopback source address so requests can come from different clients.
func dialManagedH2Conn(t *testing.T, addr, localIP string) *h2TestConn {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if localIP != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(localIP)}
	}
	raw, e := dialer.Dial("tcp", addr)
	if e != nil {
		t.Fatalf("dial %s: %v", addr, e)
	}
	conn := tls.Client(raw, &tls.Config{ServerName: "managed.test", InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if e := conn.HandshakeContext(context.Background()); e != nil {
		_ = raw.Close()
		t.Fatalf("TLS handshake: %v", e)
	}
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		_ = conn.Close()
		t.Fatalf("negotiated protocol %q, want h2", proto)
	}
	c := &h2TestConn{t: t, conn: conn, reader: bufio.NewReader(conn), statuses: map[uint32]int{}, resets: map[uint32]uint32{}, partial: map[uint32][]byte{}, next: 1, finished: make(chan struct{})}
	c.encoder = hpack.NewEncoder(&c.block)
	c.decoder = hpack.NewDecoder(4096, func(field hpack.HeaderField) { c.fields = append(c.fields, field) })
	t.Cleanup(func() {
		_ = conn.Close()
		select {
		case <-c.finished:
		case <-time.After(2 * time.Second):
		}
	})
	if _, e := conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")); e != nil {
		t.Fatalf("write HTTP/2 preface: %v", e)
	}
	c.writeFrame(h2FrameSettings, 0, 0, nil)
	go c.readLoop()
	return c
}

// managedH2Fields builds a request header list for one h2 stream.
func managedH2Fields(method, path string, headers ...hpack.HeaderField) []hpack.HeaderField {
	fields := []hpack.HeaderField{
		{Name: ":method", Value: method},
		{Name: ":scheme", Value: "https"},
		{Name: ":path", Value: path},
		{Name: ":authority", Value: "managed.test"},
		{Name: "user-agent", Value: "browser"},
	}
	return append(fields, headers...)
}

// managedH2SlowFields builds a request that can carry a body over an open
// stream. length selects the declared content-length header; an empty value
// sends none.
func managedH2SlowFields(length string) []hpack.HeaderField {
	headers := []hpack.HeaderField{{Name: "content-type", Value: "application/x-www-form-urlencoded"}}
	if length != "" {
		headers = append(headers, hpack.HeaderField{Name: "content-length", Value: length})
	}
	return managedH2Fields("POST", "/webhook", headers...)
}

func (c *h2TestConn) writeFrame(typ, flags byte, stream uint32, payload []byte) {
	c.t.Helper()
	header := make([]byte, 9)
	header[0], header[1], header[2] = byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
	header[3], header[4] = typ, flags
	binary.BigEndian.PutUint32(header[5:], stream&0x7fffffff)
	if _, e := c.conn.Write(append(header, payload...)); e != nil {
		c.t.Fatalf("write HTTP/2 frame: %v", e)
	}
}

// openStream sends a request HEADERS frame with END_HEADERS and no
// END_STREAM, so the stream stays open for a body. It returns the stream id.
func (c *h2TestConn) openStream(fields []hpack.HeaderField) uint32 {
	c.t.Helper()
	return c.openStreamWithFlags(fields, h2FlagEndHeaders)
}

// openEndedStream sends a request whose HEADERS frame also ends the stream.
func (c *h2TestConn) openEndedStream(fields []hpack.HeaderField) uint32 {
	c.t.Helper()
	return c.openStreamWithFlags(fields, h2FlagEndHeaders|h2FlagEndStream)
}

func (c *h2TestConn) openStreamWithFlags(fields []hpack.HeaderField, flags byte) uint32 {
	c.t.Helper()
	stream := c.next
	c.next += 2
	c.block.Reset()
	for _, field := range fields {
		if e := c.encoder.WriteField(field); e != nil {
			c.t.Fatal(e)
		}
	}
	c.writeFrame(h2FrameHeaders, flags, stream, append([]byte(nil), c.block.Bytes()...))
	return stream
}

// sendDataEnded sends a DATA frame that ends the stream.
func (c *h2TestConn) sendDataEnded(stream uint32, payload []byte) {
	c.t.Helper()
	c.writeFrame(h2FrameData, h2FlagEndStream, stream, payload)
}

// close closes the connection, ending its read loop.
func (c *h2TestConn) close() {
	_ = c.conn.Close()
}

// resetStream cancels one stream with RST_STREAM CANCEL.
func (c *h2TestConn) resetStream(stream uint32) {
	c.t.Helper()
	c.writeFrame(h2FrameRSTStream, 0, stream, []byte{0, 0, 0, 8})
}

func (c *h2TestConn) readLoop() {
	defer close(c.finished)
	for {
		header := make([]byte, 9)
		if _, e := io.ReadFull(c.reader, header); e != nil {
			return
		}
		length := int(header[0])<<16 | int(header[1])<<8 | int(header[2])
		payload := make([]byte, length)
		if length > 0 {
			if _, e := io.ReadFull(c.reader, payload); e != nil {
				return
			}
		}
		c.handleFrame(header[3], header[4], binary.BigEndian.Uint32(header[5:])&0x7fffffff, payload)
	}
}

func (c *h2TestConn) handleFrame(typ, flags byte, stream uint32, payload []byte) {
	switch typ {
	case h2FrameHeaders:
		if flags&h2FlagEndHeaders == 0 {
			c.partial[stream] = append([]byte(nil), payload...)
			return
		}
		c.recordHeaderBlock(stream, payload)
	case h2FrameContinuation:
		block := append(c.partial[stream], payload...)
		delete(c.partial, stream)
		if flags&h2FlagEndHeaders != 0 {
			c.recordHeaderBlock(stream, block)
			return
		}
		c.partial[stream] = block
	case h2FrameRSTStream:
		if len(payload) >= 4 {
			c.mu.Lock()
			c.resets[stream] = binary.BigEndian.Uint32(payload[:4])
			c.mu.Unlock()
		}
	}
}

// recordHeaderBlock decodes one complete response header block and keeps the
// :status it carries. The decoder is fed in frame order on the read loop.
func (c *h2TestConn) recordHeaderBlock(stream uint32, block []byte) {
	c.fields = c.fields[:0]
	if _, e := c.decoder.Write(block); e != nil {
		return
	}
	if e := c.decoder.Close(); e != nil {
		return
	}
	for _, field := range c.fields {
		if field.Name != ":status" {
			continue
		}
		code, e := strconv.Atoi(field.Value)
		if e != nil {
			return
		}
		c.mu.Lock()
		if _, seen := c.statuses[stream]; !seen {
			c.statuses[stream] = code
		}
		c.mu.Unlock()
	}
}

func (c *h2TestConn) status(stream uint32) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	code, ok := c.statuses[stream]
	return code, ok
}

func (c *h2TestConn) statusCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.statuses)
}

// waitStatusCount polls until at least want streams received a response.
func (c *h2TestConn) waitStatusCount(want int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c.statusCount() >= want {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return c.statusCount() >= want
}

// waitStatus polls for one stream's response status.
func (c *h2TestConn) waitStatus(stream uint32, timeout time.Duration) (int, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if code, ok := c.status(stream); ok {
			return code, true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return c.status(stream)
}

// http1TestConn is a raw HTTP/1.1 client connection, so a request can be sent
// without its body to hold the server in its body read.
type http1TestConn struct {
	conn   net.Conn
	reader *bufio.Reader
}

func dialManagedHTTP1Conn(t *testing.T, addr, localIP string) *http1TestConn {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if localIP != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(localIP)}
	}
	conn, e := dialer.Dial("tcp", addr)
	if e != nil {
		t.Fatalf("dial %s: %v", addr, e)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &http1TestConn{conn: conn, reader: bufio.NewReader(conn)}
}

func (c *http1TestConn) write(t *testing.T, raw string) {
	t.Helper()
	if _, e := io.WriteString(c.conn, raw); e != nil {
		t.Fatalf("write request: %v", e)
	}
}

// close closes the connection.
func (c *http1TestConn) close() {
	_ = c.conn.Close()
}

// awaitStatus reads the response status within timeout; ok is false when the
// request is still waiting (no response yet).
func (c *http1TestConn) awaitStatus(timeout time.Duration) (int, bool) {
	if e := c.conn.SetReadDeadline(time.Now().Add(timeout)); e != nil {
		return 0, false
	}
	response, e := http.ReadResponse(c.reader, nil)
	if e != nil {
		return 0, false
	}
	if e := drainHTTPResponse(response); e != nil {
		return 0, false
	}
	if e := c.conn.SetReadDeadline(time.Time{}); e != nil {
		return 0, false
	}
	return response.StatusCode, true
}

// drainHTTPResponse consumes and closes one response body so the connection is
// free for the next response.
func drainHTTPResponse(response *http.Response) error {
	_, copyErr := io.Copy(io.Discard, response.Body)
	return errors.Join(copyErr, response.Body.Close())
}

// awaitHTTP1Statuses reads responses from every connection concurrently so a
// request that is still waiting only delays its own connection.
func awaitHTTP1Statuses(conns []*http1TestConn, timeout time.Duration) map[*http1TestConn]int {
	var mu sync.Mutex
	statuses := map[*http1TestConn]int{}
	var wg sync.WaitGroup
	for _, conn := range conns {
		wg.Add(1)
		go func(conn *http1TestConn) {
			defer wg.Done()
			if code, ok := conn.awaitStatus(timeout); ok {
				mu.Lock()
				statuses[conn] = code
				mu.Unlock()
			}
		}(conn)
	}
	wg.Wait()
	return statuses
}

// managedWaitHeld returns the number of body-wait shares currently held,
// counted once per token (the per-client table counts every token).
func managedWaitHeld(a *App) int {
	a.managedWaits.mu.Lock()
	defer a.managedWaits.mu.Unlock()
	held := 0
	for _, count := range a.managedWaits.clients {
		held += count
	}
	return held
}

// managedWaitSettleTimeout bounds how long a test waits for the wait tables to
// reach the expected state.
const managedWaitSettleTimeout = 5 * time.Second

// awaitManagedWaitHeld polls until exactly want body-wait shares are held.
func awaitManagedWaitHeld(t *testing.T, a *App, want int) bool {
	t.Helper()
	deadline := time.Now().Add(managedWaitSettleTimeout)
	for {
		held := managedWaitHeld(a)
		if held == want {
			return true
		}
		if time.Now().After(deadline) {
			t.Logf("body-wait shares held = %d, want %d", held, want)
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// awaitManagedWaitIdle waits until no reservation or body-wait share is held.
func awaitManagedWaitIdle(t *testing.T, a *App) {
	t.Helper()
	deadline := time.Now().Add(managedWaitSettleTimeout)
	for {
		if len(a.managedSlots) == 0 && managedWaitHeld(a) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("inspection state did not settle: %d reservations, %d body-wait shares held", len(a.managedSlots), managedWaitHeld(a))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestManagedBodyWaitBoundedOnHTTP2Streams drives each open-stream body shape
// through a real HTTP/2 connection: a declared zero length, an unparseable
// length and no declared length. The connection's share bounds every shape, a
// request from another client is still served, and the shares are returned
// when the connection closes.
func TestManagedBodyWaitBoundedOnHTTP2Streams(t *testing.T) {
	variants := []struct{ name, length string }{
		{"declared zero length", "0"},
		{"unparseable length", "zero"},
		{"no declared length", ""},
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			up := managedWaitTestUpstream(t)
			defer up.Close()
			const pool, requests, connLimit = 8, 8, 2
			a := managedWaitTestFixture(t, up.URL, pool)
			addr := startManagedH2TestServer(t, a)
			slow := dialManagedH2Conn(t, addr, "127.0.0.1")
			streams := make([]uint32, 0, requests)
			for i := 0; i < requests; i++ {
				streams = append(streams, slow.openStream(managedH2SlowFields(variant.length)))
			}
			if !slow.waitStatusCount(requests-connLimit, 5*time.Second) {
				t.Fatalf("HTTP/2 streams answered %d; want %d", slow.statusCount(), requests-connLimit)
			}
			time.Sleep(100 * time.Millisecond)
			answered := 0
			for _, stream := range streams {
				code, ok := slow.status(stream)
				if !ok {
					continue
				}
				answered++
				if code != http.StatusServiceUnavailable {
					t.Fatalf("over-bound stream answered %d, want 503", code)
				}
			}
			if answered != requests-connLimit {
				t.Fatalf("one connection held %d slow bodies (%d answered); bound is %d of %d", requests-answered, answered, connLimit, pool)
			}
			other := dialManagedH2Conn(t, addr, "127.0.0.2")
			legit := other.openEndedStream(managedH2Fields("GET", "/resource-exhaustion/legit?status=ok"))
			if code, ok := other.waitStatus(legit, 5*time.Second); !ok || code != http.StatusOK {
				t.Fatalf("legitimate request from another client answered %d (received %v) while one connection held its bound", code, ok)
			}
			slow.close()
			other.close()
			awaitManagedWaitIdle(t, a)
			assertManagedWaitQuotaEmpty(t, a)
		})
	}
}

// TestManagedBodyWaitBoundedOnHTTP1Bodies drives a chunked body and a declared
// length body through real HTTP/1.1 connections. One client's slow bodies are
// bounded by its share of the pool and another client is still served.
func TestManagedBodyWaitBoundedOnHTTP1Bodies(t *testing.T) {
	variants := []struct{ name, framing, body string }{
		{"chunked body", "Transfer-Encoding: chunked\r\n", "a\r\nmessage=hi\r\n0\r\n\r\n"},
		{"declared length body", "Content-Length: 10\r\n", "message=hi"},
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			up := managedWaitTestUpstream(t)
			defer up.Close()
			const pool, requests, clientLimit = 8, 8, 4
			a := managedWaitTestFixture(t, up.URL, pool)
			public := httptest.NewServer(http.HandlerFunc(a.Public))
			t.Cleanup(public.Close)
			addr := public.Listener.Addr().String()
			conns := make([]*http1TestConn, 0, requests)
			for i := 0; i < requests; i++ {
				conn := dialManagedHTTP1Conn(t, addr, "127.0.0.1")
				conn.write(t, "POST /webhook HTTP/1.1\r\nHost: managed.test\r\nUser-Agent: browser\r\nContent-Type: application/x-www-form-urlencoded\r\n"+variant.framing+"\r\n")
				conns = append(conns, conn)
			}
			// The client's share is four; the fifth slow body onward stays out
			// of the pool while the admitted ones wait for their bodies.
			if !awaitManagedWaitHeld(t, a, clientLimit) {
				t.Fatalf("one client held %d slow bodies; bound is %d of %d", managedWaitHeld(a), clientLimit, pool)
			}
			time.Sleep(150 * time.Millisecond)
			if held := managedWaitHeld(a); held != clientLimit {
				t.Fatalf("one client held %d slow bodies; bound is %d of %d", held, clientLimit, pool)
			}
			if slots := len(a.managedSlots); slots != clientLimit {
				t.Fatalf("%d inspection reservations held for slow bodies, want %d", slots, clientLimit)
			}
			other := dialManagedHTTP1Conn(t, addr, "127.0.0.2")
			other.write(t, "GET /resource-exhaustion/legit?status=ok HTTP/1.1\r\nHost: managed.test\r\nUser-Agent: browser\r\n\r\n")
			if code, ok := other.awaitStatus(5 * time.Second); !ok || code != http.StatusOK {
				t.Fatalf("legitimate request from another client answered %d (received %v) while one client held its bound", code, ok)
			}
			// Finish every body: admitted requests are inspected and forwarded,
			// over-bound ones answer 503.
			for _, conn := range conns {
				conn.write(t, variant.body)
			}
			statuses := awaitHTTP1Statuses(conns, 5*time.Second)
			ok, refused := 0, 0
			for _, code := range statuses {
				switch code {
				case http.StatusOK:
					ok++
				case http.StatusServiceUnavailable:
					refused++
				default:
					t.Fatalf("slow body request answered %d, want 200 or 503", code)
				}
			}
			if ok != clientLimit || refused != requests-clientLimit {
				t.Fatalf("answered %d ok and %d busy; want %d and %d for a bound of %d of %d", ok, refused, clientLimit, requests-clientLimit, clientLimit, pool)
			}
			for _, conn := range conns {
				conn.close()
			}
			awaitManagedWaitIdle(t, a)
			assertManagedWaitQuotaEmpty(t, a)
		})
	}
}

// TestManagedBodyWaitBodylessRequestsTakeNoShare pins that a request without a
// body takes no body-wait share: with the client's share already full, a GET
// and a POST declaring zero bytes from the same client are still served.
func TestManagedBodyWaitBodylessRequestsTakeNoShare(t *testing.T) {
	up := managedWaitTestUpstream(t)
	defer up.Close()
	// Pool 4: one body-wait share per connection, two per client address.
	a := managedWaitTestFixture(t, up.URL, 4)
	public := httptest.NewServer(http.HandlerFunc(a.Public))
	t.Cleanup(public.Close)
	addr := public.Listener.Addr().String()
	waiting := make([]*http1TestConn, 0, 2)
	for i := 0; i < 2; i++ {
		conn := dialManagedHTTP1Conn(t, addr, "127.0.0.1")
		conn.write(t, "POST /webhook HTTP/1.1\r\nHost: managed.test\r\nUser-Agent: browser\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n")
		waiting = append(waiting, conn)
	}
	if !awaitManagedWaitHeld(t, a, 2) {
		t.Fatal("slow bodies did not take their shares")
	}
	requests := []string{
		"GET /resource-exhaustion/legit?status=ok HTTP/1.1\r\nHost: managed.test\r\nUser-Agent: browser\r\n\r\n",
		"POST /webhook HTTP/1.1\r\nHost: managed.test\r\nUser-Agent: browser\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n",
	}
	for _, raw := range requests {
		conn := dialManagedHTTP1Conn(t, addr, "127.0.0.1")
		conn.write(t, raw)
		if code, ok := conn.awaitStatus(5 * time.Second); !ok || code != http.StatusOK {
			t.Fatalf("bodyless request answered %d (received %v) while the client wait quota was full", code, ok)
		}
	}
	for _, conn := range waiting {
		conn.close()
	}
	awaitManagedWaitIdle(t, a)
	assertManagedWaitQuotaEmpty(t, a)
}

// TestManagedBodyWaitObserveForwardsBusyRequest pins the Observe outcome past
// the body-wait bound: the request is recorded busy and forwarded without
// inspection instead of refused, with its body intact.
func TestManagedBodyWaitObserveForwardsBusyRequest(t *testing.T) {
	forwarded := make(chan string, 4)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, e := io.ReadAll(r.Body)
		if e != nil {
			http.Error(w, "body read failed", http.StatusBadRequest)
			return
		}
		forwarded <- string(body)
		w.Header().Set("Content-Type", "text/plain")
		if _, e := io.WriteString(w, "ok"); e != nil {
			return
		}
	}))
	defer up.Close()
	// Pool 4: one body-wait share per connection, two per client address.
	a := managedWaitTestFixture(t, up.URL, 4, managedSignatureOptions{Mode: "observe"})
	public := httptest.NewServer(http.HandlerFunc(a.Public))
	t.Cleanup(public.Close)
	addr := public.Listener.Addr().String()
	waiting := make([]*http1TestConn, 0, 2)
	for i := 0; i < 2; i++ {
		conn := dialManagedHTTP1Conn(t, addr, "127.0.0.1")
		conn.write(t, "POST /webhook HTTP/1.1\r\nHost: managed.test\r\nUser-Agent: browser\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n")
		waiting = append(waiting, conn)
	}
	if !awaitManagedWaitHeld(t, a, 2) {
		t.Fatalf("slow bodies did not fill the client share: %d held", managedWaitHeld(a))
	}
	request, e := http.NewRequestWithContext(context.Background(), http.MethodPost, public.URL+"/webhook", strings.NewReader("message=hi"))
	if e != nil {
		t.Fatal(e)
	}
	request.Host = "managed.test"
	request.Header.Set("User-Agent", "browser")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, e := public.Client().Do(request)
	if e != nil {
		t.Fatal(e)
	}
	if e := drainHTTPResponse(response); e != nil {
		t.Fatal(e)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("Observe request past the body-wait bound answered %d, want 200", response.StatusCode)
	}
	event := managedAccessEvent(t, a, response.Header.Get("X-Request-ID"))
	if event.managed.Inspection != "busy" {
		t.Fatalf("Observe request past the body-wait bound recorded inspection %q, want busy", event.managed.Inspection)
	}
	select {
	case body := <-forwarded:
		if body != "message=hi" {
			t.Fatalf("forwarded body = %q, want message=hi", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("busy Observe request never reached the upstream")
	}
	for _, conn := range waiting {
		conn.close()
	}
	awaitManagedWaitIdle(t, a)
	assertManagedWaitQuotaEmpty(t, a)
}

// TestManagedBodyWaitEndedStreamReturnsShare pins that an HTTP/2 stream that
// already ended returns its share on the immediate end of the body, so the
// connection's share is free again for the next open stream.
func TestManagedBodyWaitEndedStreamReturnsShare(t *testing.T) {
	up := managedWaitTestUpstream(t)
	defer up.Close()
	// Pool 4: one body-wait share per connection, two per client address.
	a := managedWaitTestFixture(t, up.URL, 4)
	addr := startManagedH2TestServer(t, a)
	conn := dialManagedH2Conn(t, addr, "127.0.0.1")
	for i := 0; i < 3; i++ {
		stream := conn.openEndedStream(managedH2Fields("GET", "/resource-exhaustion/legit?status=ok"))
		if code, ok := conn.waitStatus(stream, 5*time.Second); !ok || code != http.StatusOK {
			t.Fatalf("ended-stream request answered %d (received %v)", code, ok)
		}
		if held := managedWaitHeld(a); held != 0 {
			t.Fatalf("ended stream left %d body-wait shares held", held)
		}
	}
	conn.openStream(managedH2SlowFields("0"))
	if !awaitManagedWaitHeld(t, a, 1) {
		t.Fatalf("open stream did not take the connection's body-wait share after ended streams")
	}
	conn.close()
	awaitManagedWaitIdle(t, a)
	assertManagedWaitQuotaEmpty(t, a)
}
