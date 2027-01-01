package app

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNormalizeWebsocketSettings(t *testing.T) {
	got, err := normalizeWebsocket(&websocketSettings{Mode: "observe", AllowedOrigins: []string{"HTTPS://Example.COM:443", "https://example.com", "http://[2001:db8::1]:8080"}})
	if err != nil {
		t.Fatal(err)
	}
	if !got.allows() || got.MaxMessageBytes != websocketDefaultMessageBytes || got.MaxMessagesPerSecond != websocketDefaultMessagesPerSecond || got.MaxOpenPerClient != websocketDefaultOpenPerClient {
		t.Fatalf("defaults wrong: %+v", got)
	}
	wantOrigins := []string{"http://[2001:db8::1]:8080", "https://example.com"}
	if len(got.AllowedOrigins) != 2 || got.AllowedOrigins[0] != wantOrigins[0] || got.AllowedOrigins[1] != wantOrigins[1] {
		t.Fatalf("origins = %v", got.AllowedOrigins)
	}
	for _, bad := range []websocketSettings{
		{Mode: "sometimes"},
		{Mode: "observe", MaxMessageBytes: 10},
		{Mode: "observe", MaxMessagesPerSecond: -1},
		{Mode: "observe", MaxOpenPerClient: 10001},
		{Mode: "observe", AllowedOrigins: []string{"*"}},
		{Mode: "observe", AllowedOrigins: []string{"https://example.com/path"}},
		{Mode: "observe", AllowedOrigins: []string{"ws://example.com"}},
		{Mode: "observe", AllowedOrigins: []string{"null"}},
	} {
		if _, err := normalizeWebsocket(&bad); err == nil {
			t.Fatalf("accepted invalid settings %+v", bad)
		}
	}
	allow := false
	got, err = normalizeWebsocket(&websocketSettings{Mode: "block", Allow: &allow})
	if err != nil || got.allows() {
		t.Fatalf("explicit refuse lost: %+v %v", got, err)
	}
}

func TestCompileWebsocketModeCapping(t *testing.T) {
	cfg := &websocketSettings{Mode: "block"}
	if got, err := compileWebsocket(cfg, "observe"); err != nil || got == nil || got.Mode != "observe" {
		t.Fatalf("policy observe did not cap block: %+v %v", got, err)
	}
	if got, err := compileWebsocket(cfg, "off"); err != nil || got != nil {
		t.Fatalf("policy off kept websocket control: %+v %v", got, err)
	}
	if got, err := compileWebsocket(nil, "block"); err != nil || got != nil {
		t.Fatalf("absent block must stay off for existing policies: %+v %v", got, err)
	}
}

func TestWebsocketParserFramesAndFragments(t *testing.T) {
	p := newWSFrameParser(100, false)
	data := append(clientFrame(0x80, 1, []byte("hello")), clientFrame(0x80, 9, []byte("ping"))...)
	data = append(data, clientFrame(0, 1, []byte("frag"))...)
	data = append(data, clientFrame(0x80, 0, []byte("ment"))...)
	data = append(data, clientFrame(0x80, 8, nil)...)
	var starts, dataBytes, closes int
	for _, event := range p.feed(data) {
		switch event.kind {
		case wsEventMessageStart:
			starts++
		case wsEventData:
			dataBytes += int(event.bytes)
		case wsEventClientClose:
			closes++
		case wsEventMessage:
			// Complete message events carry no extra framing counters here.
		case wsEventProtocolError, wsEventTooLarge:
			t.Fatalf("unexpected parser event %v", event.kind)
		}
	}
	if starts != 2 || dataBytes != len("hellofragment") || closes != 1 {
		t.Fatalf("starts=%d bytes=%d closes=%d", starts, dataBytes, closes)
	}
	bad := newWSFrameParser(100, false)
	data = clientFrame(0x80, 1, []byte("x"))
	data[1] &^= 0x80 // unmasked client frame
	events := bad.feed(data)
	if len(events) == 0 || events[0].kind != wsEventProtocolError {
		t.Fatalf("unmasked frame not refused: %+v", events)
	}
}

func clientFrame(flags byte, opcode byte, payload []byte) []byte {
	mask := []byte{0x12, 0x34, 0x56, 0x78}
	out := []byte{flags | opcode}
	switch {
	case len(payload) <= 125:
		out = append(out, 0x80|byte(len(payload)))
	case len(payload) <= 65535:
		out = append(out, 0x80|126, byte(len(payload)>>8), byte(len(payload)))
	default:
		out = append(out, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(len(payload)))
		out = append(out, ext[:]...)
	}
	out = append(out, mask...)
	for i, b := range payload {
		out = append(out, b^mask[i%4])
	}
	return out
}

func websocketEchoUpstream(seenOrigin chan<- string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				return
			}
		}()
		if seenOrigin != nil {
			seenOrigin <- r.Header.Get("Origin")
		}
		if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"); err != nil {
			return
		}
		if err := brw.Flush(); err != nil {
			return
		}
		// Discard client frames until the connection closes. The test client
		// supplies valid masked frames; this sides stays quiet so close frames
		// written by the gateway are unambiguous to read.
		if _, err := io.Copy(io.Discard, conn); err != nil && !errors.Is(err, net.ErrClosed) {
			return
		}
	}
}

func websocketTestApp(t *testing.T, settings *compiledWebsocket, upstream http.Handler) (*App, string) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	target, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := compileProtection(defaultProtection())
	if err != nil {
		t.Fatal(err)
	}
	policy.websocket = settings
	policy.budgetScope = 1
	a := &App{access: make(chan accessEvent, 32)}
	a.active.Store(&snapshot{routes: map[string]*route{"ws.test": {site: Site{ID: 1}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "WS", Priority: 10000, Protection: policy}}}})
	front := httptest.NewServer(http.HandlerFunc(a.Public))
	t.Cleanup(front.Close)
	return a, front.URL
}

func openWebsocket(t *testing.T, base, origin string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(context.Background(), "tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestConn(t, conn) })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := "GET /socket HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	if origin != "" {
		request += "Origin: " + origin + "\r\n"
	}
	request += "\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	status := resp.StatusCode
	defer resp.Body.Close()
	return conn, reader, status
}

func closeTestConn(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func waitAccessLog(t *testing.T, a *App) accessEvent {
	t.Helper()
	select {
	case event := <-a.access:
		return event
	case <-time.After(3 * time.Second):
		t.Fatal("access row not written")
	}
	return accessEvent{}
}

func TestWebsocketHandshakeRefuseAndOrigin(t *testing.T) {
	seen := make(chan string, 4)
	app, base := websocketTestApp(t, &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: []string{"https://app.example.com"}, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}, websocketEchoUpstream(seen))
	conn, _, status := openWebsocket(t, base, "https://evil.example.net")
	if status != http.StatusForbidden {
		t.Fatalf("cross-origin upgrade = %d", status)
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if !event.blocked || event.websocket == nil || event.websocket.CloseReason != "origin_denied" {
		t.Fatalf("refusal log wrong: %+v ws=%+v", event.signals, event.websocket)
	}
	conn, _, status = openWebsocket(t, base, "https://app.example.com")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("allowed origin upgrade = %d", status)
	}
	closeTestConn(t, conn)
	event = waitAccessLog(t, app)
	if event.websocket == nil || !event.websocket.Opened || event.websocket.CloseReason == "origin_denied" {
		t.Fatalf("open socket log wrong: %+v", event.websocket)
	}
	explicit := &compiledWebsocket{Mode: "observe", Allow: false, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app2, base2 := websocketTestApp(t, explicit, websocketEchoUpstream(seen))
	conn2, _, status2 := openWebsocket(t, base2, "https://ws.test")
	if status2 != http.StatusSwitchingProtocols {
		t.Fatalf("observe refusal should allow upgrade: %d", status2)
	}
	closeTestConn(t, conn2)
	event = waitAccessLog(t, app2)
	if !strings.Contains(strings.Join(event.signals, ","), "websocket_refused_would_block") {
		t.Fatalf("observe refusal signal missing: %v", event.signals)
	}
}

func TestWebsocketOriginForwardedUnchanged(t *testing.T) {
	seen := make(chan string, 1)
	_, base := websocketTestApp(t, &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}, websocketEchoUpstream(seen))
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("same-origin upgrade = %d", status)
	}
	defer closeTestConn(t, conn)
	select {
	case got := <-seen:
		if got != "http://ws.test" {
			t.Fatalf("Origin forwarded as %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive request")
	}
}

func readCloseFrame(t *testing.T, reader *bufio.Reader) uint16 {
	t.Helper()
	for frames := 0; frames < 16; frames++ {
		header := make([]byte, 2)
		if _, err := io.ReadFull(reader, header); err != nil {
			t.Fatalf("reading frame: %v", err)
		}
		length := uint64(header[1] & 0x7f)
		switch header[1] & 0x7f {
		case 126:
			ext := make([]byte, 2)
			if _, err := io.ReadFull(reader, ext); err != nil {
				t.Fatal(err)
			}
			length = uint64(binary.BigEndian.Uint16(ext))
		case 127:
			ext := make([]byte, 8)
			if _, err := io.ReadFull(reader, ext); err != nil {
				t.Fatal(err)
			}
			length = binary.BigEndian.Uint64(ext)
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(reader, payload); err != nil {
			t.Fatalf("reading frame payload: %v", err)
		}
		if header[0]&0x0f != 8 {
			continue
		}
		if len(payload) < 2 {
			t.Fatal("close frame missing code")
		}
		return binary.BigEndian.Uint16(payload[:2])
	}
	t.Fatal("no close frame seen")
	return 0
}

func TestWebsocketMessageSizeAndRateLimits(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 1024, MaxMessagesPerSecond: 2, MaxOpenPerClient: 10}
	app, base := websocketTestApp(t, settings, websocketEchoUpstream(nil))
	conn, reader, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if _, err := conn.Write(clientFrame(0, 1, make([]byte, 600))); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(clientFrame(0x80, 0, make([]byte, 500))); err != nil {
		t.Fatal(err)
	}
	if code := readCloseFrame(t, reader); code != 1009 {
		t.Fatalf("oversize close code = %d", code)
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.websocket == nil || event.websocket.CloseReason != "message too large" || !strings.Contains(strings.Join(event.signals, ","), "websocket_message_too_large") {
		t.Fatalf("oversize log wrong: ws=%+v signals=%v", event.websocket, event.signals)
	}

	rate := &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 1024, MaxMessagesPerSecond: 2, MaxOpenPerClient: 10}
	app2, base2 := websocketTestApp(t, rate, websocketEchoUpstream(nil))
	conn2, reader2, status2 := openWebsocket(t, base2, "http://ws.test")
	if status2 != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status2)
	}
	for i := 0; i < 3; i++ {
		if _, err := conn2.Write(clientFrame(0x80, 1, []byte("hi"))); err != nil {
			t.Fatal(err)
		}
	}
	if code := readCloseFrame(t, reader2); code != 1008 {
		t.Fatalf("rate close code = %d", code)
	}
	closeTestConn(t, conn2)
	event = waitAccessLog(t, app2)
	if event.websocket == nil || event.websocket.CloseReason != "message rate exceeded" || event.websocket.Messages != 3 {
		t.Fatalf("rate log wrong: %+v", event.websocket)
	}
}

func TestWebsocketOpenSocketLimitReleases(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 1}
	app, base := websocketTestApp(t, settings, websocketEchoUpstream(nil))
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("first upgrade = %d", status)
	}
	conn2, _, status2 := openWebsocket(t, base, "http://ws.test")
	if status2 != http.StatusTooManyRequests {
		t.Fatalf("second upgrade = %d", status2)
	}
	closeTestConn(t, conn2)
	event := waitAccessLog(t, app)
	if event.websocket == nil || event.websocket.CloseReason != "limit_exceeded" {
		t.Fatalf("limit refusal not logged: %+v", event.websocket)
	}
	closeTestConn(t, conn)
	waitAccessLog(t, app)
	deadline := time.Now().Add(time.Second)
	for {
		app.websockets.mu.Lock()
		empty := len(app.websockets.buckets) == 0
		app.websockets.mu.Unlock()
		if empty {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket lease leaked")
		}
		time.Sleep(5 * time.Millisecond)
	}
	conn3, _, status3 := openWebsocket(t, base, "http://ws.test")
	if status3 != http.StatusSwitchingProtocols {
		t.Fatalf("lease not reusable: %d", status3)
	}
	closeTestConn(t, conn3)
	waitAccessLog(t, app)
}

func TestWebsocketCloseCountsAndReason(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketTestApp(t, settings, websocketEchoUpstream(nil))
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if _, err := conn.Write(clientFrame(0x80, 1, []byte("hello secret message"))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Write(clientFrame(0x80, 8, []byte{0x03, 0xe8})); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.websocket == nil {
		t.Fatal("missing websocket summary")
	}
	if !event.websocket.Opened || event.websocket.CloseReason != "client_close" || event.websocket.Messages != 1 || event.websocket.Bytes != int64(len("hello secret message")) {
		t.Fatalf("summary = %+v", event.websocket)
	}
	for _, signal := range event.signals {
		if strings.Contains(signal, "secret") {
			t.Fatal("message content leaked into signals")
		}
	}
}

func TestNewPolicyWebsocketDefaults(t *testing.T) {
	created := policySpecInput{Name: "New"}
	applyNewPolicyWebsocketDefaults(&created)
	if created.Websocket == nil || created.Websocket.Mode != "observe" {
		t.Fatalf("new policy defaults = %+v", created.Websocket)
	}
	compiled, err := compileWebsocket(created.Websocket, "observe")
	if err != nil || compiled == nil || compiled.Mode != "observe" || !compiled.Allow || compiled.AllowedOrigins == nil {
		t.Fatalf("compiled new policy websocket = %+v %v", compiled, err)
	}
	if _, err := validateCachedWebsocket(compiled); err != nil {
		t.Fatalf("compiled websocket did not validate: %v", err)
	}
}

func TestInheritSaveWebsocket(t *testing.T) {
	stored := policySpec{Websocket: defaultWebsocketSettings()}
	input := policySpecInput{Name: "Edit"}
	inheritSaveWebsocket(&input, &stored)
	if input.Websocket == nil || input.Websocket.Mode != "observe" {
		t.Fatalf("omitted block did not inherit stored: %+v", input.Websocket)
	}
	none := policySpecInput{Name: "Legacy"}
	inheritSaveWebsocket(&none, &policySpec{})
	if none.Websocket != nil {
		t.Fatal("existing policy gained a block")
	}
	off := policySpecInput{Websocket: &websocketSettings{Mode: "off"}}
	inheritSaveWebsocket(&off, &stored)
	if off.Websocket.Mode != "off" {
		t.Fatalf("explicit mode changed: %+v", off.Websocket)
	}
}

func TestWebsocketObserveLimitsRecordWithoutClosing(t *testing.T) {
	settings := &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 1024, MaxMessagesPerSecond: 1, MaxOpenPerClient: 10}
	app, base := websocketTestApp(t, settings, websocketEchoUpstream(nil))
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if _, err := conn.Write(clientFrame(0x80, 1, make([]byte, 1025))); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(clientFrame(0x80, 1, []byte("one"))); err != nil {
		t.Fatal(err)
	}
	// Observe keeps the socket open: no close frame or EOF arrives.
	if err := conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	probe := make([]byte, 1)
	if _, err := conn.Read(probe); err == nil {
		t.Fatal("observe closed the socket")
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("observe socket closed: %v", err)
		}
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	joined := strings.Join(event.signals, ",")
	if event.websocket == nil || !event.websocket.Opened || !strings.Contains(joined, "websocket_message_size_would_close") || !strings.Contains(joined, "websocket_rate_would_close") {
		t.Fatalf("observe signals wrong: ws=%+v signals=%v", event.websocket, event.signals)
	}
}

func countSignal(signals []string, name string) int {
	count := 0
	for _, signal := range signals {
		if signal == name {
			count++
		}
	}
	return count
}

// Observe-mode handshake signals are recorded once on the access row: the
// refusal and over-cap paths record on the session, and finishWebsocket folds
// them into the request rather than the row carrying each twice.
func TestWebsocketObserveHandshakeSignalsRecordedOnce(t *testing.T) {
	refusing := &compiledWebsocket{Mode: "observe", Allow: false, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketTestApp(t, refusing, websocketEchoUpstream(nil))
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("observe refusal should allow upgrade: %d", status)
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if got := countSignal(event.signals, "websocket_refused_would_block"); got != 1 {
		t.Fatalf("observe refusal recorded %d times, want once: %v", got, event.signals)
	}

	limited := &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 1}
	app2, base2 := websocketTestApp(t, limited, websocketEchoUpstream(nil))
	held, _, heldStatus := openWebsocket(t, base2, "http://ws.test")
	if heldStatus != http.StatusSwitchingProtocols {
		t.Fatalf("first upgrade = %d", heldStatus)
	}
	defer closeTestConn(t, held)
	second, _, secondStatus := openWebsocket(t, base2, "http://ws.test")
	if secondStatus != http.StatusSwitchingProtocols {
		t.Fatalf("observe over-cap upgrade should allow: %d", secondStatus)
	}
	closeTestConn(t, second)
	event = waitAccessLog(t, app2)
	if got := countSignal(event.signals, "websocket_limit_exceeded"); got != 1 {
		t.Fatalf("observe over-cap recorded %d times, want once: %v", got, event.signals)
	}
}
