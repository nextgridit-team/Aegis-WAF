package app

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// websocketCaptureUpstream accepts the upgrade and reports every client byte
// it receives, so a test can see whether a message reached the upstream.
func websocketCaptureUpstream(received chan<- []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				return
			}
		}()
		if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			return
		}
		if err := brw.Flush(); err != nil {
			return
		}
		buf := make([]byte, 4096)
		for {
			n, readErr := conn.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				select {
				case received <- chunk:
				default:
				}
			}
			if readErr != nil {
				return
			}
		}
	}
}

func websocketBlockMatchRule(t *testing.T) compiledRule {
	t.Helper()
	rule, err := compileRule(probeRule("websocket_message", "", "contains", "wstoken"))
	if err != nil {
		t.Fatal(err)
	}
	rule.ID = 7001
	rule.Expires = time.Now().Add(time.Hour)
	return rule
}

func TestWebsocketBlockMessageMatchClosesAndLogsBlocked(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketInspectApp(t, settings, []compiledRule{websocketBlockMatchRule(t)}, nil)
	conn, reader, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(clientFrame(0x80, 1, []byte("hello wstoken <b>"))); err != nil {
		t.Fatal(err)
	}
	if code := readCloseFrame(t, reader); code != 1008 {
		t.Fatalf("message match close code = %d", code)
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if !event.blocked {
		t.Fatal("message match close not logged as blocked")
	}
	if event.websocket == nil || !event.websocket.Opened || event.websocket.CloseReason != "message blocked" || event.websocket.MatchedMessages != 1 {
		t.Fatalf("websocket summary = %+v", event.websocket)
	}
	joined := strings.Join(event.signals, ",")
	if !strings.Contains(joined, "websocket_message_blocked") || strings.Contains(joined, "websocket_message_would_block") {
		t.Fatalf("block match signals wrong: %v", event.signals)
	}
	found := false
	for _, result := range event.results {
		if result.RuleID == 7001 && result.Result == "matched" {
			found = true
		}
	}
	if !found {
		t.Fatalf("custom rule match not recorded: %+v", event.results)
	}
}

func TestWebsocketBlockHoldsFragmentedMessageBeforeDelivery(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	received := make(chan []byte, 8)
	app, base := websocketServerWithUpstream(t, settings, []compiledRule{websocketBlockMatchRule(t)}, websocketCaptureUpstream(received))
	conn, reader, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(clientFrame(0, 1, []byte("hello "))); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		t.Fatalf("first fragment delivered before the message was inspected: %q", got)
	case <-time.After(150 * time.Millisecond):
	}
	if _, err := conn.Write(clientFrame(0x80, 0, []byte("wstoken <b>"))); err != nil {
		t.Fatal(err)
	}
	if code := readCloseFrame(t, reader); code != 1008 {
		t.Fatalf("fragmented match close code = %d", code)
	}
	select {
	case got := <-received:
		t.Fatalf("blocked message bytes reached the upstream: %q", got)
	case <-time.After(150 * time.Millisecond):
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if !event.blocked || event.websocket == nil || event.websocket.CloseReason != "message blocked" {
		t.Fatalf("blocked fragmented message log wrong: blocked=%v ws=%+v", event.blocked, event.websocket)
	}

	allowed, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("allowed upgrade = %d", status)
	}
	defer closeTestConn(t, allowed)
	if _, err := allowed.Write(clientFrame(0x80, 1, []byte("ordinary chatter"))); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if len(got) == 0 {
			t.Fatal("empty upstream delivery")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("allowed message was not delivered")
	}
}

func TestWebsocketBlockMalformedFramesClose(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketTestApp(t, settings, websocketEchoUpstream(nil))
	conn, reader, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	unmasked := clientFrame(0x80, 1, []byte("x"))
	unmasked[1] &^= 0x80
	if _, err := conn.Write(unmasked); err != nil {
		t.Fatal(err)
	}
	if code := readCloseFrame(t, reader); code != 1002 {
		t.Fatalf("unmasked frame close code = %d", code)
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if !event.blocked || event.websocket == nil || event.websocket.CloseReason != "protocol error" || !strings.Contains(strings.Join(event.signals, ","), "websocket_protocol_error") {
		t.Fatalf("blocked malformed frame log wrong: blocked=%v ws=%+v signals=%v", event.blocked, event.websocket, event.signals)
	}

	app2, base2 := websocketTestApp(t, settings, websocketEchoUpstream(nil))
	conn2, reader2, status2 := openWebsocket(t, base2, "http://ws.test")
	if status2 != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status2)
	}
	if err := conn2.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn2.Write(clientFrame(0x80, 1, []byte{0xff, 0xfe})); err != nil {
		t.Fatal(err)
	}
	if code := readCloseFrame(t, reader2); code != 1007 {
		t.Fatalf("invalid UTF-8 close code = %d", code)
	}
	closeTestConn(t, conn2)
	event2 := waitAccessLog(t, app2)
	if !event2.blocked || event2.websocket == nil || event2.websocket.CloseReason != "invalid payload" || event2.websocket.Unchecked != 1 {
		t.Fatalf("blocked invalid payload log wrong: blocked=%v ws=%+v", event2.blocked, event2.websocket)
	}
}

func TestWebsocketObserveMalformedFrameRecorded(t *testing.T) {
	settings := &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketTestApp(t, settings, websocketEchoUpstream(nil))
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	unmasked := clientFrame(0x80, 1, []byte("x"))
	unmasked[1] &^= 0x80
	if _, err := conn.Write(unmasked); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	probe := make([]byte, 1)
	if _, err := conn.Read(probe); err == nil {
		t.Fatal("observe malformed frame closed the socket")
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("observe malformed frame closed the socket: %v", err)
		}
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.blocked || event.websocket == nil || !strings.Contains(strings.Join(event.signals, ","), "websocket_protocol_error") {
		t.Fatalf("observe malformed frame not recorded: blocked=%v ws=%+v signals=%v", event.blocked, event.websocket, event.signals)
	}
}

func TestWebsocketBlockInspectionFailuresClose(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ws.test/socket", nil)
	budget := &websocketSession{settings: compiledWebsocket{Mode: "block"}, inspector: &websocketInspector{request: request}}
	budget.checkWindow = websocketWorkWindow{second: now.Unix(), used: websocketSocketCheckWork}
	if violation := budget.inspectTextMessageAt([]byte("suspicious <tag>"), now); violation == nil || violation.code != 1008 || violation.reason != "inspection budget exceeded" {
		t.Fatalf("budget violation = %+v", violation)
	}
	if snap := budget.snapshot(); snap.Unchecked != 1 || snap.FullChecks != 0 || !websocketContainsSignal(budget.takeSignals(), "websocket_inspection_budget_exceeded") {
		t.Fatalf("budget summary = %+v signals=%v", snap, budget.takeSignals())
	}

	unavailable := &websocketSession{settings: compiledWebsocket{Mode: "block"}, inspector: &websocketInspector{signatureConfigured: true, runtime: nil, request: request, ip: netip.MustParseAddr("203.0.113.9")}}
	if violation := unavailable.inspectTextMessageAt([]byte("suspicious <tag>"), now); violation == nil || violation.code != 1011 || violation.reason != "inspection unavailable" {
		t.Fatalf("unavailable violation = %+v", violation)
	}
	if snap := unavailable.snapshot(); snap.Unchecked != 1 || snap.FullChecks != 1 || !websocketContainsSignal(unavailable.takeSignals(), "websocket_inspection_unavailable") {
		t.Fatalf("unavailable summary = %+v signals=%v", snap, unavailable.takeSignals())
	}

	limited := &websocketSession{settings: compiledWebsocket{Mode: "block"}, inspector: &websocketInspector{request: request}}
	large := append([]byte("<"), bytes.Repeat([]byte("a"), websocketInspectMaxBytes)...)
	if violation := limited.inspectTextMessageAt(large, now); violation == nil || violation.code != 1009 || violation.reason != "inspection limit" {
		t.Fatalf("limited violation = %+v", violation)
	}
	if snap := limited.snapshot(); snap.Unchecked != 1 || !websocketContainsSignal(limited.takeSignals(), "websocket_inspection_limit") {
		t.Fatalf("limited summary = %+v signals=%v", snap, limited.takeSignals())
	}

	observe := &websocketSession{settings: compiledWebsocket{Mode: "observe"}, inspector: &websocketInspector{signatureConfigured: true, runtime: nil, request: request, ip: netip.MustParseAddr("203.0.113.9")}}
	if violation := observe.inspectTextMessageAt([]byte("suspicious <tag>"), now); violation != nil {
		t.Fatalf("observe inspection failure closed the socket: %+v", violation)
	}
	if snap := observe.snapshot(); snap.Unchecked != 1 || !websocketContainsSignal(observe.takeSignals(), "websocket_inspection_unavailable") {
		t.Fatalf("observe failure not recorded: %+v", snap)
	}
}

func TestWebsocketBlockHoldTimeoutClosesSocket(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	session := &websocketSession{settings: compiledWebsocket{Mode: "block", MaxMessageBytes: 65536, MaxMessagesPerSecond: 100}, started: time.Now()}
	conn := newWebsocketConn(server, session)
	conn.holdLimit = 60 * time.Millisecond
	readErr := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1024))
		readErr <- err
	}()
	if _, err := client.Write(clientFrame(0, 1, []byte("hello"))); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if code := readCloseFrame(t, bufio.NewReader(client)); code != 1008 {
		t.Fatalf("hold timeout close code = %d", code)
	}
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("held read did not fail")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held read did not end after close")
	}
	if snap := session.snapshot(); snap.CloseReason != "message hold timeout" || !session.isBlocked() || !websocketContainsSignal(session.takeSignals(), "websocket_message_hold_timeout") {
		t.Fatalf("hold timeout summary = %+v signals=%v", snap, session.takeSignals())
	}
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestWebsocketBlockHeldByteCapCloses(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	session := &websocketSession{settings: compiledWebsocket{Mode: "block", MaxMessageBytes: 1024, MaxMessagesPerSecond: 100}, started: time.Now()}
	conn := newWebsocketConn(server, session)
	conn.holdLimit = time.Minute
	frames := clientFrame(0, 1, []byte("a"))
	for len(frames) <= websocketBlockHoldBytes(1024) {
		frames = append(frames, clientFrame(0, 0, nil)...)
	}
	go func() {
		if _, err := client.Write(frames); err != nil {
			return
		}
	}()
	readErr := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1024))
		readErr <- err
	}()
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if code := readCloseFrame(t, bufio.NewReader(client)); code != 1008 {
		t.Fatalf("hold cap close code = %d", code)
	}
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("held read did not fail")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held read did not end after close")
	}
	if snap := session.snapshot(); snap.CloseReason != "message hold limit exceeded" || !session.isBlocked() || !websocketContainsSignal(session.takeSignals(), "websocket_hold_limit_exceeded") {
		t.Fatalf("hold cap summary = %+v signals=%v", snap, session.takeSignals())
	}
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
