package app

import (
	"encoding/json"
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

func websocketExtensionUpstream(extensions string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				return
			}
		}()
		header := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
		if extensions != "" {
			header += "Sec-WebSocket-Extensions: " + extensions + "\r\n"
		}
		if _, err := brw.WriteString(header + "\r\n"); err != nil {
			return
		}
		if err := brw.Flush(); err != nil {
			return
		}
		if _, err := io.Copy(io.Discard, conn); err != nil && !errors.Is(err, net.ErrClosed) {
			return
		}
	}
}

func websocketServerWithUpstream(t *testing.T, settings *compiledWebsocket, rules []compiledRule, upstream http.HandlerFunc) (*App, string) {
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
	a := &App{access: make(chan accessEvent, 32), managedSlots: make(chan struct{}, 64)}
	a.active.Store(&snapshot{routes: map[string]*route{"ws.test": {site: Site{ID: 1}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "WS", Priority: 10000, Protection: policy, Rules: rules}}}})
	front := httptest.NewServer(http.HandlerFunc(a.Public))
	t.Cleanup(front.Close)
	return a, front.URL
}

func TestWebsocketCompressedMessageInspected(t *testing.T) {
	rule, err := compileRule(probeRule("websocket_message", "", "contains", "wstoken"))
	if err != nil {
		t.Fatal(err)
	}
	rule.ID = 7010
	rule.Expires = time.Now().Add(time.Hour)
	settings := &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 4096, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketServerWithUpstream(t, settings, []compiledRule{rule}, websocketExtensionUpstream("permessage-deflate; client_no_context_takeover"))
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	compressed := compressClientMessage(t, []byte("hello wstoken from a compressed frame"))
	frame := clientFrame(0x80, 1, compressed)
	frame[0] |= 0x40
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.websocket == nil || event.websocket.FullChecks != 1 || event.websocket.MatchedMessages != 1 || event.websocket.Unchecked != 0 {
		t.Fatalf("compressed inspection summary = %+v signals=%v", event.websocket, event.signals)
	}
	if !strings.Contains(strings.Join(event.signals, ","), "websocket_message_would_block") {
		t.Fatalf("compressed message match signal missing: %v", event.signals)
	}
}

func TestWebsocketUnpackedLimitRecorded(t *testing.T) {
	settings := &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 1024, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketExtensionUpstreamApp(t, settings, nil, "permessage-deflate")
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	compressed := compressClientMessage(t, []byte(strings.Repeat("a", 4096)))
	frame := clientFrame(0x80, 1, compressed)
	frame[0] |= 0x40
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.websocket == nil || event.websocket.Unchecked != 1 || event.websocket.FullChecks != 0 {
		t.Fatalf("unpacked limit summary = %+v", event.websocket)
	}
	if !strings.Contains(strings.Join(event.signals, ","), "websocket_message_unpacked_would_close") {
		t.Fatalf("unpacked limit signal missing: %v", event.signals)
	}
}

func websocketExtensionUpstreamApp(t *testing.T, settings *compiledWebsocket, rules []compiledRule, extensions string) (*App, string) {
	return websocketServerWithUpstream(t, settings, rules, websocketExtensionUpstream(extensions))
}

func websocketManagedApp(t *testing.T, settings *compiledWebsocket) (*App, string) {
	t.Helper()
	set, err := bundledSignatureSet()
	if err != nil {
		t.Fatal(err)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	runtime, validated, err := testRuntimeFor(set, options, nil)
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(websocketEchoUpstream(nil))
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
	a := &App{access: make(chan accessEvent, 32), managedSlots: make(chan struct{}, 64), engines: newEngineCache(1 << 30)}
	a.engines.ownsRuntimes = false
	a.engines.install("ws-e2e", runtime, engineEstimate(&set))
	binding := compiledPolicyBinding{ID: 1, Name: "WS", Priority: 10000, Protection: policy, ManagedKey: "ws-e2e", ManagedSet: &set, ManagedOptions: validated}
	a.active.Store(&snapshot{routes: map[string]*route{"ws.test": {site: Site{ID: 1}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {binding}}})
	front := httptest.NewServer(http.HandlerFunc(a.Public))
	t.Cleanup(front.Close)
	return a, front.URL
}

func TestWebsocketSignatureMatchOnAccessRow(t *testing.T) {
	settings := &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketManagedApp(t, settings)
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if _, err := conn.Write(clientFrame(0x80, 1, []byte("<script>alert(document.cookie)</script>"))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.blocked {
		t.Fatal("observe signature match blocked the socket")
	}
	if event.websocket == nil || event.websocket.FullChecks != 1 || event.websocket.MatchedMessages != 1 || event.websocket.Unchecked != 0 {
		t.Fatalf("managed summary = %+v", event.websocket)
	}
	if len(event.managed.RuleIDs) == 0 || event.managed.Matches == 0 {
		t.Fatalf("managed match not recorded: %+v", event.managed)
	}
	foundField := false
	for _, field := range event.managed.Decoded {
		if field.Field == "ARGS:websocket_message" && len(field.RuleIDs) > 0 {
			foundField = true
		}
	}
	if !foundField {
		t.Fatalf("managed decoded evidence missing: %+v", event.managed.Decoded)
	}
	if !strings.Contains(strings.Join(event.signals, ","), "websocket_message_would_block") {
		t.Fatalf("managed match signal missing: %v", event.signals)
	}
	raw, err := json.Marshal(struct {
		Managed managedSignatureResult `json:"managed"`
		WS      *websocketLog          `json:"websocket"`
	}{event.managed, event.websocket})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "document.cookie") {
		t.Fatalf("message content leaked into evidence: %s", raw)
	}
}

func TestWebsocketMatchMergeIntoManagedResult(t *testing.T) {
	flow := &requestFlow{managedResult: managedSignatureResult{RuleIDs: []int{900001}}}
	flow.mergeWebsocketMatches(websocketMatchState{
		ruleIDs: map[int]bool{942100: true},
		decoded: []decodedField{{Field: "ARGS:json.text", Chain: []string{"websocket_json"}, RuleIDs: []int{942100}}},
		targets: map[int][]string{942100: {"ARGS:json.text"}},
		custom:  []RuleResult{{RuleID: 7001, Action: "block", Result: "matched"}},
	})
	if len(flow.managedResult.RuleIDs) != 2 || flow.managedResult.RuleIDs[0] != 900001 || flow.managedResult.RuleIDs[1] != 942100 || flow.managedResult.Matches != 2 {
		t.Fatalf("rule ids not merged: %+v", flow.managedResult)
	}
	if len(flow.managedResult.Decoded) != 1 || flow.managedResult.Targets[942100][0] != "ARGS:json.text" || !flow.managedResult.TargetsUntrusted {
		t.Fatalf("decoded evidence not merged: %+v", flow.managedResult)
	}
	if len(flow.results) != 1 || flow.results[0].RuleID != 7001 {
		t.Fatalf("custom rule results not merged: %+v", flow.results)
	}
}
