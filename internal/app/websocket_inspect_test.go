package app

import (
	"bytes"
	"compress/flate"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestWebsocketDeflateDecodeAndUnpackedBound(t *testing.T) {
	plain := []byte("select * from users where name = 'bob'")
	compressed := compressClientMessage(t, plain)
	out, outcome := websocketInflateMessage(compressed, nil, 1024)
	if outcome != wsDeflateOK || !bytes.Equal(out, plain) {
		t.Fatalf("inflate outcome=%v out=%q", outcome, out)
	}
	if _, outcome = websocketInflateMessage(compressed, nil, len(plain)-1); outcome != wsDeflateTooLarge {
		t.Fatalf("unpacked limit not enforced: %v", outcome)
	}
	window := websocketNextDeflateWindow(nil, plain)
	second := []byte("select password from staff where id = 1")
	compressed2 := compressClientMessageWithDict(t, second, window)
	decoded, outcome := websocketInflateMessage(compressed2, window, 1024)
	if outcome != wsDeflateOK || !bytes.Equal(decoded, second) {
		t.Fatalf("context takeover decode outcome=%v out=%q", outcome, decoded)
	}
}

// compressClientMessageWithDict compresses a second message on the same raw
// deflate stream by seeding the writer's window with the first message.
func compressClientMessageWithDict(t *testing.T, payload, dict []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer, err := flate.NewWriterDict(&buf, flate.DefaultCompression, dict)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err = writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	out := buf.Bytes()
	if len(out) >= 4 && bytes.Equal(out[len(out)-4:], []byte{0, 0, 0xff, 0xff}) {
		out = out[:len(out)-4]
	}
	return out
}

func TestWebsocketCheapCheck(t *testing.T) {
	for _, test := range []struct {
		name, message string
		plain         bool
	}{
		{name: "chat greeting", message: "hello there, how are you", plain: true},
		{name: "dashboard JSON", message: `{"type":"dashboard","cpu":42,"ok":true}`, plain: true},
		{name: "japanese chat", message: "こんにちは、みなさん", plain: true},
		{name: "xss tag", message: "<script>alert(1)</script>"},
		{name: "sqli quote", message: "1' or '1'='1"},
		{name: "sql keyword", message: "1 union select password from users"},
		{name: "fullwidth sql keyword", message: "ｕｎｉｏｎ ｓｅｌｅｃｔ ｐａｓｓｗｏｒｄ ｆｒｏｍ ｕｓｅｒｓ"},
		{name: "traversal", message: "../../etc/passwd"},
		{name: "json unicode escape", message: `{"message":"\u003cscript\u003e"}`},
		{name: "shell chain", message: "ls; cat /etc/hosts"},
		{name: "bare internal url", message: "http://169.254.169.254/latest/meta-data/"},
		{name: "command name", message: "netstat -ant"},
	} {
		if got := websocketMessagePlain([]byte(test.message)); got != test.plain {
			t.Errorf("%s: plain=%v want %v", test.name, got, test.plain)
		}
	}
}

type websocketInspectFixture struct {
	app       *App
	runtime   *managedSignatureRuntime
	options   managedSignatureOptions
	inspector *websocketInspector
}

func websocketInspectFixtureFor(t *testing.T) *websocketInspectFixture {
	t.Helper()
	a, runtime, options := advisoryRuntime(t, map[string]string{"REQUEST-942-websocket-test.conf": advisoryScoreRule(942999, "ARGS", "@contains wstoken", "", "websocket test token") + "\n"})
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ws.test/socket", nil)
	request.Header.Set("User-Agent", "browser")
	inspector := &websocketInspector{app: a, runtime: runtime, options: options, signatureConfigured: true, request: request, ip: netip.MustParseAddr("203.0.113.9"), reliable: true}
	return &websocketInspectFixture{app: a, runtime: runtime, options: options, inspector: inspector}
}

func TestWebsocketSignatureMatchAndExceptions(t *testing.T) {
	fixture := websocketInspectFixtureFor(t)
	outcome := fixture.inspector.inspect([]byte("hello wstoken world"))
	if !outcome.matched || len(outcome.ruleIDs) == 0 {
		t.Fatalf("text message signature not matched: %+v", outcome)
	}
	jsonOutcome := fixture.inspector.inspect([]byte(`{"allowed":"wstoken"}`))
	if !jsonOutcome.matched || len(jsonOutcome.decoded) == 0 || jsonOutcome.decoded[0].Field != "ARGS:json.allowed" {
		t.Fatalf("JSON field evidence wrong: %+v", jsonOutcome)
	}
	// A path-scoped exception removes the rule on the WebSocket path.
	pathException := signatureException{RuleIDs: []int{942999}, PathPrefix: "/socket"}
	if _, err := normalizeSignatureExceptions([]signatureException{pathException}); err != nil {
		t.Fatal(err)
	}
	excepted := websocketInspectFixtureFor(t)
	excepted.inspector.options.ScopedExclusions = []signatureException{pathException}
	if got := excepted.inspector.inspect([]byte("hello wstoken world")); got.matched {
		t.Fatalf("path-scoped exception did not apply: %+v", got)
	}
	// A parameter-scoped exception exempts only the named JSON field.
	fieldException := signatureException{RuleIDs: []int{942999}, PathPrefix: "/socket", Parameters: []string{"json.allowed"}}
	if _, err := normalizeSignatureExceptions([]signatureException{fieldException}); err != nil {
		t.Fatal(err)
	}
	field := websocketInspectFixtureFor(t)
	field.inspector.options.ScopedExclusions = []signatureException{fieldException}
	if got := field.inspector.inspect([]byte(`{"allowed":"wstoken"}`)); got.matched {
		t.Fatalf("JSON field exception did not apply: %+v", got)
	}
	if got := field.inspector.inspect([]byte(`{"other":"wstoken"}`)); !got.matched {
		t.Fatalf("JSON field exception widened to another field: %+v", got)
	}
}

func TestWebsocketCustomRulesForTextAndJSON(t *testing.T) {
	fixture := websocketInspectFixtureFor(t)
	textRule, err := compileRule(probeRule("websocket_message", "", "contains", "wstoken"))
	if err != nil {
		t.Fatal(err)
	}
	textRule.Expires = time.Now().Add(time.Hour)
	jsonRule, err := compileRule(probeRule("json_body", "/allowed", "equals", "wstoken"))
	if err != nil {
		t.Fatal(err)
	}
	jsonRule.Expires = time.Now().Add(time.Hour)
	fixture.inspector.rules = []compiledRule{textRule, jsonRule}
	results, matched := fixture.inspector.checkCustomRules([]byte("hello wstoken"))
	if !matched || !hasMatchedRuleResult(results) {
		t.Fatalf("text custom rule results=%+v matched=%v", results, matched)
	}
	results, matched = fixture.inspector.checkCustomRules([]byte(`{"allowed":"wstoken"}`))
	if !matched || countMatchedRuleResults(results) != 2 {
		t.Fatalf("JSON custom rules results=%+v matched=%v", results, matched)
	}
}

func websocketInspectApp(t *testing.T, settings *compiledWebsocket, rules []compiledRule, managed *compiledPolicyBinding) (*App, string) {
	t.Helper()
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
	binding := compiledPolicyBinding{ID: 1, Name: "WS", Priority: 10000, Protection: policy, Rules: rules}
	if managed != nil {
		binding.ManagedKey, binding.ManagedSet, binding.ManagedOptions = managed.ManagedKey, managed.ManagedSet, managed.ManagedOptions
	}
	a := &App{access: make(chan accessEvent, 32), managedSlots: make(chan struct{}, 64)}
	a.active.Store(&snapshot{routes: map[string]*route{"ws.test": {site: Site{ID: 1}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {binding}}})
	front := httptest.NewServer(http.HandlerFunc(a.Public))
	t.Cleanup(front.Close)
	return a, front.URL
}

func TestWebsocketMessageInspectionRecordedOnAccessRow(t *testing.T) {
	ruleText, err := compileRule(probeRule("websocket_message", "", "contains", "wstoken"))
	if err != nil {
		t.Fatal(err)
	}
	ruleText.ID = 7001
	ruleText.Expires = time.Now().Add(time.Hour)
	settings := &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketInspectApp(t, settings, []compiledRule{ruleText}, nil)
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if _, err := conn.Write(clientFrame(0x80, 1, []byte("hello wstoken <b>"))); err != nil {
		t.Fatal(err)
	}
	// Observe records the match without closing the socket.
	if err := conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	probe := make([]byte, 1)
	if _, err := conn.Read(probe); err == nil {
		t.Fatal("observe message match closed the socket")
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("observe message match closed the socket: %v", err)
		}
	}
	if _, err := conn.Write(clientFrame(0x80, 1, []byte("ordinary chatter"))); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(clientFrame(0x80, 2, []byte{0, 1, 2})); err != nil {
		t.Fatal(err)
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.blocked {
		t.Fatal("observe message match blocked the request")
	}
	if event.websocket == nil || !event.websocket.Opened || event.websocket.FullChecks != 1 || event.websocket.Unchecked != 0 || event.websocket.Binary != 1 || event.websocket.MatchedMessages != 1 {
		t.Fatalf("websocket summary = %+v", event.websocket)
	}
	if !strings.Contains(strings.Join(event.signals, ","), "websocket_message_would_block") {
		t.Fatalf("match signal missing: %v", event.signals)
	}
	found := false
	for _, result := range event.results {
		if result.RuleID == 7001 && result.Result == "matched" {
			found = true
		}
	}
	if !found {
		t.Fatalf("custom rule result missing: %+v", event.results)
	}
	raw, err := json.Marshal(event.websocket)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "wstoken") || strings.Contains(string(raw), "chatter") {
		t.Fatalf("message content leaked into summary: %s", raw)
	}
}

func TestWebsocketInvalidUTF8MessageRecorded(t *testing.T) {
	settings := &compiledWebsocket{Mode: "observe", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	app, base := websocketInspectApp(t, settings, nil, nil)
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	if _, err := conn.Write(clientFrame(0x80, 1, []byte{0xff, 0xfe})); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.websocket == nil || event.websocket.Unchecked != 1 || event.websocket.FullChecks != 0 {
		t.Fatalf("invalid UTF-8 summary = %+v", event.websocket)
	}
	if !strings.Contains(strings.Join(event.signals, ","), "websocket_protocol_error") {
		t.Fatalf("invalid UTF-8 signal missing: %v", event.signals)
	}
}

func TestWebsocketFullCheckBudgetRecordsUnchecked(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	session := &websocketSession{settings: compiledWebsocket{Mode: "observe"}}
	if !session.checkWindow.reserve(now.Unix(), 0, websocketSocketCheckWork) {
		t.Fatal("budget refused an empty reservation")
	}
	if !session.checkWindow.reserve(now.Unix(), websocketSocketCheckWork, websocketSocketCheckWork) {
		t.Fatal("budget refused a check up to the limit")
	}
	if session.checkWindow.reserve(now.Unix(), time.Millisecond, websocketSocketCheckWork) {
		t.Fatal("budget accepted a check past the limit")
	}
	if !session.checkWindow.reserve(now.Add(time.Second).Unix(), time.Millisecond, websocketSocketCheckWork) {
		t.Fatal("budget did not reset in the next second")
	}
	_ = session.snapshot()
	fullSession := &websocketSession{settings: compiledWebsocket{Mode: "observe"}, inspector: &websocketInspector{request: httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ws.test/socket", nil)}}
	fullSession.checkWindow = websocketWorkWindow{second: now.Unix(), used: websocketSocketCheckWork}
	fullSession.inspectTextMessageAt([]byte("suspicious <tag>"), now)
	snapshot := fullSession.snapshot()
	if snapshot.FullChecks != 0 || snapshot.Unchecked != 1 || !websocketContainsSignal(fullSession.takeSignals(), "websocket_inspection_budget_exceeded") {
		t.Fatalf("budget exceedance not recorded: %+v", snapshot)
	}
}

func websocketContainsSignal(signals []string, name string) bool {
	for _, signal := range signals {
		if signal == name {
			return true
		}
	}
	return false
}

func TestWebsocketInspectionUnavailableAndErrorsCounted(t *testing.T) {
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ws.test/socket", nil)
	session := &websocketSession{settings: compiledWebsocket{Mode: "observe"}, inspector: &websocketInspector{signatureConfigured: true, runtime: nil, request: request, ip: netip.MustParseAddr("203.0.113.9")}}
	session.inspectTextMessageAt([]byte("suspicious <tag>"), time.Unix(1_700_000_000, 0))
	snapshot := session.snapshot()
	if snapshot.Unchecked != 1 || snapshot.FullChecks != 1 || !websocketContainsSignal(session.takeSignals(), "websocket_inspection_unavailable") {
		t.Fatalf("unavailable engine not recorded: %+v", snapshot)
	}
	if _, outcome := websocketInflateMessage([]byte{0xff, 0xff, 0xff}, nil, 1024); outcome != wsDeflateCorrupt {
		t.Fatalf("corrupt compressed message outcome=%v", outcome)
	}
	window := websocketNextDeflateWindow(bytes.Repeat([]byte("x"), websocketDeflateWindowSize), bytes.Repeat([]byte("y"), 100))
	if len(window) != websocketDeflateWindowSize || string(window[len(window)-1:]) != "y" {
		t.Fatalf("deflate window trimming wrong: len=%d", len(window))
	}
}

func hasMatchedRuleResult(results []RuleResult) bool {
	return countMatchedRuleResults(results) > 0
}

func countMatchedRuleResults(results []RuleResult) int {
	count := 0
	for _, result := range results {
		if result.Result == "matched" {
			count++
		}
	}
	return count
}
