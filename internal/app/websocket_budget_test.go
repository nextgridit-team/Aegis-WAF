package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// websocketOrdinaryStreams are the four ordinary applications of issue #1216:
// a game, a live dashboard, a shared editor and a web terminal. Each stream
// mixes plain messages with ordinary messages that need a full check and that
// the bundled signatures answer clean, so at the default message rate every
// one of them must get its check without exhausting a budget.
var websocketOrdinaryStreams = map[string][]string{
	"game": {
		`{"type":"move","player":"ana","x":12,"y":34}`, `I'm ready for the next round`,
		`{"type":"chat","text":"nice one 🎉"}`, `https://example.com/match/42`,
	},
	"dashboard": {
		`{"type":"metric","name":"cpu","value":42}`, `{"type":"link","url":"https://example.com/dashboard"}`,
		`I'm seeing 42`, `hello world`,
	},
	"editor": {
		`{"op":"insert","path":"/doc/1/line/2","text":"hello"}`, `{"op":"delete","path":"/doc/1/line/2","len":3}`,
		`I'm editing line 2`, `hello world`,
	},
	"terminal": {
		`{"type":"terminal-output","lines":["total 8","I'm root"]}`, `{"type":"terminal","cwd":"/home/ana"}`,
		`it's a terminal line`, `user@example:~$ ls`,
	},
}

// websocketOrdinaryStreamEstimate returns the full-check admission estimate
// one second of an ordinary stream commits at the default message rate. The
// session reserves exactly this estimate, websocketEstimateWork over the
// message's bytes and inspected candidates, before each full check runs.
func websocketOrdinaryStreamEstimate(stream []string, messages int) time.Duration {
	var total time.Duration
	for index := range messages {
		payload := []byte(stream[index%len(stream)])
		if websocketMessagePlain(payload) {
			continue
		}
		candidates, _ := websocketMessageCandidates(payload)
		total += websocketEstimateWork(len(payload), len(candidates))
	}
	return total
}

func TestWebsocketOrdinaryTrafficAtDefaultRateGetsEveryFullCheck(t *testing.T) {
	inspector := websocketMeasureInspector(t)
	now := time.Unix(1_700_000_000, 0)
	const rate = 100
	for name, stream := range websocketOrdinaryStreams {
		// The shipped socket and client allowances must admit one second of an
		// ordinary stream at the default message rate on its admission
		// estimate, which depends only on the messages. The stream itself runs
		// with every allowance pinned high: a full check's measured elapsed
		// time grows with host load, and race-instrumented checks on a crowded
		// runner took over the 2-second socket allowance partway through this
		// stream. Host load is not check work, so it must not fail this test.
		estimate := websocketOrdinaryStreamEstimate(stream, rate)
		if estimate > websocketSocketCheckWork || estimate > websocketClientCheckWork {
			t.Fatalf("%s one-second estimate %v exceeds the socket %v or client %v allowance", name, estimate, websocketSocketCheckWork, websocketClientCheckWork)
		}
		budgets := &websocketCheckBudgets{socketLimit: 30 * time.Second, clientLimit: 30 * time.Second, replicaLimit: 30 * time.Second}
		client := netip.MustParseAddr("203.0.113.21")
		work := budgets.open(connectionBucketKey{site: 1, policy: 1}, client)
		session := &websocketSession{settings: compiledWebsocket{Mode: "block", Allow: true, MaxMessageBytes: 65536, MaxMessagesPerSecond: rate, MaxOpenPerClient: 10}, inspector: inspector, budgets: budgets, clientWork: work}
		expectedFull := 0
		for index := range rate {
			message := stream[index%len(stream)]
			if !websocketMessagePlain([]byte(message)) {
				expectedFull++
			}
			if violation := session.inspectTextMessageAt([]byte(message), now); violation != nil {
				t.Fatalf("%s message %d closed the socket at the default rate: %+v", name, index, violation)
			}
		}
		snapshot := session.snapshot()
		if snapshot.FullChecks != expectedFull || snapshot.Unchecked != 0 {
			t.Fatalf("%s at 100 messages/s: full_checks=%d unchecked=%d, want %d and 0", name, snapshot.FullChecks, snapshot.Unchecked, expectedFull)
		}
		budgets.close(work)
		if len(budgets.clients) != 0 {
			t.Fatalf("%s closed its socket but left %d budget entries", name, len(budgets.clients))
		}
	}
}

func websocketBudgetTestSession(budgets *websocketCheckBudgets, work *websocketClientWork) *websocketSession {
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://ws.test/socket", nil)
	return &websocketSession{settings: compiledWebsocket{Mode: "block"}, inspector: &websocketInspector{request: request}, budgets: budgets, clientWork: work}
}

func TestWebsocketBlockOrdinaryBurstStaysConnected(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, AllowedOrigins: nil, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	received := make(chan []byte, 256)
	app, base := websocketServerWithUpstream(t, settings, nil, websocketCaptureUpstream(received))
	conn, _, status := openWebsocket(t, base, "http://ws.test")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", status)
	}
	fullFrame := clientFrame(0x80, 1, []byte("I'm fine"))
	plainFrame := clientFrame(0x80, 1, []byte("hello world"))
	for range 25 {
		if _, err := conn.Write(fullFrame); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write(plainFrame); err != nil {
		t.Fatal(err)
	}
	want := 25*len(fullFrame) + len(plainFrame)
	got := 0
	for got < want {
		select {
		case chunk := <-received:
			got += len(chunk)
		case <-time.After(3 * time.Second):
			t.Fatalf("ordinary burst was not delivered to the upstream: got %d of %d bytes", got, want)
		}
	}
	closeTestConn(t, conn)
	event := waitAccessLog(t, app)
	if event.blocked || event.websocket == nil || event.websocket.FullChecks != 25 || event.websocket.Unchecked != 0 {
		t.Fatalf("ordinary burst summary wrong: blocked=%v ws=%+v signals=%v", event.blocked, event.websocket, event.signals)
	}
}

func TestWebsocketClientCheckBudgetRefusesAndNamesLimit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	budgets := &websocketCheckBudgets{socketLimit: time.Second, clientLimit: 10 * time.Millisecond, replicaLimit: time.Second}
	key := connectionBucketKey{site: 1, policy: 1}
	work := budgets.open(key, netip.MustParseAddr("203.0.113.30"))
	work.window = websocketWorkWindow{second: now.Unix(), used: budgets.clientLimit}
	session := websocketBudgetTestSession(budgets, work)
	violation := session.inspectTextMessageAt([]byte("suspicious <tag>"), now)
	if violation == nil || violation.code != 1008 || violation.reason != "inspection client budget exceeded" {
		t.Fatalf("client budget violation = %+v", violation)
	}
	if snap := session.snapshot(); snap.Unchecked != 1 || snap.FullChecks != 0 {
		t.Fatalf("client budget summary = %+v", snap)
	}
	if !websocketContainsSignal(session.takeSignals(), "websocket_inspection_client_budget_exceeded") {
		t.Fatalf("client budget signal missing: %v", session.takeSignals())
	}
	if session.checkWindow.used != 0 {
		t.Fatalf("socket reservation not refunded after client refusal: %v", session.checkWindow.used)
	}

	// A different client of the same replica is not charged or refused by the
	// exhausted client's allowance.
	other := budgets.open(key, netip.MustParseAddr("203.0.113.31"))
	otherSession := websocketBudgetTestSession(budgets, other)
	otherSession.inspectTextMessageAt([]byte("suspicious <tag>"), now)
	if websocketContainsSignal(otherSession.takeSignals(), "websocket_inspection_client_budget_exceeded") {
		t.Fatal("another client was refused by the first client's budget")
	}
	if snap := otherSession.snapshot(); snap.FullChecks != 1 {
		t.Fatalf("other client full_checks = %d, want 1", snap.FullChecks)
	}
	budgets.close(work)
	budgets.close(other)
}

func TestWebsocketReplicaCheckBudgetRefusesAndNamesLimit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	budgets := &websocketCheckBudgets{socketLimit: time.Second, clientLimit: time.Second, replicaLimit: 10 * time.Millisecond}
	work := budgets.open(connectionBucketKey{site: 1, policy: 1}, netip.MustParseAddr("203.0.113.40"))
	budgets.replica = websocketWorkWindow{second: now.Unix(), used: budgets.replicaLimit}
	session := websocketBudgetTestSession(budgets, work)
	violation := session.inspectTextMessageAt([]byte("suspicious <tag>"), now)
	if violation == nil || violation.code != 1008 || violation.reason != "inspection replica budget exceeded" {
		t.Fatalf("replica budget violation = %+v", violation)
	}
	if snap := session.snapshot(); snap.Unchecked != 1 || snap.FullChecks != 0 {
		t.Fatalf("replica budget summary = %+v", snap)
	}
	if !websocketContainsSignal(session.takeSignals(), "websocket_inspection_replica_budget_exceeded") {
		t.Fatalf("replica budget signal missing: %v", session.takeSignals())
	}
	if session.checkWindow.used != 0 || work.window.used != 0 {
		t.Fatalf("reservations not refunded after replica refusal: socket=%v client=%v", session.checkWindow.used, work.window.used)
	}
	budgets.close(work)
}

func TestWebsocketObserveBudgetLimitRecordsWithoutClosing(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	budgets := &websocketCheckBudgets{socketLimit: 10 * time.Millisecond}
	work := budgets.open(connectionBucketKey{site: 1, policy: 1}, netip.MustParseAddr("203.0.113.41"))
	session := websocketBudgetTestSession(budgets, work)
	session.settings.Mode = "observe"
	session.checkWindow = websocketWorkWindow{second: now.Unix(), used: budgets.socketLimit}
	if violation := session.inspectTextMessageAt([]byte("suspicious <tag>"), now); violation != nil {
		t.Fatalf("observe budget limit closed the socket: %+v", violation)
	}
	if snap := session.snapshot(); snap.Unchecked != 1 || !websocketContainsSignal(session.takeSignals(), "websocket_inspection_budget_exceeded") {
		t.Fatalf("observe budget limit not recorded: %+v", snap)
	}
	budgets.close(work)
}

func TestWebsocketClientWorkEntriesAreSharedAndReleased(t *testing.T) {
	budgets := &websocketCheckBudgets{}
	key := connectionBucketKey{site: 1, policy: 1}
	first := budgets.open(key, netip.MustParseAddr("2001:db8::1"))
	second := budgets.open(key, netip.MustParseAddr("2001:db8::2"))
	if first != second || first.refs != 2 {
		t.Fatalf("one IPv6 /64 did not share one client entry: first=%p second=%p refs=%d", first, second, first.refs)
	}
	if len(budgets.clients) != 1 {
		t.Fatalf("client entries = %d, want 1", len(budgets.clients))
	}
	budgets.close(first)
	if len(budgets.clients) != 1 || first.refs != 1 {
		t.Fatalf("closing one socket released the shared client entry")
	}
	budgets.close(second)
	if len(budgets.clients) != 0 {
		t.Fatalf("closing the last socket left %d client entries", len(budgets.clients))
	}
}

func TestWebsocketWorkWindowSettleAndRefund(t *testing.T) {
	window := websocketWorkWindow{}
	if !window.reserve(10, 5*time.Millisecond, 10*time.Millisecond) || window.used != 5*time.Millisecond {
		t.Fatalf("reservation did not commit the estimate: %+v", window)
	}
	if window.reserve(10, 6*time.Millisecond, 10*time.Millisecond) {
		t.Fatal("reservation accepted work past the limit")
	}
	window.refund(10, 5*time.Millisecond)
	if window.used != 0 {
		t.Fatalf("refund left used=%v", window.used)
	}
	window.reserve(10, 2*time.Millisecond, 10*time.Millisecond)
	window.settle(10, 2*time.Millisecond, 7*time.Millisecond)
	if window.used != 7*time.Millisecond {
		t.Fatalf("settle used=%v, want 7ms", window.used)
	}
	window.settle(11, 2*time.Millisecond, 3*time.Millisecond)
	if window.second != 11 || window.used != 3*time.Millisecond {
		t.Fatalf("settle across windows = %+v, want second 11 used 3ms", window)
	}
}

func TestWebsocketCheckBudgetDefaultsArePinned(t *testing.T) {
	budgets := &websocketCheckBudgets{}
	if budgets.socketAllowance() != 2*time.Second || budgets.clientAllowance() != 4*time.Second {
		t.Fatalf("socket=%v client=%v, want 2s and 4s", budgets.socketAllowance(), budgets.clientAllowance())
	}
	for _, test := range []struct {
		cores int
		want  time.Duration
	}{{1, time.Second}, {4, time.Second}, {8, 2 * time.Second}, {32, 8 * time.Second}} {
		if got := websocketReplicaCheckWork(test.cores); got != test.want {
			t.Fatalf("replica work for %d cores = %v, want %v", test.cores, got, test.want)
		}
	}
	for _, test := range []struct {
		bytes, values int
		want          time.Duration
	}{
		{0, 0, 2 * time.Millisecond},
		{100, 1, 2*time.Millisecond + 2*time.Millisecond + 300*time.Microsecond},
		{1 << 20, 1, 1500 * time.Millisecond},
	} {
		if got := websocketEstimateWork(test.bytes, test.values); got != test.want {
			t.Fatalf("estimate(%d, %d) = %v, want %v", test.bytes, test.values, got, test.want)
		}
	}
}
