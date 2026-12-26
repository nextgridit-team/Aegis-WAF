package app

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const framingAccessMarker = "framing-access-private-marker"

func framingAccessFixture(t *testing.T, trusted []string) *chainFixture {
	t.Helper()
	f := newChainFixture(t, trusted)
	s := f.app.active.Load()
	s.routes[chainHost].site.Name = "Chain app"
	return f
}

func framingAmbiguousRequest(host string) string {
	return "POST /refused HTTP/1.1\r\nHost: " + host + "\r\nX-Framing-Marker: " + framingAccessMarker +
		"\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n" + framingAccessMarker + "\r\n0\r\n\r\n"
}

func framingDialRefusal(t *testing.T, addr string, role ListenerRole, preface, raw string) {
	t.Helper()
	var conn net.Conn
	if role == RolePublicHTTPS {
		conn = dialChainTLS(t, addr, preface, chainTLSConfig([]string{"http/1.1"}))
	} else {
		conn = dialChain(t, addr, preface)
	}
	if _, e := conn.Write([]byte(raw)); e != nil {
		t.Fatalf("write refused request: %v", e)
	}
	readPipelineRefusal(t, conn, bufio.NewReader(conn))
}

func assertFramingRowClean(t *testing.T, event accessEvent) {
	t.Helper()
	fields := []string{event.host, event.siteName, event.listener, event.method, event.responseSource, event.peer, event.requestID, fmt.Sprint(event.signals)}
	for _, field := range fields {
		if strings.Contains(field, framingAccessMarker) {
			t.Fatalf("framing row stored raw request text in %q: %+v", field, event)
		}
	}
}

func TestFramingRefusedRequestAccessRows(t *testing.T) {
	cases := []struct {
		name         string
		role         ListenerRole
		proxy        bool
		header       string
		trusted      []string
		wantPeer     string
		wantListener string
	}{
		{name: "http proxy off", role: RolePublicHTTP, wantPeer: "127.0.0.1", wantListener: "http"},
		{name: "http proxy on trusted", role: RolePublicHTTP, proxy: true, header: chainProxyHeaderV1(), trusted: []string{"127.0.0.1/32"}, wantPeer: chainClaim, wantListener: "http"},
		{name: "http proxy on untrusted", role: RolePublicHTTP, proxy: true, header: chainProxyHeaderV1(), wantPeer: "127.0.0.1", wantListener: "http"},
		{name: "https proxy off", role: RolePublicHTTPS, wantPeer: "127.0.0.1", wantListener: "https"},
		{name: "https proxy on trusted", role: RolePublicHTTPS, proxy: true, header: chainProxyHeaderV2(), trusted: []string{"127.0.0.1/32"}, wantPeer: chainClaim, wantListener: "https"},
		{name: "https proxy on untrusted", role: RolePublicHTTPS, proxy: true, header: chainProxyHeaderV2(), wantPeer: "127.0.0.1", wantListener: "https"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := framingAccessFixture(t, tc.trusted)
			addr := startChainServer(t, f, ServerListenerConfig{Role: tc.role, ProxyProtocol: tc.proxy, MaxHeaderBytes: 1 << 20})
			framingDialRefusal(t, addr, tc.role, tc.header, framingAmbiguousRequest(chainHost))
			event := chainNextEvent(t, f.app)
			if event.status != http.StatusBadRequest || !event.blocked || event.responseSource != framingRefusalSource {
				t.Fatalf("refusal row status/source wrong: %+v", event)
			}
			if len(event.signals) != 1 || event.signals[0] != framingRefusalSignal {
				t.Fatalf("refusal signal = %v, want [%s]", event.signals, framingRefusalSignal)
			}
			if event.host != chainHost || event.site != 1 || event.siteName != "Chain app" {
				t.Fatalf("refusal host attribution = %q site=%d name=%q", event.host, event.site, event.siteName)
			}
			if event.listener != tc.wantListener {
				t.Fatalf("listener = %q, want %q", event.listener, tc.wantListener)
			}
			if event.peer != tc.wantPeer || event.clientIP.String() != tc.wantPeer {
				t.Fatalf("client address peer=%q clientIP=%q want %q", event.peer, event.clientIP, tc.wantPeer)
			}
			if event.method != http.MethodPost || event.requestID == "" || event.at.IsZero() || event.duration < 0 {
				t.Fatalf("refusal row method/id/time wrong: %+v", event)
			}
			assertFramingRowClean(t, event)
			if got := f.hits.Load(); got != 0 {
				t.Fatalf("upstream received %d requests for a refused request, want 0", got)
			}
		})
	}
}

func TestFramingRefusedRequestUncertainHostIsUnassigned(t *testing.T) {
	cases := []struct {
		name     string
		role     ListenerRole
		raw      string
		wantHost string
	}{
		{name: "unknown hostname", role: RolePublicHTTP, raw: framingAmbiguousRequest("unknown.example"), wantHost: "unknown.example"},
		{name: "duplicate host header", role: RolePublicHTTP, raw: "POST / HTTP/1.1\r\nHost: " + chainHost + "\r\nHost: other.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello", wantHost: ""},
		{name: "folded header block", role: RolePublicHTTP, raw: "GET / HTTP/1.1\r\nHost: " + chainHost + "\r\nX-Fold: a\r\n b\r\n\r\n", wantHost: ""},
		{name: "host with junk characters", role: RolePublicHTTP, raw: framingAmbiguousRequest("bad " + framingAccessMarker + " host"), wantHost: ""},
		{name: "long host is shortened", role: RolePublicHTTP, raw: framingAmbiguousRequest(strings.Repeat("a", 300) + ".example"), wantHost: strings.Repeat("a", 253)},
		{name: "https sni mismatch", role: RolePublicHTTPS, raw: framingAmbiguousRequest("other.example"), wantHost: "other.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := framingAccessFixture(t, nil)
			addr := startChainServer(t, f, ServerListenerConfig{Role: tc.role, MaxHeaderBytes: 1 << 20})
			framingDialRefusal(t, addr, tc.role, "", tc.raw)
			event := chainNextEvent(t, f.app)
			if event.site != 0 || event.siteName != "" {
				t.Fatalf("uncertain host named an application: %+v", event)
			}
			if event.host != tc.wantHost || len(event.host) > framingHostStoredMax {
				t.Fatalf("host = %q (len %d), want %q", event.host, len(event.host), tc.wantHost)
			}
			if !event.blocked || event.status != http.StatusBadRequest {
				t.Fatalf("refusal row lost its block/status: %+v", event)
			}
			assertFramingRowClean(t, event)
		})
	}
}

func TestFramingRefusedFloodUsesAccessQueueLimits(t *testing.T) {
	f := framingAccessFixture(t, nil)
	for range cap(f.app.access) {
		f.app.access <- accessEvent{}
	}
	addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, MaxHeaderBytes: 1 << 20})
	const refused = 5
	for range refused {
		framingDialRefusal(t, addr, RolePublicHTTP, "", framingAmbiguousRequest(chainHost))
	}
	conn := dialChain(t, addr, "")
	res := chainHTTP1Get(t, conn, bufio.NewReader(conn), "/", "close")
	if res.status != http.StatusOK {
		t.Fatalf("known traffic after refusal flood answered %d, want 200", res.status)
	}
	loss := f.app.loss.snapshot()
	if loss.QueueFull < refused {
		t.Fatalf("dropped framing rows not counted: %+v, want at least %d", loss, refused)
	}
	if loss.Total == 0 {
		t.Fatalf("access loss total not updated: %+v", loss)
	}
}

func TestFramingRefusalCountsAsBlockedInMetrics(t *testing.T) {
	f := framingAccessFixture(t, nil)
	f.app.prom = newGatewayTelemetry(f.app)
	addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, MaxHeaderBytes: 1 << 20})
	framingDialRefusal(t, addr, RolePublicHTTP, "", framingAmbiguousRequest(chainHost))
	<-f.app.access
	rec := httptest.NewRecorder()
	f.app.prom.handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `aegis_decisions_total{action="blocked"} 1`) {
		t.Fatalf("framing refusal not counted as blocked in metrics:\n%s", body)
	}
	if !strings.Contains(body, `aegis_requests_total{rule_id="ambiguous_request_framing",status="400"} 1`) {
		t.Fatalf("framing refusal metric missing status/reason:\n%s", body)
	}
}

func TestFramingRefusalStoresListenerAndStaysUnassigned(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	event := accessEvent{at: time.Now(), site: 0, listener: framingListenerHTTP, method: http.MethodPost,
		status: http.StatusBadRequest, peer: "198.51.100.7", host: "unknown.example", blocked: true,
		responseSource: framingRefusalSource, signals: []string{framingRefusalSignal}, requestID: "framing-store-check"}
	if e := a.storeAccessBatch(t.Context(), []accessEvent{event}); e != nil {
		t.Fatal(e)
	}
	var listener, host, source string
	var site int64
	var blocked bool
	var signalsJSON []byte
	if e := a.db.QueryRow(t.Context(), "SELECT listener,host,site_id,blocked,response_source,signals FROM access_logs WHERE request_id=$1", event.requestID).Scan(&listener, &host, &site, &blocked, &source, &signalsJSON); e != nil {
		t.Fatal(e)
	}
	var signals []string
	if e := json.Unmarshal(signalsJSON, &signals); e != nil {
		t.Fatal(e)
	}
	if listener != framingListenerHTTP || host != "unknown.example" || site != 0 || !blocked || source != framingRefusalSource || len(signals) != 1 || signals[0] != framingRefusalSignal {
		t.Fatalf("stored framing row wrong: listener=%q host=%q site=%d blocked=%v source=%q signals=%v", listener, host, site, blocked, source, signals)
	}
}
