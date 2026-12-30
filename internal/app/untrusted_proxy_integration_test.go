package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// untrustedProxyProbe sends one request through the gateway and returns the
// access event it recorded.
func untrustedProxyProbe(t *testing.T, a *App, host, peer string, headers map[string]string) accessEvent {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+host+"/", nil)
	r.RemoteAddr = peer + ":41000"
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
		return accessEvent{}
	}
}

func TestClientHeaderUntrustedSignalIntegration(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Untrusted proxy")
	f.policy(t, "Observe traffic", "observe", "observe", policyTestAssignment{site: site})
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	host := protectionSlug("Untrusted proxy") + ".test"
	forwarded := untrustedProxyProbe(t, f.a, host, "198.51.100.7", map[string]string{"X-Forwarded-For": "203.0.113.9"})
	if !containsSignal(forwarded.signals, signalClientHeaderUntrusted) {
		t.Fatalf("forwarded header from an untrusted peer was not marked: %v", forwarded.signals)
	}
	plain := untrustedProxyProbe(t, f.a, host, "198.51.100.7", nil)
	if containsSignal(plain.signals, signalClientHeaderUntrusted) {
		t.Fatalf("request without a client address header was marked: %v", plain.signals)
	}
	cloudflare := untrustedProxyProbe(t, f.a, host, "203.0.113.20", map[string]string{"CF-Connecting-IP": "203.0.113.9"})
	if !containsSignal(cloudflare.signals, signalClientHeaderUntrusted) {
		t.Fatalf("cloudflare header from an untrusted peer was not marked: %v", cloudflare.signals)
	}
	// Trusting the proxy address makes the same header the client identity,
	// so the request carries no signal; a request from outside the trusted
	// ranges still does.
	settings := defaultProtection()
	settings.TrustedProxies = []string{"198.51.100.0/24"}
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), settings, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	trusted := untrustedProxyProbe(t, f.a, host, "198.51.100.7", map[string]string{"X-Forwarded-For": "203.0.113.9"})
	if containsSignal(trusted.signals, signalClientHeaderUntrusted) {
		t.Fatalf("header from a trusted proxy was marked: %v", trusted.signals)
	}
	outside := untrustedProxyProbe(t, f.a, host, "203.0.113.20", map[string]string{"X-Forwarded-For": "203.0.113.9"})
	if !containsSignal(outside.signals, signalClientHeaderUntrusted) {
		t.Fatalf("header from outside the trusted ranges was not marked: %v", outside.signals)
	}
}

func TestClientHeaderMismatchedSignalIntegration(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Header choice")
	f.policy(t, "Observe traffic", "observe", "observe", policyTestAssignment{site: site})
	settings := defaultProtection()
	settings.TrustedProxies = []string{"198.51.100.0/24"}
	settings.ClientIPHeader = "x-real-ip"
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), settings, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	host := protectionSlug("Header choice") + ".test"
	// A trusted proxy that sends a supported header other than the
	// configured one: the request records the mismatched signal, not the
	// untrusted one.
	mismatched := untrustedProxyProbe(t, f.a, host, "198.51.100.7", map[string]string{"X-Forwarded-For": "203.0.113.9"})
	if !containsSignal(mismatched.signals, signalClientHeaderMismatched) {
		t.Fatalf("request with a header other than the configured one was not marked: %v", mismatched.signals)
	}
	if containsSignal(mismatched.signals, signalClientHeaderUntrusted) {
		t.Fatalf("request from a trusted proxy was marked untrusted: %v", mismatched.signals)
	}
	// The configured header from the same trusted proxy is the client
	// identity, and a request without a client address header is plain
	// traffic: neither records a client address header signal.
	configured := untrustedProxyProbe(t, f.a, host, "198.51.100.7", map[string]string{"X-Real-IP": "203.0.113.9"})
	if containsSignal(configured.signals, signalClientHeaderMismatched) || containsSignal(configured.signals, signalClientHeaderUntrusted) {
		t.Fatalf("request with the configured header was marked: %v", configured.signals)
	}
	plain := untrustedProxyProbe(t, f.a, host, "198.51.100.7", nil)
	if containsSignal(plain.signals, signalClientHeaderMismatched) || containsSignal(plain.signals, signalClientHeaderUntrusted) {
		t.Fatalf("request without a client address header was marked: %v", plain.signals)
	}
}

// proxyAccessRow is one block of access rows to store for the notice test:
// count rows from peer, minutes back, carrying the given access-row signal
// when it is not empty.
type proxyAccessRow struct {
	site    int64
	peer    string
	count   int
	minutes int
	signal  string
}

func insertProxyAccessRows(t *testing.T, a *App, rows []proxyAccessRow) {
	t.Helper()
	for _, row := range rows {
		signals := `[]`
		if row.signal != "" {
			signals = `["` + row.signal + `"]`
		}
		if _, e := a.db.Exec(context.Background(), `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,signals)
SELECT now()-(($1::int + (g % 5)) * interval '1 minute'), $2, 'GET', 200, 3, $3, 'untrusted-proxy.test', $4::jsonb
FROM generate_series(1,$5::int) g`, row.minutes, row.site, row.peer, signals, row.count); e != nil {
			t.Fatal(e)
		}
	}
}

func TestUntrustedProxyNoticeIntegration(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	proxied := f.site(t, "Behind proxy")
	unmarked := f.site(t, "Plain traffic")
	spread := f.site(t, "Spread traffic")
	quiet := f.site(t, "Quiet traffic")
	old := f.site(t, "Old traffic")
	mixed := f.site(t, "Mixed traffic")
	wrongHeader := f.site(t, "Wrong header choice")
	rows := []proxyAccessRow{
		// Two addresses behind an untrusted proxy carry every request.
		{site: proxied, peer: "198.51.100.7", count: 12, minutes: 1, signal: signalClientHeaderUntrusted},
		{site: proxied, peer: "198.51.100.8", count: 10, minutes: 1, signal: signalClientHeaderUntrusted},
		// Two addresses, but too few requests carry the header.
		{site: unmarked, peer: "198.51.100.7", count: 12, minutes: 1},
		{site: unmarked, peer: "198.51.100.8", count: 10, minutes: 1, signal: signalClientHeaderUntrusted},
		// One address with the header, but fewer than twenty requests.
		{site: quiet, peer: "198.51.100.7", count: 19, minutes: 1, signal: signalClientHeaderUntrusted},
		// Two addresses and enough requests, but all outside the window.
		{site: old, peer: "198.51.100.7", count: 12, minutes: 20, signal: signalClientHeaderUntrusted},
		{site: old, peer: "198.51.100.8", count: 10, minutes: 20, signal: signalClientHeaderUntrusted},
		// Two trusted-proxy addresses whose requests carry the header of the
		// wrong choice.
		{site: wrongHeader, peer: "198.51.100.7", count: 12, minutes: 1, signal: signalClientHeaderMismatched},
		{site: wrongHeader, peer: "198.51.100.8", count: 10, minutes: 1, signal: signalClientHeaderMismatched},
	}
	// Every request carries the header, but they come from six addresses.
	for n := 1; n <= 6; n++ {
		rows = append(rows, proxyAccessRow{site: spread, peer: fmt.Sprintf("198.51.100.%d", 20+n), count: 4, minutes: 1, signal: signalClientHeaderUntrusted})
	}
	// Two addresses behind an untrusted proxy carry most of the traffic; six
	// direct visitors that send no client address header make up the rest.
	rows = append(rows,
		proxyAccessRow{site: mixed, peer: "198.51.100.7", count: 15, minutes: 1, signal: signalClientHeaderUntrusted},
		proxyAccessRow{site: mixed, peer: "198.51.100.8", count: 15, minutes: 1, signal: signalClientHeaderUntrusted},
	)
	for n := 1; n <= 6; n++ {
		rows = append(rows, proxyAccessRow{site: mixed, peer: fmt.Sprintf("203.0.113.%d", 30+n), count: 2, minutes: 1})
	}
	insertProxyAccessRows(t, f.a, rows)

	statuses := fetchSiteStatuses(t, f.api)
	notice := statuses[proxied].UntrustedProxy
	if notice == nil {
		t.Fatalf("proxied application has no notice: %+v", statuses[proxied])
	}
	if notice.Requests != 22 || notice.SourceAddresses != 2 || notice.ClientHeaderRequests != 22 || notice.WindowMinutes != untrustedProxyWindowMinutes {
		t.Fatalf("notice counts = %+v", notice)
	}
	mixedNotice := statuses[mixed].UntrustedProxy
	if mixedNotice == nil {
		t.Fatalf("mixed application has no notice: %+v", statuses[mixed])
	}
	if mixedNotice.Requests != 42 || mixedNotice.SourceAddresses != 2 || mixedNotice.ClientHeaderRequests != 30 {
		t.Fatalf("mixed notice counts = %+v", mixedNotice)
	}
	wrongHeaderNotice := statuses[wrongHeader].UntrustedProxy
	if wrongHeaderNotice == nil {
		t.Fatalf("wrong header choice application has no notice: %+v", statuses[wrongHeader])
	}
	if wrongHeaderNotice.Requests != 22 || wrongHeaderNotice.SourceAddresses != 2 || wrongHeaderNotice.ClientHeaderRequests != 22 {
		t.Fatalf("wrong header choice notice counts = %+v", wrongHeaderNotice)
	}
	for _, id := range []int64{unmarked, spread, quiet, old} {
		if statuses[id].UntrustedProxy != nil {
			t.Fatalf("application %d got an unexpected notice: %+v", id, statuses[id].UntrustedProxy)
		}
	}
	// The compact list that MCP list_applications returns carries the notice too.
	var summaries []struct {
		ID               int64            `json:"id"`
		ProtectionStatus protectionStatus `json:"protection_status"`
	}
	if e := json.Unmarshal(f.api.call("GET", "/api/sites?summary=true", nil, 200), &summaries); e != nil {
		t.Fatal(e)
	}
	found := false
	for _, row := range summaries {
		if row.ID == proxied && row.ProtectionStatus.UntrustedProxy != nil {
			found = true
		}
	}
	if !found {
		t.Fatalf("summary list has no untrusted_proxy notice for application %d: %+v", proxied, summaries)
	}
}
