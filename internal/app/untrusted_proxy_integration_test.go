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

// proxyAccessRow is one block of access rows to store for the notice test:
// count rows from peer, minutes back, carrying the untrusted client header
// signal when marked.
type proxyAccessRow struct {
	site    int64
	peer    string
	count   int
	minutes int
	marked  bool
}

func insertProxyAccessRows(t *testing.T, a *App, rows []proxyAccessRow) {
	t.Helper()
	for _, row := range rows {
		signals := `[]`
		if row.marked {
			signals = `["client_header_untrusted"]`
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
	rows := []proxyAccessRow{
		// Two addresses behind an untrusted proxy carry every request.
		{site: proxied, peer: "198.51.100.7", count: 12, minutes: 1, marked: true},
		{site: proxied, peer: "198.51.100.8", count: 10, minutes: 1, marked: true},
		// Two addresses, but too few requests carry the header.
		{site: unmarked, peer: "198.51.100.7", count: 12, minutes: 1},
		{site: unmarked, peer: "198.51.100.8", count: 10, minutes: 1, marked: true},
		// One address with the header, but fewer than twenty requests.
		{site: quiet, peer: "198.51.100.7", count: 19, minutes: 1, marked: true},
		// Two addresses and enough requests, but all outside the window.
		{site: old, peer: "198.51.100.7", count: 12, minutes: 20, marked: true},
		{site: old, peer: "198.51.100.8", count: 10, minutes: 20, marked: true},
	}
	// Every request carries the header, but they come from six addresses.
	for n := 1; n <= 6; n++ {
		rows = append(rows, proxyAccessRow{site: spread, peer: fmt.Sprintf("198.51.100.%d", 20+n), count: 4, minutes: 1, marked: true})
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
