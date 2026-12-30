package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestCarriesClientAddressHeader(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"no header", nil, false},
		{"forwarded for", map[string]string{"X-Forwarded-For": "203.0.113.9"}, true},
		{"forwarded chain", map[string]string{"X-Forwarded-For": "198.51.100.4, 203.0.113.9"}, true},
		{"real ip", map[string]string{"X-Real-IP": "203.0.113.9"}, true},
		{"cloudflare connecting ip", map[string]string{"CF-Connecting-IP": "203.0.113.9"}, true},
		{"blank value", map[string]string{"X-Forwarded-For": "   "}, false},
		{"other header", map[string]string{"X-Custom-Address": "203.0.113.9"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://untrusted.test/", nil)
			for key, value := range tc.headers {
				r.Header.Set(key, value)
			}
			if got := requestCarriesClientAddressHeader(r); got != tc.want {
				t.Fatalf("carries header = %v, want %v", got, tc.want)
			}
		})
	}
}

func clientHeaderSignals(t *testing.T, settings *ProtectionSettings, remote string, headers map[string]string) []string {
	t.Helper()
	var policy *protectionPolicy
	if settings != nil {
		compiled, e := compileProtection(*settings)
		if e != nil {
			t.Fatal(e)
		}
		policy = compiled
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://untrusted.test/", nil)
	r.RemoteAddr = remote
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	f := &requestFlow{r: r, policy: policy, signals: []string{}}
	f.appendClientHeaderUntrustedSignal()
	return f.signals
}

func TestAppendClientHeaderUntrustedSignal(t *testing.T) {
	t.Parallel()
	direct := defaultProtection()
	trusting := defaultProtection()
	trusting.TrustedProxies = []string{"198.51.100.0/24"}
	cases := []struct {
		name     string
		settings *ProtectionSettings
		remote   string
		headers  map[string]string
		want     bool
	}{
		{"header from untrusted peer", &direct, "198.51.100.7:41000", map[string]string{"X-Forwarded-For": "203.0.113.9"}, true},
		{"plain request from untrusted peer", &direct, "198.51.100.7:41000", nil, false},
		{"cloudflare header from untrusted peer", &direct, "203.0.113.20:41000", map[string]string{"CF-Connecting-IP": "203.0.113.9"}, true},
		{"header from trusted proxy", &trusting, "198.51.100.7:41000", map[string]string{"X-Forwarded-For": "203.0.113.9"}, false},
		{"header from peer outside the trusted ranges", &trusting, "203.0.113.20:41000", map[string]string{"X-Forwarded-For": "203.0.113.9"}, true},
		{"no protection policy defaults to an untrusted peer", nil, "198.51.100.7:41000", map[string]string{"X-Real-IP": "203.0.113.9"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signals := clientHeaderSignals(t, tc.settings, tc.remote, tc.headers)
			got := containsSignal(signals, signalClientHeaderUntrusted)
			if got != tc.want {
				t.Fatalf("signals %v: want %s present = %v", signals, signalClientHeaderUntrusted, tc.want)
			}
		})
	}
}

func TestAppendClientHeaderMismatchedSignal(t *testing.T) {
	t.Parallel()
	realIP := defaultProtection()
	realIP.TrustedProxies = []string{"198.51.100.0/24"}
	realIP.ClientIPHeader = "x-real-ip"
	forwarded := defaultProtection()
	forwarded.TrustedProxies = []string{"198.51.100.0/24"}
	cases := []struct {
		name     string
		settings *ProtectionSettings
		remote   string
		headers  map[string]string
		want     bool
		trusted  bool
	}{
		{"header other than the configured one from a trusted proxy", &realIP, "198.51.100.7:41000", map[string]string{"X-Forwarded-For": "203.0.113.9"}, true, true},
		{"configured header from a trusted proxy", &realIP, "198.51.100.7:41000", map[string]string{"X-Real-IP": "203.0.113.9"}, false, true},
		{"configured and other header from a trusted proxy", &realIP, "198.51.100.7:41000", map[string]string{"X-Real-IP": "203.0.113.9", "X-Forwarded-For": "198.51.100.9"}, false, true},
		{"other header with the default header choice", &forwarded, "198.51.100.7:41000", map[string]string{"X-Real-IP": "203.0.113.9"}, true, true},
		{"no client address header from a trusted proxy", &realIP, "198.51.100.7:41000", nil, false, true},
		{"other header from a peer outside the trusted ranges", &realIP, "203.0.113.20:41000", map[string]string{"X-Forwarded-For": "203.0.113.9"}, false, false},
		{"no protection policy", nil, "198.51.100.7:41000", map[string]string{"X-Forwarded-For": "203.0.113.9"}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signals := clientHeaderSignals(t, tc.settings, tc.remote, tc.headers)
			if got := containsSignal(signals, signalClientHeaderMismatched); got != tc.want {
				t.Fatalf("signals %v: want %s present = %v", signals, signalClientHeaderMismatched, tc.want)
			}
			if tc.trusted && containsSignal(signals, signalClientHeaderUntrusted) {
				t.Fatalf("signals %v: %s recorded for a trusted proxy", signals, signalClientHeaderUntrusted)
			}
		})
	}
}

func TestUntrustedProxyNoticeThresholds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		sample protectionTrafficSample
		want   bool
	}{
		{"below the request minimum", protectionTrafficSample{requests: 19, headerAddresses: 2, clientHeaderRequests: 19}, false},
		{"at the request minimum", protectionTrafficSample{requests: 20, headerAddresses: 2, clientHeaderRequests: 20}, true},
		{"half carrying the header", protectionTrafficSample{requests: 20, headerAddresses: 2, clientHeaderRequests: 10}, false},
		{"more than half carrying the header", protectionTrafficSample{requests: 20, headerAddresses: 2, clientHeaderRequests: 11}, true},
		{"no header carrying requests", protectionTrafficSample{requests: 30, headerAddresses: 2, clientHeaderRequests: 0}, false},
		{"mixed direct and proxied traffic", protectionTrafficSample{requests: 42, headerAddresses: 2, clientHeaderRequests: 30}, true},
		{"at the address maximum", protectionTrafficSample{requests: 20, headerAddresses: 5, clientHeaderRequests: 20}, true},
		{"above the address maximum", protectionTrafficSample{requests: 20, headerAddresses: 6, clientHeaderRequests: 20}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notice := untrustedProxyNotice(tc.sample)
			if (notice != nil) != tc.want {
				t.Fatalf("notice = %+v, want present = %v", notice, tc.want)
			}
			if notice == nil {
				return
			}
			if notice.WindowMinutes != untrustedProxyWindowMinutes || notice.Requests != tc.sample.requests || notice.SourceAddresses != tc.sample.headerAddresses || notice.ClientHeaderRequests != tc.sample.clientHeaderRequests {
				t.Fatalf("notice counts = %+v", notice)
			}
			if !strings.Contains(notice.Reason, "client address header") || !strings.Contains(notice.Hint, "trusted_proxies") {
				t.Fatalf("notice text = %+v", notice)
			}
		})
	}
}
