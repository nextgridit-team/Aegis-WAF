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
		{"rfc forwarded", map[string]string{"Forwarded": "for=203.0.113.9"}, true},
		{"true client ip", map[string]string{"True-Client-IP": "203.0.113.9"}, true},
		{"x client ip", map[string]string{"X-Client-IP": "203.0.113.9"}, true},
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

func clientHeaderSignals(t *testing.T, settings *ProtectionSettings, remote string, headers map[string][]string) []string {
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
	for key, values := range headers {
		for _, value := range values {
			r.Header.Add(key, value)
		}
	}
	f := &requestFlow{r: r, policy: policy, signals: []string{}}
	f.appendClientHeaderUntrustedSignal()
	return f.signals
}

// longForwardedChain builds a comma-joined chain one address longer than the
// resolution limit.
func longForwardedChain() string {
	return strings.Repeat("198.51.100.7, ", 39) + "198.51.100.7"
}

// TestAppendClientHeaderSignal walks the notice table: every header that names
// a client address, crossed with peer trust and the form the header arrived
// in. A request counts when the visitor resolved to the transport peer and
// the request carried one of those headers; the recorded signal names the
// header it saw and why it was not read.
func TestAppendClientHeaderSignal(t *testing.T) {
	t.Parallel()
	direct := defaultProtection()
	realIP := defaultProtection()
	realIP.TrustedProxies = []string{"198.51.100.0/24"}
	realIP.ClientIPHeader = "x-real-ip"
	forwarded := defaultProtection()
	forwarded.TrustedProxies = []string{"198.51.100.0/24"}
	cases := []struct {
		name     string
		settings *ProtectionSettings
		remote   string
		headers  map[string][]string
		want     string
	}{
		// Any table header from a peer outside the trusted ranges.
		{"forwarded for from untrusted peer", &direct, "198.51.100.7:41000", map[string][]string{"X-Forwarded-For": {"203.0.113.9"}}, "client_header_untrusted:X-Forwarded-For:peer_not_trusted"},
		{"real ip from untrusted peer", &direct, "198.51.100.7:41000", map[string][]string{"X-Real-IP": {"203.0.113.9"}}, "client_header_untrusted:X-Real-IP:peer_not_trusted"},
		{"cloudflare header from untrusted peer", &direct, "203.0.113.20:41000", map[string][]string{"CF-Connecting-IP": {"203.0.113.9"}}, "client_header_untrusted:CF-Connecting-IP:peer_not_trusted"},
		{"rfc forwarded from untrusted peer", &direct, "203.0.113.20:41000", map[string][]string{"Forwarded": {"for=203.0.113.9"}}, "client_header_untrusted:Forwarded:peer_not_trusted"},
		{"true client ip from untrusted peer", &direct, "203.0.113.20:41000", map[string][]string{"True-Client-IP": {"203.0.113.9"}}, "client_header_untrusted:True-Client-IP:peer_not_trusted"},
		{"x client ip from untrusted peer", &direct, "203.0.113.20:41000", map[string][]string{"X-Client-IP": {"203.0.113.9"}}, "client_header_untrusted:X-Client-IP:peer_not_trusted"},
		{"no policy defaults to an untrusted peer", nil, "198.51.100.7:41000", map[string][]string{"X-Real-IP": {"203.0.113.9"}}, "client_header_untrusted:X-Real-IP:peer_not_trusted"},
		// A trusted proxy whose header supplied the visitor identity.
		{"configured header from a trusted proxy", &realIP, "198.51.100.7:41000", map[string][]string{"X-Real-IP": {"203.0.113.9"}}, ""},
		{"configured chain from a trusted proxy", &forwarded, "198.51.100.7:41000", map[string][]string{"X-Forwarded-For": {"198.51.100.9, 203.0.113.9"}}, ""},
		{"cloudflare header configured and trusted", &forwarded, "198.51.100.7:41000", map[string][]string{"X-Forwarded-For": {"203.0.113.9"}, "CF-Connecting-IP": {"203.0.113.9"}}, ""},
		// A trusted proxy whose header did not supply the identity.
		{"other supported header from a trusted proxy", &realIP, "198.51.100.7:41000", map[string][]string{"X-Forwarded-For": {"203.0.113.9"}}, "client_header_mismatched:X-Forwarded-For:other_header_configured"},
		{"other header with the default header choice", &forwarded, "198.51.100.7:41000", map[string][]string{"X-Real-IP": {"203.0.113.9"}}, "client_header_mismatched:X-Real-IP:other_header_configured"},
		{"configured header unusable from a trusted proxy", &realIP, "198.51.100.7:41000", map[string][]string{"X-Real-IP": {"not-an-ip"}}, "client_header_mismatched:X-Real-IP:value_unusable"},
		{"configured header repeated from a trusted proxy", &realIP, "198.51.100.7:41000", map[string][]string{"X-Real-Ip": {"203.0.113.9", "203.0.113.10"}}, "client_header_mismatched:X-Real-IP:value_unusable"},
		{"configured chain too long from a trusted proxy", &forwarded, "198.51.100.7:41000", map[string][]string{"X-Forwarded-For": {longForwardedChain()}}, "client_header_mismatched:X-Forwarded-For:value_unusable"},
		{"configured unusable beside another header", &realIP, "198.51.100.7:41000", map[string][]string{"X-Real-IP": {"not-an-ip"}, "X-Forwarded-For": {"203.0.113.9"}}, "client_header_mismatched:X-Real-IP:value_unusable"},
		{"rfc forwarded only from a trusted proxy", &realIP, "198.51.100.7:41000", map[string][]string{"Forwarded": {"for=203.0.113.9"}}, "client_header_mismatched:Forwarded:header_not_supported"},
		{"true client ip only from a trusted proxy", &realIP, "198.51.100.7:41000", map[string][]string{"True-Client-IP": {"203.0.113.9"}}, "client_header_mismatched:True-Client-IP:header_not_supported"},
		{"x client ip only from a trusted proxy", &realIP, "198.51.100.7:41000", map[string][]string{"X-Client-IP": {"203.0.113.9"}}, "client_header_mismatched:X-Client-IP:header_not_supported"},
		// Direct visitors without such a header never count.
		{"plain request from untrusted peer", &direct, "198.51.100.7:41000", nil, ""},
		{"no header from a trusted proxy", &realIP, "198.51.100.7:41000", nil, ""},
		{"blank header from untrusted peer", &direct, "198.51.100.7:41000", map[string][]string{"X-Forwarded-For": {"   "}}, ""},
		{"unrelated header from untrusted peer", &direct, "198.51.100.7:41000", map[string][]string{"X-Custom-Address": {"203.0.113.9"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signals := clientHeaderSignals(t, tc.settings, tc.remote, tc.headers)
			if tc.want == "" {
				if len(signals) != 0 {
					t.Fatalf("signals %v: want none", signals)
				}
				return
			}
			if len(signals) != 1 || signals[0] != tc.want {
				t.Fatalf("signals %v: want [%s]", signals, tc.want)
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

func TestUntrustedProxyNoticeHint(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		hint string
		want string
	}{
		{"untrusted peer", "client_header_untrusted:X-Real-IP:peer_not_trusted", "X-Real-IP arrived from an address outside trusted_proxies"},
		{"other header configured", "client_header_mismatched:X-Forwarded-For:other_header_configured", "X-Forwarded-For is not the selected client_ip_header"},
		{"value unusable", "client_header_mismatched:X-Real-IP:value_unusable", "X-Real-IP carried a value that does not resolve to a client address"},
		{"header not supported", "client_header_mismatched:Forwarded:header_not_supported", "Forwarded is not a header Aegis reads as a client identity"},
		{"empty hint", "", ""},
		{"signal recorded before the detail", "client_header_untrusted", ""},
		{"unknown reason", "client_header_mismatched:X-Real-IP:unexpected", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sample := protectionTrafficSample{requests: 20, headerAddresses: 2, clientHeaderRequests: 20, hint: tc.hint}
			notice := untrustedProxyNotice(sample)
			if notice == nil {
				t.Fatal("notice missing")
			}
			if !strings.Contains(notice.Hint, tc.want) {
				t.Fatalf("hint %q does not name %q", notice.Hint, tc.want)
			}
			if !strings.HasSuffix(notice.Hint, defaultUntrustedProxyHint) {
				t.Fatalf("hint %q does not end with the standing advice", notice.Hint)
			}
		})
	}
}
