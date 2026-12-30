package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func cloudflareAutoTestPolicy(t *testing.T, trusted []string, header string) *protectionPolicy {
	t.Helper()
	settings := defaultProtection()
	settings.TrustedProxies = trusted
	settings.ClientIPHeader = header
	policy, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	return policy
}

func cloudflareAutoTestFlow(t *testing.T, mode string) *requestFlow {
	t.Helper()
	site := int64(7)
	edge, e := compileEdgeBlockPolicy(edgeBlockSettings{Allowed: []string{"198.51.100.9"}, AutoMode: mode})
	if e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://portal.example.com/", nil)
	req.RemoteAddr = "173.245.48.9:41000"
	return &requestFlow{
		s:                &snapshot{edgeBlocks: map[int64]*edgeBlockPolicy{site: edge}},
		rt:               &route{site: Site{ID: site}},
		r:                req,
		policy:           cloudflareAutoTestPolicy(t, []string{"173.245.48.0/20"}, "cf-connecting-ip"),
		clientIP:         netip.MustParseAddr("203.0.113.50"),
		reliableIdentity: true,
	}
}

func TestCloudflareAutoCandidateDerivation(t *testing.T) {
	now := time.Now()
	f := cloudflareAutoTestFlow(t, cloudflareAutoModeWatch)
	if _, ok := f.cloudflareAutoCandidate(now); ok {
		t.Fatal("an allowed request produced an automatic block candidate")
	}
	f.protectionBlocked = true
	f.signals = []string{"client_rate"}
	candidate, ok := f.cloudflareAutoCandidate(now)
	if !ok || candidate.Reason != cloudflareAutoReasonFlood || candidate.Address != "203.0.113.50" || !candidate.ExpiresAt.Equal(now.Add(cloudflareAutoFloodTTL)) {
		t.Fatalf("flood candidate = %+v ok=%t", candidate, ok)
	}
	// The application-wide budget is not attributable to one address.
	f.signals = []string{"application_rate"}
	if _, ok := f.cloudflareAutoCandidate(now); ok {
		t.Fatal("application_rate alone produced an automatic block candidate")
	}
	// Observe mode never sets protectionBlocked, so an observe match is no candidate.
	f.protectionBlocked = false
	f.signals = nil

	f.riskEnforced = riskEnforcement{action: riskActBlock, remain: 30 * time.Minute}
	candidate, ok = f.cloudflareAutoCandidate(now)
	if !ok || candidate.Reason != cloudflareAutoReasonClientRisk || !candidate.ExpiresAt.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("risk candidate = %+v ok=%t", candidate, ok)
	}
	f.riskEnforced = riskEnforcement{action: riskActChallenge}
	if _, ok := f.cloudflareAutoCandidate(now); ok {
		t.Fatal("challenge tier produced an automatic block candidate")
	}

	f.temporaryBlocked = true
	expires := now.Add(5 * time.Minute)
	f.temporaryBlock = &compiledTemporaryBlock{ExpiresAt: expires, SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	candidate, ok = f.cloudflareAutoCandidate(now)
	if !ok || candidate.Reason != cloudflareAutoReasonTemporaryBlock || !candidate.ExpiresAt.Equal(expires) {
		t.Fatalf("temporary block candidate = %+v ok=%t", candidate, ok)
	}
	// A path-only temporary block names no address.
	f.temporaryBlock = &compiledTemporaryBlock{ExpiresAt: expires}
	if _, ok := f.cloudflareAutoCandidate(now); ok {
		t.Fatal("path-only temporary block produced an automatic block candidate")
	}
}

func TestCloudflareAutoCandidateSafetyBoundaries(t *testing.T) {
	now := time.Now()
	prepare := func(mutate func(*requestFlow)) *requestFlow {
		f := cloudflareAutoTestFlow(t, cloudflareAutoModeOn)
		f.protectionBlocked = true
		f.signals = []string{"client_rate"}
		if mutate != nil {
			mutate(f)
		}
		return f
	}
	cases := []struct {
		name   string
		mutate func(*requestFlow)
	}{
		{"no trusted proxy", func(f *requestFlow) { f.policy = cloudflareAutoTestPolicy(t, nil, "cf-connecting-ip") }},
		{"not behind Cloudflare", func(f *requestFlow) {
			f.policy = cloudflareAutoTestPolicy(t, []string{"173.245.48.0/20"}, "x-forwarded-for")
		}},
		{"direct peer outside the trusted proxies", func(f *requestFlow) { f.r.RemoteAddr = "198.51.100.200:41000" }},
		{"unreliable identity", func(f *requestFlow) { f.reliableIdentity = false }},
		{"mode off", func(f *requestFlow) { f.s.edgeBlocks[7].autoMode = cloudflareAutoModeOff }},
		{"connection allowlist", func(f *requestFlow) { f.clientIP = netip.MustParseAddr("198.51.100.9") }},
		{"private address", func(f *requestFlow) { f.clientIP = netip.MustParseAddr("10.1.2.3") }},
		{"cloudflare address", func(f *requestFlow) { f.clientIP = netip.MustParseAddr("173.245.48.9") }},
		{"documentation address is public", func(f *requestFlow) { f.clientIP = netip.MustParseAddr("203.0.113.9") }},
	}
	for _, tc := range cases {
		f := prepare(tc.mutate)
		candidate, ok := f.cloudflareAutoCandidate(now)
		want := tc.name == "documentation address is public"
		if ok != want {
			t.Errorf("%s: candidate ok=%t (%+v), want %t", tc.name, ok, candidate, want)
		}
	}
}

func TestCloudflareAutoModeAndExpiryBounds(t *testing.T) {
	for _, mode := range []string{"", "off", "watch", "on"} {
		got, e := normalizeCloudflareAutoBlockMode(mode)
		if e != nil {
			t.Fatalf("mode %q: %v", mode, e)
		}
		want := mode
		if want == "" {
			want = "off"
		}
		if got != want {
			t.Fatalf("mode %q normalized to %q", mode, got)
		}
	}
	if _, e := normalizeCloudflareAutoBlockMode("always"); e == nil {
		t.Fatal("unknown mode accepted")
	}
	now := time.Now()
	if got := cloudflareAutoClampExpiry(now.Add(time.Second), now); !got.Equal(now.Add(cloudflareAutoMinTTL)) {
		t.Fatalf("short expiry = %v", got.Sub(now))
	}
	if got := cloudflareAutoClampExpiry(now.Add(72*time.Hour), now); !got.Equal(now.Add(cloudflareAutoMaxTTL)) {
		t.Fatalf("long expiry = %v", got.Sub(now))
	}
}

func TestCloudflareMergeDesiredEntriesKeepsManualAndRoom(t *testing.T) {
	static := []string{"198.51.100.1", "198.51.100.2"}
	merged := cloudflareMergeDesiredEntries(static, []string{"203.0.113.5", "198.51.100.1", "203.0.113.6"})
	if len(merged) != 4 {
		t.Fatalf("merged = %v", merged)
	}
	full := make([]string, cloudflareMaxEntries-1)
	for i := range full {
		full[i] = fmt.Sprintf("203.0.%d.%d", i/250, i%250)
	}
	// The static selection has priority; one slot stays for the first auto entry.
	trimmed := cloudflareMergeDesiredEntries(full, []string{"203.0.113.11", "203.0.113.12"})
	if len(trimmed) != cloudflareMaxEntries {
		t.Fatalf("trimmed length = %d, want %d", len(trimmed), cloudflareMaxEntries)
	}
	found := 0
	for _, entry := range trimmed {
		if entry == "203.0.113.11" {
			found++
		}
		if entry == "203.0.113.12" {
			t.Fatal("second automatic entry overran the list limit")
		}
	}
	if found != 1 {
		t.Fatalf("first automatic entry count = %d", found)
	}
}
