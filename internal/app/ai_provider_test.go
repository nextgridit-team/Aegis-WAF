package app

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAIModelDiscovery(t *testing.T) {
	var seen atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer test-secret" {
			t.Error("wrong endpoint/auth")
		}
		writeTestString(t, w, `{"data":[{"id":"z-model"},{"id":"a-model"},{"id":"a-model"}]}`)
	}))
	defer s.Close()
	base, e := aiBaseURL(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	models, e := discoverAIModels(context.Background(), base, "test-secret")
	if e != nil || len(models) != 2 || models[0] != "a-model" || seen.Load() != 1 {
		t.Fatal(models, e)
	}
	for _, raw := range []string{"file:///etc/passwd", "https://key:secret@example.com/v1", "https://example.com/v1?key=secret", "https://example.com/v1/models"} {
		if _, e := aiBaseURL(raw); e == nil {
			t.Fatal("accepted invalid base URL", raw)
		}
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, s.URL+"/v1/models", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	if _, e := discoverAIModels(context.Background(), redirect.URL, "test-secret"); e == nil || seen.Load() != 1 {
		t.Fatal("AI redirect followed or accepted")
	}
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestString(t, w, `{"error":{"message":"test-secret"}}`)
	}))
	defer invalid.Close()
	if _, e := discoverAIModels(context.Background(), invalid.URL, ""); e == nil || strings.Contains(e.Error(), "test-secret") {
		t.Fatal("raw provider error leaked")
	}
}
func TestAIProviderIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	m := httptest.NewServer(a.Management())
	defer m.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	c := testAPI{t, &http.Client{Jar: jar}, m.URL, ""}
	c.call("GET", "/api/ai/provider", nil, 401)
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "AI provider long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	mustDecode(t, c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "AI provider long test password"}, 200), &login)
	c.csrf = login["csrf"]
	var status atomic.Int64
	status.Store(200)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Error("unexpected inference call", r.URL.Path)
		}
		if status.Load() != 200 {
			w.WriteHeader(int(status.Load()))
			writeTestString(t, w, `{"error":"test-provider-key"}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-provider-key" {
			t.Error("missing bearer key")
		}
		writeTestString(t, w, `{"data":[{"id":"test-model"}]}`)
	}))
	defer provider.Close()
	input := aiProviderInput{BaseURL: provider.URL, APIKey: "test-provider-key", Model: "test-model"}
	savedCSRF := c.csrf
	c.csrf = "wrong"
	c.call("POST", "/api/ai/provider/test", input, 403)
	c.csrf = savedCSRF
	c.call("POST", "/api/ai/provider/test", input, 200)
	var view aiProviderView
	mustDecode(t, c.call("GET", "/api/ai/provider", nil, 200), &view)
	if view.Configured {
		t.Fatal("preview persisted a provider")
	}
	mustDecode(t, c.call("PUT", "/api/ai/provider", input, 200), &view)
	if !view.HasAPIKey || view.Model != "test-model" || view.Revision != 1 {
		t.Fatal(view)
	}
	raw := c.call("GET", "/api/ai/provider", nil, 200)
	if strings.Contains(string(raw), "test-provider-key") || strings.Contains(string(raw), "cipher") {
		t.Fatal("API returned stored key")
	}
	var ciphertext []byte
	if e := a.db.QueryRow(context.Background(), "SELECT key_cipher FROM ai_provider WHERE id").Scan(&ciphertext); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(ciphertext), "test-provider-key") {
		t.Fatal("key stored plaintext")
	}
	input.APIKey = ""
	input.BaseURL = view.BaseURL
	input.Revision = 1
	c.call("POST", "/api/ai/provider/test", input, 200)
	input.BaseURL = provider.URL + "/other"
	c.call("POST", "/api/ai/provider/test", input, 400)
	input.BaseURL = view.BaseURL
	status.Store(401)
	errorBody := c.call("PUT", "/api/ai/provider", input, 502)
	if strings.Contains(string(errorBody), "test-provider-key") {
		t.Fatal("provider body leaked in error")
	}
	mustDecode(t, c.call("GET", "/api/ai/provider", nil, 200), &view)
	if view.Revision != 1 || !view.HasAPIKey {
		t.Fatal("failed save replaced working provider")
	}
	status.Store(200)
	c.call("PUT", "/api/ai/provider", aiProviderInput{BaseURL: provider.URL, APIKey: "test-provider-key", Model: "test-model", Revision: 0}, 409)
	c.call("DELETE", "/api/ai/provider", map[string]int64{"revision": 1}, 200)
	mustDecode(t, c.call("GET", "/api/ai/provider", nil, 200), &view)
	if view.Configured || view.HasAPIKey {
		t.Fatal("provider/key not removed")
	}
}

// The AI dial guard judges a NAT64-wrapped destination by the IPv4 address
// it embeds, the same unwrapping the upstream probe and the forwarding guard
// share: a translating gateway reaches the metadata endpoint and every other
// refused destination through its wrapped form, while NAT64 forms of
// legitimate public and private endpoints stay dialable.
func TestAITargetIPRefusesNAT64WrappedDestinations(t *testing.T) {
	for _, raw := range []string{
		"64:ff9b::a9fe:a9fe",       // metadata endpoint behind the well-known /96
		"64:ff9b:1::a9fe:a9fe",     // non-canonical /48 form: the reading cannot be trusted
		"64:ff9b:1:a9fe:a9:fe00::", // canonical /48 form of the metadata endpoint
		"64:ff9b::6464:64c8",       // the 100.100.100.200 metadata literal, wrapped
	} {
		if aiTargetIP(netip.MustParseAddr(raw)) {
			t.Fatalf("NAT64-wrapped refused destination accepted: %s", raw)
		}
	}
	for _, raw := range []string{
		"64:ff9b::808:808",      // public endpoint
		"64:ff9b:1:808:8:800::", // canonical /48 form of a public endpoint
		"64:ff9b::a00:1",        // private endpoint
	} {
		if !aiTargetIP(netip.MustParseAddr(raw)) {
			t.Fatalf("legitimate NAT64 destination refused: %s", raw)
		}
	}
}

// The AI dial guard judges every wrapped spelling the shared unwrap covers
// by every IPv4 address it embeds — 6to4, Teredo, IPv4-compatible,
// IPv4-translated and marker-based spellings like the NAT64 forms above —
// and by the wrapped form's own outer verdict, mirroring the other two
// guards: a wrapped spelling is rejected when its outer form or any
// embedded reading is refused, while wrapped forms of legitimate endpoints
// and the IPv6 loopback stay dialable.
func TestAITargetIPJudgesWrappedDestinationsByEmbeddedAddress(t *testing.T) {
	for _, raw := range []string{
		"2002:a9fe:a9fe::",              // 6to4 form of the metadata endpoint
		"2002:a9fe:a9fe::1",             // 6to4 host suffix
		"2002:6464:64c8::",              // 6to4 form of the 100.100.100.200 literal
		"2001::5601:5601",               // Teredo form of the metadata endpoint
		"::a9fe:a9fe",                   // IPv4-compatible form of the metadata endpoint
		"::5efe:a9fe:a9fe",              // wrapped metadata endpoint, marker under a zero prefix
		"::0200:5efe:a9fe:a9fe",         // marker spelling, identifier bits set
		"::0300:5efe:a9fe:a9fe",         // marker spelling, identifier bits set
		"2001:db8::5efe:a9fe:a9fe",      // marker under a global prefix
		"2001:db8::0100:5efe:a9fe:a9fe", // marker under a global prefix, identifier bit set
		"fd00::5efe:a9fe:a9fe",          // marker under a unique-local prefix
		"::ffff:0:a9fe:a9fe",            // translated form of the metadata endpoint
		"::ffff:0:6464:64c8",            // translated form of the 100.100.100.200 literal
		"2002:a9fe:a9fe::5efe:808:808",  // 6to4 reading of the metadata endpoint beside an allowed marker reading
		"2001::5efe:5601:5601",          // Teredo reading of the metadata endpoint beside an allowed marker reading
		"2001:0:0:0:0:5efe:5601:5601",   // Teredo form of the metadata endpoint with a marker suffix
		"2002:6464:64c8::5efe:808:808",  // 6to4 form of the 100.100.100.200 literal with a marker suffix
		"2002:808:808::5efe:a9fe:a9fe",  // marker reading of the metadata endpoint under a 6to4 prefix
		"fe80::5efe:808:808",            // marker spelling under a link-local prefix
		"fe80::0200:5efe:808:808",       // marker spelling under a link-local prefix, identifier bits set
		"fe80::0100:5efe:a9fe:a9fe",     // marker spelling of the metadata endpoint under a link-local prefix
		"ff02::5efe:808:808",            // marker spelling under a multicast prefix
		"ff02::0200:5efe:808:808",       // marker spelling under a multicast prefix, identifier bits set
		"ff0e::5efe:808:808",            // marker spelling under a global-scope multicast prefix
	} {
		if aiTargetIP(netip.MustParseAddr(raw)) {
			t.Fatalf("wrapped refused destination accepted: %s", raw)
		}
	}
	for _, raw := range []string{
		"2002:808:808::",              // public endpoint
		"2002:c0a8:101::",             // private endpoint
		"2001::f7f7:f7f7",             // public endpoint
		"::808:808",                   // public endpoint
		"::1",                         // IPv6 loopback keeps its own verdict
		"::5efe:808:808",              // public endpoint, marker spelling
		"::0200:5efe:808:808",         // public endpoint, marker spelling, identifier bits set
		"fd00::5efe:a00:1",            // private endpoint, marker spelling
		"::ffff:0:808:808",            // public endpoint, translated spelling
		"2002:808:808::5efe:c0a8:101", // 6to4 and marker readings both allowed
		"2002:808:808::5efe:808:808",  // public endpoint, 6to4 spelling with a marker suffix
		"2001:0:0:0:0:5efe:9600:1",    // public endpoint, Teredo spelling with a marker suffix
	} {
		if !aiTargetIP(netip.MustParseAddr(raw)) {
			t.Fatalf("legitimate wrapped destination refused: %s", raw)
		}
	}
}
