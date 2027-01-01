package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// deceptionFixture builds the request-path fixture for deception actions: a
// site routing to a real upstream, one policy binding whose rules carry the
// given actions, and the deception settings wired like a snapshot load would.
func deceptionFixture(t *testing.T, upstream string, actions map[string]string, settings deceptionActionSettings) (*App, *httptest.Server) {
	t.Helper()
	target, e := url.Parse(upstream)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	rules := []compiledRule{}
	for path, action := range actions {
		spec := probeRule("path", "", "equals", path)
		spec.Action = action
		rule := mustCompileRule(t, spec)
		rule.PolicyID = 1
		rules = append(rules, rule)
	}
	divert, e := divertTargetFor(settings.DivertUpstream)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 1024)}
	binding := compiledPolicyBinding{ID: 1, Name: "Deception", Priority: 10000, Protection: policy, Rules: rules, DeceptionActions: &compiledDeceptionActions{Settings: settings, DivertTarget: divert}}
	s := &snapshot{routes: map[string]*route{"managed.test": {site: Site{ID: 1, Name: "Managed", Hostnames: []string{"managed.test"}, Upstream: upstream}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {binding}}}
	wireDeceptionActions(s)
	a.active.Store(s)
	server := httptest.NewServer(http.HandlerFunc(a.Public))
	t.Cleanup(server.Close)
	return a, server
}

// deceptionGet builds a request for the fixture's site through the given
// test server.
func deceptionGet(t *testing.T, server *httptest.Server, path string) *http.Request {
	t.Helper()
	r, e := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+path, nil)
	if e != nil {
		t.Fatal(e)
	}
	r.Host = "managed.test"
	r.Header.Set("User-Agent", "curl/8")
	return r
}

// deceptionRequest performs one full round trip and reports the status, body
// and content type.
func deceptionRequest(t *testing.T, server *httptest.Server, client *http.Client, path string) (int, string, string) {
	t.Helper()
	response, e := client.Do(deceptionGet(t, server, path))
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := response.Body.Close(); e != nil {
			t.Log("closing response body:", e)
		}
	}()
	body, e := io.ReadAll(response.Body)
	if e != nil {
		t.Fatal(e)
	}
	return response.StatusCode, string(body), response.Header.Get("Content-Type")
}

// A tarpitted request is answered slowly with a 200, past its caps it degrades
// to an immediate plain block.
func TestDeceptionTarpitServesAndDegrades(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "real upstream")
	}))
	defer upstream.Close()
	a, server := deceptionFixture(t, upstream.URL, map[string]string{"/tarpit": "tarpit"}, deceptionActionSettings{TarpitSeconds: 1, TarpitMaxConcurrent: 1, TarpitMaxPerClient: 1})
	client := &http.Client{Timeout: 5 * time.Second}
	start := time.Now()
	first, e := client.Do(deceptionGet(t, server, "/tarpit"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := first.Body.Close(); e != nil {
			t.Log("closing tarpit body:", e)
		}
	}()
	// Read the first drip but keep the tarpit holding its slot: it only
	// releases after the full duration drains.
	drip := make([]byte, 1)
	if _, e := io.ReadFull(first.Body, drip); e != nil {
		t.Fatalf("tarpit wrote no first drip: %v", e)
	}
	if first.StatusCode != http.StatusOK {
		t.Fatalf("tarpit status = %d", first.StatusCode)
	}
	if time.Since(start) < tarpitDripInterval {
		t.Fatal("tarpit returned before its first drip")
	}
	if first.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("tarpit content type = %s", first.Header.Get("Content-Type"))
	}
	// The first tarpit holds the only slot until it finishes; a concurrent
	// request from the same client degrades to an immediate plain block.
	degraded := make(chan int, 1)
	go func() {
		capped := &http.Client{Timeout: 5 * time.Second}
		response, e := capped.Do(deceptionGet(t, server, "/tarpit"))
		if e != nil {
			degraded <- 0
			return
		}
		defer func() {
			if e := response.Body.Close(); e != nil {
				t.Log("closing capped tarpit body:", e)
			}
		}()
		degraded <- response.StatusCode
	}()
	if status := <-degraded; status != http.StatusForbidden {
		t.Fatalf("capped tarpit status = %d, want 403", status)
	}
	rest, e := io.ReadAll(first.Body)
	if e != nil {
		t.Fatal(e)
	}
	if len(rest) == 0 && drip[0] == 0 {
		t.Fatal("tarpit wrote no bytes")
	}
	if a.deception.diverted(divertKey{site: 1, policy: 1, client: netip.MustParseAddr("127.0.0.1")}, time.Now()) {
		t.Fatal("tarpit polluted the divert table")
	}
}

// A decoy answers with a bounded generated 200 that echoes the probed path
// and never reaches the real upstream.
func TestDeceptionDecoyServesBoundedFakeResponse(t *testing.T) {
	hits := atomic.Int64{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "real upstream")
	}))
	defer upstream.Close()
	_, server := deceptionFixture(t, upstream.URL, map[string]string{"/.git/config": "decoy"}, deceptionActionSettings{DecoyBytes: 512})
	status, body, contentType := deceptionRequest(t, server, server.Client(), "/.git/config")
	if status != http.StatusOK {
		t.Fatalf("decoy status = %d", status)
	}
	if len(body) > 512 {
		t.Fatalf("decoy body %d bytes past its cap", len(body))
	}
	if !strings.Contains(body, "/.git/config") {
		t.Fatal("decoy body lost its path echo")
	}
	if !strings.Contains(contentType, "text/html") {
		t.Fatalf("decoy content type = %s", contentType)
	}
	if hits.Load() != 0 {
		t.Fatal("decoy reached the real upstream")
	}
}

func TestDecoyBodyBoundsAndEscaping(t *testing.T) {
	small := decoyBody("/x", 32)
	if len(small) != 32 {
		t.Fatalf("small decoy = %d bytes, want the cap", len(small))
	}
	long := decoyBody("/"+strings.Repeat("a", 10000), 65536)
	if len(long) > 2*decoyPathLimit+600 {
		t.Fatalf("long decoy = %d bytes, path echo not truncated", len(long))
	}
	if strings.Contains(string(long), "<script>") {
		t.Fatal("decoy body embeds unescaped markup")
	}
	escaped := decoyBody("/<b>&amp;", 65536)
	if !strings.Contains(string(escaped), "&lt;b&gt;&amp;amp;") {
		t.Fatal("decoy body did not escape the probed path")
	}
}

// A divert sends the matching client to the configured upstream, keeps
// sending them there for the whole window (sticky), never lets them back to
// the real upstream while active, and releases them when it expires.
func TestDeceptionDivertStickyWindowAndExpiry(t *testing.T) {
	hits := atomic.Int64{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "real upstream")
	}))
	defer upstream.Close()
	honeypotHits := atomic.Int64{}
	honeypot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		honeypotHits.Add(1)
		fmt.Fprint(w, "honeypot "+r.URL.Path)
	}))
	defer honeypot.Close()
	a, server := deceptionFixture(t, upstream.URL, map[string]string{"/admin": "divert"}, deceptionActionSettings{DivertUpstream: honeypot.URL, DivertSeconds: 1})
	client := &http.Client{Timeout: 5 * time.Second}
	_, body, _ := deceptionRequest(t, server, client, "/admin")
	if !strings.Contains(body, "honeypot") {
		t.Fatalf("divert did not reach the honeypot: %s", body)
	}
	// A path no rule matches still lands on the honeypot: the client stays
	// diverted for the whole window.
	_, body, _ = deceptionRequest(t, server, client, "/innocent")
	if !strings.Contains(body, "honeypot") {
		t.Fatal("sticky divert sent a diverted client to the real upstream")
	}
	if hits.Load() != 0 {
		t.Fatal("diverted client reached the real upstream")
	}
	key := divertKey{site: 1, policy: 1, client: netip.MustParseAddr("127.0.0.1")}
	if !a.deception.diverted(key, time.Now()) {
		t.Fatal("divert window lost while active")
	}
	if honeypotHits.Load() != 2 {
		t.Fatalf("honeypot saw %d requests, want 2", honeypotHits.Load())
	}
	time.Sleep(1100 * time.Millisecond)
	if a.deception.diverted(key, time.Now()) {
		t.Fatal("divert window did not expire")
	}
	_, body, _ = deceptionRequest(t, server, client, "/innocent")
	if strings.Contains(body, "honeypot") || hits.Load() == 0 {
		t.Fatal("expired divert still captured the client")
	}
}

// When the divert upstream is down, the diverted client gets a gateway error
// — never the real application.
func TestDeceptionDivertNeverFallsBackToRealUpstream(t *testing.T) {
	hits := atomic.Int64{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "real upstream")
	}))
	defer upstream.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		panic("unreachable")
	}))
	// Close immediately: the divert target refuses every connection.
	broken.Close()
	_, server := deceptionFixture(t, upstream.URL, map[string]string{"/admin": "divert"}, deceptionActionSettings{DivertUpstream: broken.URL, DivertSeconds: 60})
	client := &http.Client{Timeout: 5 * time.Second}
	status, _, _ := deceptionRequest(t, server, client, "/admin")
	if status != http.StatusBadGateway {
		t.Fatalf("broken divert status = %d, want 502", status)
	}
	if hits.Load() != 0 {
		t.Fatal("broken divert leaked the client to the real upstream")
	}
}

// Observe-mode policies never execute deception: their rules compile down to
// observe and the request flows to the real upstream.
func TestDeceptionObserveModeDoesNotExecute(t *testing.T) {
	hits := atomic.Int64{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "real upstream")
	}))
	defer upstream.Close()
	spec := probeRule("path", "", "equals", "/tarpit")
	spec.Action = "tarpit"
	rule := mustCompileRule(t, spec)
	rule.PolicyID = 1
	target, e := url.Parse(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "observe"
	// effectivePolicyRuleActionForSite downgrades a deception action under an
	// observe-mode policy, exactly as it does for block.
	if action := effectivePolicyRuleActionForSite(policySpec{Mode: "observe"}, policyRule{Spec: spec}, nil); action != "observe" {
		t.Fatalf("observe policy kept deception action %q", action)
	}
	rule.Action = "observe"
	a := &App{managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 1024)}
	a.active.Store(&snapshot{routes: map[string]*route{"managed.test": {site: Site{ID: 1, Name: "Managed", Hostnames: []string{"managed.test"}, Upstream: upstream.URL}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "Observe", Priority: 10000, Protection: policy, Rules: []compiledRule{rule}, DeceptionActions: &compiledDeceptionActions{Settings: deceptionActionSettings{TarpitSeconds: 5}}}}}})
	server := httptest.NewServer(http.HandlerFunc(a.Public))
	defer server.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	start := time.Now()
	status, body, _ := deceptionRequest(t, server, client, "/tarpit")
	if status != http.StatusOK || body != "real upstream" {
		t.Fatalf("observe mode executed deception: %d %s", status, body)
	}
	if time.Since(start) > time.Second {
		t.Fatal("observe mode tarpitted the request")
	}
	if hits.Load() != 1 {
		t.Fatal("observe mode did not reach the upstream once")
	}
}
