package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The tarpit caps hold under concurrent saturation: at most the configured
// concurrent tarpits run, and releases restore the budget.
func TestDeceptionTarpitCapsHoldUnderSaturation(t *testing.T) {
	var runtime deceptionRuntime
	cfg := deceptionActionSettings{TarpitMaxConcurrent: 4, TarpitMaxPerClient: 2}
	client := netip.MustParseAddr("198.51.100.7")
	other := netip.MustParseAddr("198.51.100.8")
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			who := client
			if admitted.Add(1)%2 == 0 {
				who = other
			}
			release := runtime.tarpitBegin(who, cfg.TarpitMaxConcurrent, cfg.TarpitMaxPerClient)
			if release == nil {
				return
			}
			defer release()
			runtime.mu.Lock()
			active := runtime.tarpits
			runtime.mu.Unlock()
			if active > cfg.TarpitMaxConcurrent {
				t.Errorf("global tarpit cap exceeded: %d", active)
			}
		}()
	}
	wg.Wait()
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if runtime.tarpits != 0 || len(runtime.clients) != 0 {
		t.Fatalf("tarpit counters leaked: %d active, %d clients", runtime.tarpits, len(runtime.clients))
	}
}

// The sticky divert table is bounded: entries expire, the cap holds, and a
// full table degrades to serving the divert without remembering it.
func TestDeceptionDivertTableBounded(t *testing.T) {
	var runtime deceptionRuntime
	now := time.Now()
	key := divertKey{site: 1, policy: 2, client: netip.MustParseAddr("198.51.100.9")}
	runtime.markDiverted(key, time.Minute, now)
	if !runtime.diverted(key, now.Add(time.Second)) {
		t.Fatal("fresh divert not reported")
	}
	if runtime.diverted(key, now.Add(2*time.Minute)) {
		t.Fatal("expired divert still reported")
	}
	for n := range maxDivertedClients + 8 {
		client := netip.AddrFrom4([4]byte{198, 51, byte(2 + n/250), byte(1 + n%250)})
		runtime.markDiverted(divertKey{site: 1, policy: 2, client: client}, time.Hour, now)
	}
	runtime.mu.Lock()
	size := len(runtime.diverts)
	runtime.mu.Unlock()
	if size > maxDivertedClients {
		t.Fatalf("divert table grew past its cap: %d", size)
	}
}

// Save-time validation pairs each deception action with its settings.
func TestDeceptionPolicyValidation(t *testing.T) {
	rule := func(action string) policyGroup {
		spec := probeRule("path", "", "equals", "/x")
		spec.Action = action
		return policyGroup{Name: "G", Rules: []policyRule{{RuleID: 1, Spec: spec}}}
	}
	cases := []struct {
		name     string
		settings *deceptionActionSettings
		group    policyGroup
		want     string
	}{
		{"divert without settings", nil, rule("divert"), "require a deception settings block"},
		{"divert without upstream", &deceptionActionSettings{DivertSeconds: 60}, rule("divert"), "divert_upstream"},
		{"divert without window", &deceptionActionSettings{DivertUpstream: "http://honeypot.internal:8080"}, rule("divert"), "divert_seconds"},
		{"tarpit without duration", &deceptionActionSettings{}, rule("tarpit"), "tarpit_seconds"},
		{"decoy without budget", &deceptionActionSettings{}, rule("decoy"), "decoy_bytes"},
		{"divert with credentials", &deceptionActionSettings{DivertUpstream: "http://user:pass@honeypot:8080", DivertSeconds: 60}, rule("divert"), "credentials"},
		{"tarpit duration out of range", &deceptionActionSettings{TarpitSeconds: 301}, rule("tarpit"), "tarpit_seconds"},
		{"decoy budget out of range", &deceptionActionSettings{DecoyBytes: 65537}, rule("decoy"), "decoy_bytes"},
	}
	for _, c := range cases {
		e := validateDeceptionActionPolicy(c.settings, []policyGroup{c.group})
		if e == nil || !strings.Contains(e.Error(), c.want) {
			t.Errorf("%s: got %v, want error mentioning %q", c.name, e, c.want)
		}
	}
	complete := &deceptionActionSettings{DivertUpstream: "http://honeypot.internal:8080", DivertSeconds: 300, TarpitSeconds: 30, DecoyBytes: 4096}
	for _, action := range []string{"divert", "tarpit", "decoy"} {
		if e := validateDeceptionActionPolicy(complete, []policyGroup{rule(action)}); e != nil {
			t.Errorf("complete settings rejected %s rule: %v", action, e)
		}
	}
	if e := validateDeceptionActionPolicy(complete, nil); e != nil {
		t.Errorf("settings without rules rejected: %v", e)
	}
	// A rule action outside the vocabulary is still rejected.
	bad := probeRule("path", "", "equals", "/x")
	bad.Action = "confuse"
	if _, e := compileRule(bad); e == nil || !strings.Contains(e.Error(), "action must be") {
		t.Fatal("unknown action accepted")
	}
	// Deception actions are valid rule actions on their own.
	for _, action := range []string{"divert", "tarpit", "decoy"} {
		s := probeRule("path", "", "equals", "/x")
		s.Action = action
		if _, e := compileRule(s); e != nil {
			t.Fatalf("deception action %s rejected at the rule layer: %v", action, e)
		}
	}
}

// The rule-result scan picks one deception action with divert outranking
// tarpit outranking decoy, and ignores plain observe and block results.
func TestDeceptionActionPrecedence(t *testing.T) {
	results := []RuleResult{{Action: "block", Result: "matched"}, {Action: "decoy", Result: "matched"}}
	if action := deceptionActionFor(results); action != "decoy" {
		t.Fatalf("decoy not picked: %q", action)
	}
	results = []RuleResult{{Action: "decoy", Result: "matched"}, {Action: "tarpit", Result: "matched"}, {Action: "divert", Result: "not_matched"}}
	if action := deceptionActionFor(results); action != "tarpit" {
		t.Fatalf("tarpit not picked over decoy: %q", action)
	}
	results = []RuleResult{{Action: "tarpit", Result: "matched"}, {Action: "divert", Result: "matched"}}
	if action := deceptionActionFor(results); action != "divert" {
		t.Fatalf("divert not picked over tarpit: %q", action)
	}
	results = []RuleResult{{Action: "divert", Result: "not_matched"}, {Action: "block", Result: "matched"}, {Action: "observe", Result: "matched"}}
	if action := deceptionActionFor(results); action != "" {
		t.Fatalf("unmatched or plain results produced %q", action)
	}
}

// A deception action that lost its settings degrades to a plain block at
// binding compile: the client never reaches the real upstream.
func TestDeceptionDegradesToBlockWhenUnconfigured(t *testing.T) {
	binding := compiledPolicyBinding{}
	for _, action := range []string{"divert", "tarpit", "decoy"} {
		if binding.deceptionReadyFor(action) {
			t.Fatalf("empty binding ready for %s", action)
		}
	}
	binding.DeceptionActions = &compiledDeceptionActions{Settings: deceptionActionSettings{DivertSeconds: 60}, DivertTarget: &url.URL{Scheme: "http", Host: "honeypot.internal:8080"}}
	if !binding.deceptionReadyFor("divert") {
		t.Fatal("configured binding not ready for divert")
	}
	if binding.deceptionReadyFor("tarpit") || binding.deceptionReadyFor("decoy") {
		t.Fatal("binding ready for unconfigured actions")
	}
}

// The sealed snapshot cache carries deception settings and rebuilds the
// divert proxy from the restored routes.
func TestDeceptionSnapshotCacheRoundTrip(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	settings := deceptionActionSettings{DivertUpstream: "http://honeypot.internal:8080", DivertSeconds: 300, TarpitSeconds: 30, TarpitMaxConcurrent: 8, TarpitMaxPerClient: 2, DecoyBytes: 2048}
	target, e := divertTargetFor(settings.DivertUpstream)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	binding := compiledPolicyBinding{ID: 9, Revision: 1, Name: "Cached deception", Priority: 10000, Protection: policy, DeceptionActions: &compiledDeceptionActions{Settings: settings, DivertTarget: target}}
	s := &snapshot{version: 5, routes: map[string]*route{"cached.test": {site: Site{ID: 3, Name: "Cached", Hostnames: []string{"cached.test"}, Upstream: "http://real.internal:80"}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{3: {binding}}}
	sealed, e := a.archiveSnapshot(s, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	restored, e := a.decodeSnapshot(sealed, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	selected := selectPolicy(restored.policyBindings[3], netip.MustParseAddr("203.0.113.4"), true)
	if selected == nil || selected.DeceptionActions == nil {
		t.Fatal("restored cache lost the deception settings")
	}
	if selected.DeceptionActions.Settings != settings {
		t.Fatalf("restored settings = %+v", selected.DeceptionActions.Settings)
	}
	if selected.DeceptionActions.Proxy == nil {
		t.Fatal("restored cache did not rebuild the divert proxy")
	}
}

// Settings survive a JSON round trip through the stored policy spec.
func TestDeceptionSettingsJSONRoundTrip(t *testing.T) {
	raw := `{"divert_upstream":"http://honeypot.internal:8080","divert_seconds":300,"tarpit_seconds":30,"tarpit_max_concurrent":8,"tarpit_max_per_client":2,"decoy_bytes":2048}`
	var settings deceptionActionSettings
	if e := json.Unmarshal([]byte(raw), &settings); e != nil {
		t.Fatal(e)
	}
	out, e := json.Marshal(settings)
	if e != nil {
		t.Fatal(e)
	}
	var back deceptionActionSettings
	if e := json.Unmarshal(out, &back); e != nil {
		t.Fatal(e)
	}
	if back != settings {
		t.Fatalf("round trip lost settings: %+v", back)
	}
}

// deceptionCompositionBody requests a path through the public gateway and
// returns the status code with the response body, for asserting deception
// answers end to end.
func deceptionCompositionBody(a *App, path, remote string) (int, string) {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://stack.test"+path, nil)
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	a.Public(w, r)
	return w.Code, w.Body.String()
}

// deceptionRule saves a rule with a deception action through the rules API.
func deceptionRule(t *testing.T, api testAPI, action, path string) int64 {
	t.Helper()
	spec := probeRule("path", "", "equals", path)
	spec.Name = action + " probe"
	spec.Action = action
	return mustID(t, api.call("POST", "/api/rules", spec, 200))
}

// Saving a policy whose rules use a deception action without the matching
// knob is rejected; with the knob the save is accepted.
func TestDeceptionPolicySaveRequiresPairedSettings(t *testing.T) {
	t.Parallel()
	_, api, site := compositionFixture(t)
	rule := deceptionRule(t, api, "divert", "/deception/probe")
	unpaired := compositionPolicy("Unpaired divert", "block", []int64{rule}, site, nil, 10)
	body := api.call("POST", "/api/policies", unpaired, 400)
	if !strings.Contains(string(body), "deception") {
		t.Fatalf("the rejection must name the unpaired action, got %s", body)
	}
	unpaired.Spec.DeceptionActions = &deceptionActionSettings{DivertUpstream: "http://127.0.0.1:9", DivertSeconds: 60}
	mustID(t, api.call("POST", "/api/policies", unpaired, 200))
}

// The divert action executes end to end through the policy stack: the
// matched client is proxied to the alternate upstream, and the divert is
// sticky for that client on later requests that match no rule.
func TestDeceptionDivertExecutesThroughPolicyStack(t *testing.T) {
	t.Parallel()
	a, api, site := compositionFixture(t)
	var hits int64
	honeypot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		fmt.Fprint(w, "honeypot "+r.URL.Path)
	}))
	t.Cleanup(honeypot.Close)
	rule := deceptionRule(t, api, "divert", "/deception/probe")
	mustID(t, api.call("POST", "/api/policies", compositionPolicy("Fallback", "off", nil, site, nil, 10000), 200))
	divert := compositionPolicy("Diverting member", "block", []int64{rule}, site, []string{"10.0.0.0/8"}, 10)
	divert.Spec.DeceptionActions = &deceptionActionSettings{DivertUpstream: honeypot.URL, DivertSeconds: 60}
	mustID(t, api.call("POST", "/api/policies", divert, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if code, body := deceptionCompositionBody(a, "/deception/probe", "10.1.2.3:4000"); code != 200 || !strings.Contains(body, "honeypot /deception/probe") {
		t.Fatalf("the matched client must reach the divert upstream, got %d %s", code, body)
	}
	if code, body := deceptionCompositionBody(a, "/ordinary", "10.1.2.3:4000"); code != 200 || !strings.Contains(body, "honeypot /ordinary") {
		t.Fatalf("the diverted client must stay diverted, got %d %s", code, body)
	}
	if n := atomic.LoadInt64(&hits); n != 2 {
		t.Fatal("the honeypot must see both requests, got", n)
	}
	if code := compositionRequest(a, "/ordinary", "203.0.113.9:4000"); code != 202 {
		t.Fatal("an out-of-scope client must reach the application, got", code)
	}
}

// A stacked scope composes the whole deception block of the first member
// that configures one: the second member's divert rule is not paired with
// the composed block, so it degrades to a plain block instead of diverting.
func TestDeceptionComposesFirstMembersWholeBlock(t *testing.T) {
	t.Parallel()
	a, api, site := compositionFixture(t)
	var hits int64
	honeypot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&hits, 1)
		fmt.Fprint(w, "honeypot")
	}))
	t.Cleanup(honeypot.Close)
	rule := deceptionRule(t, api, "divert", "/deception/probe")
	mustID(t, api.call("POST", "/api/policies", compositionPolicy("Fallback", "off", nil, site, nil, 10000), 200))
	lead := compositionPolicy("Decoy-only lead", "block", nil, site, []string{"10.0.0.0/8"}, 10)
	lead.Spec.DeceptionActions = &deceptionActionSettings{DecoyBytes: 128}
	second := compositionPolicy("Diverting second", "block", []int64{rule}, site, []string{"10.0.0.0/8"}, 20)
	second.Spec.DeceptionActions = &deceptionActionSettings{DivertUpstream: honeypot.URL, DivertSeconds: 60}
	mustID(t, api.call("POST", "/api/policies", lead, 200))
	mustID(t, api.call("POST", "/api/policies", second, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if code, body := deceptionCompositionBody(a, "/deception/probe", "10.1.2.3:4000"); code != 403 || strings.Contains(body, "honeypot") {
		t.Fatalf("the divert rule must degrade to block under the lead member's block, got %d %s", code, body)
	}
	if n := atomic.LoadInt64(&hits); n != 0 {
		t.Fatal("the degraded divert must not reach the honeypot, got", n)
	}
}
