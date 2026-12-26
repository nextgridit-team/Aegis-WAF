package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type explainFixture struct {
	app          *App
	snapshot     *snapshot
	upstreamHits *atomic.Int64
	site         int64
	ruleID       int64
	policy       *protectionPolicy
}

func newExplainFixture(t *testing.T) *explainFixture {
	t.Helper()
	hits := &atomic.Int64{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	t.Cleanup(upstream.Close)
	target, e := url.Parse(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	settings := defaultProtection()
	policy, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	spec := probeRule("path", "", "equals", "/blocked")
	spec.Name = "Blocked path"
	rule := mustCompileRule(t, spec)
	rule.ID = 7
	rule.PolicyID = 1
	rule.PolicyRevision = 1
	rule.GroupName = "Paths"
	binding := compiledPolicyBinding{ID: 1, Name: "Explain policy", Revision: 1, Priority: 10000, Protection: policy, Rules: []compiledRule{rule}}
	site := Site{ID: 1, Name: "Explain app", Hostnames: []string{"explain.test"}, Upstream: upstream.URL, TrafficProfile: "web"}
	snap := &snapshot{
		routes:         map[string]*route{"explain.test": {site: site, proxy: newProxy(target, false)}},
		policyBindings: map[int64][]compiledPolicyBinding{1: {binding}},
		protection:     map[int64]*protectionPolicy{1: policy},
		rules:          map[int64][]compiledRule{1: {rule}},
	}
	a := &App{access: make(chan accessEvent, 16)}
	a.active.Store(snap)
	return &explainFixture{app: a, snapshot: snap, upstreamHits: hits, site: 1, ruleID: 7, policy: policy}
}

func explainRequestFor(t *testing.T, a *App, input any) requestExplanation {
	t.Helper()
	body, e := json.Marshal(input)
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequestWithContext(context.Background(), "POST", "/api/request-explanations", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	if e := a.explainRequest(w, r, identity{}); e != nil {
		t.Fatalf("explain request: %v", e)
	}
	if w.Code != 200 {
		t.Fatalf("explain status %d: %s", w.Code, w.Body.String())
	}
	var explanation requestExplanation
	if e := json.Unmarshal(w.Body.Bytes(), &explanation); e != nil {
		t.Fatalf("explain JSON: %v: %s", e, w.Body.String())
	}
	return explanation
}

func liveExplainProbe(t *testing.T, a *App, path, clientIP string) (int, accessEvent) {
	t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://explain.test"+path, nil)
	request.Host = "explain.test"
	request.RemoteAddr = clientIP + ":1234"
	w := httptest.NewRecorder()
	a.Public(w, request)
	select {
	case event := <-a.access:
		return w.Code, event
	case <-time.After(time.Second):
		t.Fatal("missing access event")
		return 0, accessEvent{}
	}
}

func hasExplanationRule(explanation requestExplanation, id int64, name string) bool {
	for _, rule := range explanation.Rules {
		if rule.ID == id && (name == "" || rule.Name == name) {
			return true
		}
	}
	return false
}

func hasExplanationUnknown(explanation requestExplanation, part string) bool {
	for _, unknown := range explanation.Unknowns {
		if unknown.Part == part {
			return true
		}
	}
	return false
}

func hasExplanationLayer(explanation requestExplanation, layer, outcome string) bool {
	for _, entry := range explanation.Layers {
		if entry.Layer == layer && entry.Outcome == outcome {
			return true
		}
	}
	return false
}

// TestExplainRequestMatchesLiveTraffic compares the explanation call with the
// live request path for allowed and blocked requests across the custom-rule
// and network layers.
func TestExplainRequestMatchesLiveTraffic(t *testing.T) {
	f := newExplainFixture(t)
	status, event := liveExplainProbe(t, f.app, "/allowed", "198.51.100.5")
	if status != 200 || event.blocked {
		t.Fatalf("live allowed request: %d blocked=%v", status, event.blocked)
	}
	allowed := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/allowed", ClientIP: "198.51.100.5"}})
	if allowed.Decision != "allow" || hasExplanationLayer(allowed, "custom_rule", "block") {
		t.Fatalf("explanation allowed request: %+v", allowed)
	}
	status, event = liveExplainProbe(t, f.app, "/blocked", "198.51.100.5")
	if status != 403 || !event.blocked {
		t.Fatalf("live blocked request: %d blocked=%v", status, event.blocked)
	}
	blocked := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/blocked", ClientIP: "198.51.100.5"}})
	if blocked.Decision != "block" || blocked.Layer != "custom_rule" || blocked.Status != 403 {
		t.Fatalf("explanation blocked request: %+v", blocked)
	}
	if !hasExplanationRule(blocked, f.ruleID, "Blocked path") {
		t.Fatalf("rule id and name missing: %+v", blocked.Rules)
	}
	if len(blocked.Matched) == 0 || blocked.Matched[0].Field != "path" || blocked.Matched[0].Op != "equals" {
		t.Fatalf("matched request part missing: %+v", blocked.Matched)
	}
	if blocked.Application == nil || blocked.Application.ID != 1 || blocked.Policy == nil || blocked.Policy.ID != 1 {
		t.Fatalf("application or policy missing: %+v", blocked)
	}

	// The network layer blocks too and matches the live response.
	networkPolicy, e := compileNetworkAccess(networkAccessSettings{BlockCIDRs: []string{"203.0.113.0/24"}}, "block")
	if e != nil {
		t.Fatal(e)
	}
	f.policy.network = networkPolicy
	status, event = liveExplainProbe(t, f.app, "/allowed", "203.0.113.7")
	if status != 403 || !event.blocked || event.network.Decision != "cidr_block" {
		t.Fatalf("live network block: %d %+v", status, event)
	}
	network := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/allowed", ClientIP: "203.0.113.7"}})
	if network.Decision != "block" || network.Layer != "network_access" || network.Status != 403 {
		t.Fatalf("explanation network block: %+v", network)
	}
}

func TestExplainRequestManagedMatchesLive(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	app := managedPublicFixture(t, up.URL)
	body := explainRequestInput{Request: &explainRequestSpec{Host: "managed.test", Method: "GET", Path: "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", ClientIP: "192.0.2.1"}}
	explained := explainRequestFor(t, app, body)
	if explained.Decision != "block" || explained.Layer != "managed_signatures" {
		t.Fatalf("managed attack explanation: %+v", explained)
	}
	if len(explained.Rules) == 0 || explained.Rules[0].Name == "" || explained.Threshold == nil || explained.Score == nil || *explained.Score < *explained.Threshold {
		t.Fatalf("managed rule names, score and threshold missing: %+v", explained)
	}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://managed.test/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", nil)
	request.RemoteAddr = "192.0.2.1:1234"
	request.Header.Set("User-Agent", "curl/8")
	w := httptest.NewRecorder()
	app.Public(w, request)
	if w.Code != 403 {
		t.Fatalf("live managed block got %d: %s", w.Code, w.Body.String())
	}
	<-app.access
	allowed := explainRequestFor(t, app, explainRequestInput{Request: &explainRequestSpec{Host: "managed.test", Path: "/hello", ClientIP: "192.0.2.1"}})
	if allowed.Decision != "allow" {
		t.Fatalf("managed benign explanation: %+v", allowed)
	}
}

func TestExplainRequestIsReadOnly(t *testing.T) {
	hits := &atomic.Int64{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer upstream.Close()
	target, e := url.Parse(upstream.URL)
	if e != nil {
		t.Fatal(e)
	}
	settings := defaultProtection()
	settings.Mode = "block"
	settings.RequestsPerSecond = 1
	settings.Burst = 1
	settings.SiteRequestsPerSecond = 1000
	settings.SiteBurst = 2000
	policy, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	site := Site{ID: 1, Name: "Read only", Hostnames: []string{"explain.test"}, Upstream: upstream.URL}
	snap := &snapshot{
		routes:         map[string]*route{"explain.test": {site: site, proxy: newProxy(target, false)}},
		policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "Rate", Revision: 1, Priority: 10000, Protection: policy}}},
		protection:     map[int64]*protectionPolicy{1: policy},
	}
	a := &App{access: make(chan accessEvent, 16)}
	a.active.Store(snap)
	for n := 0; n < 3; n++ {
		explained := explainRequestFor(t, a, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/", ClientIP: "198.51.100.9"}})
		if explained.Decision != "allow" || !hasExplanationUnknown(explained, "rate_limit_state") || !hasExplanationLayer(explained, "rate_limit", "unknown") {
			t.Fatalf("rate state was not named unknown: %+v", explained)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("explanation sent %d requests upstream", hits.Load())
	}
	if len(a.access) != 0 {
		t.Fatal("explanation stored an access event")
	}
	if len(a.flood.buckets) != 0 {
		t.Fatal("explanation consumed live rate state")
	}
	status, event := liveExplainProbe(t, a, "/", "198.51.100.9")
	if status != 200 || event.blocked {
		t.Fatalf("first live request after explanation was blocked: %d %+v", status, event)
	}
	status, event = liveExplainProbe(t, a, "/", "198.51.100.9")
	if status != 429 || !event.blocked {
		t.Fatalf("second live request was not rate limited: %d %+v", status, event)
	}
}

func TestSimulationTestPayloadExplanationMatchesCall(t *testing.T) {
	f := newExplainFixture(t)
	payload := simulationPayload{Host: "explain.test", Method: "GET", Path: "/blocked", ClientIP: "198.51.100.5"}
	explanation, e := simulatePayloadExplanation(context.Background(), &App{}, f.snapshot, payload)
	if e != nil {
		t.Fatal(e)
	}
	called := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: payload.Host, Method: payload.Method, Path: payload.Path, ClientIP: payload.ClientIP}})
	simJSON, e := json.Marshal(explanation)
	if e != nil {
		t.Fatal(e)
	}
	callJSON, e := json.Marshal(called)
	if e != nil {
		t.Fatal(e)
	}
	if string(simJSON) != string(callJSON) {
		t.Fatalf("simulation explanation differs from explanation call:\n%s\n%s", simJSON, callJSON)
	}
	if explanation.Decision != "block" || !hasExplanationRule(explanation, f.ruleID, "Blocked path") {
		t.Fatalf("simulation explanation: %+v", explanation)
	}
	outcome, ids, e := simulatePayload(context.Background(), &App{}, f.snapshot, payload)
	if e != nil || outcome != "block" || len(ids) != 1 || ids[0] != f.ruleID {
		t.Fatalf("simulatePayload compatibility: %q %v %v", outcome, ids, e)
	}
}
