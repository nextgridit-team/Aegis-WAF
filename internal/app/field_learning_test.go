package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestFieldLearningModeValidation(t *testing.T) {
	t.Parallel()
	for mode, ok := range map[string]bool{"off": true, "observe": true, "": false, "on": false, "learn": false} {
		settings := &fieldLearningSettings{Mode: mode}
		if err := settings.normalize(); err != nil && ok {
			t.Errorf("mode %q: unexpected error %v", mode, err)
		} else if err == nil && !ok {
			t.Errorf("mode %q: expected an error", mode)
		}
	}
}

func TestFieldLearningShapeClassifier(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"42":                "numeric",
		"2026-12-22":        "numeric",
		"user_id":           "identifier",
		"shopcart":          "identifier",
		"thanks that helps": "prose",
		"<p>hello team</p>": "markup",
		"status:ok":         "search",
		"name=x":            "search",
		"name = x":          "prose",
		"":                  "",
	} {
		if got := classifyFieldShape(value); got != want {
			t.Errorf("classifyFieldShape(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestFieldLearningCapture(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://learn.test/page?q=search+term&user=sam42", strings.NewReader("notes=thanks+that+helps&count=7"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(context.WithValue(r.Context(), fieldLearningKey{}, true))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if blocked {
		t.Fatal("the learning request must not be blocked")
	}
	captured := map[string]learningField{}
	for _, field := range result.LearningFields {
		captured[field.source+":"+field.name] = field
	}
	for _, want := range []string{"query:q", "query:user", "body:notes", "body:count"} {
		if _, ok := captured[want]; !ok {
			t.Errorf("field %s not captured: %v", want, result.LearningFields)
		}
	}
}

func TestFieldLearningObserverClientsAndShapes(t *testing.T) {
	t.Parallel()
	store := newFieldLearningStore()
	fields := []learningField{{source: "query", name: "q", value: "status:ok"}}
	for i := 0; i < 10; i++ {
		store.observe(learningObservation{site: 1, method: "GET", path: "/search", client: "client-a", fields: fields, window: time.Hour})
	}
	snapshot := store.snapshot(1)
	if len(snapshot.Endpoints) != 1 {
		t.Fatalf("endpoints = %d, want 1", len(snapshot.Endpoints))
	}
	summary := snapshot.Endpoints[0].Fields["query:q"]
	if summary.Samples != 10 || summary.Clients != 1 {
		t.Errorf("samples=%d clients=%d, want 10/1", summary.Samples, summary.Clients)
	}
	if summary.Shapes["search"] != 10 {
		t.Errorf("search shape = %d, want 10", summary.Shapes["search"])
	}
	if summary.MinLen != len("status:ok") || summary.MaxLen != len("status:ok") {
		t.Errorf("length range = %d..%d", summary.MinLen, summary.MaxLen)
	}
	store.observe(learningObservation{site: 1, method: "GET", path: "/search", client: "client-b", fields: fields, window: time.Hour})
	if summary := store.snapshot(1).Endpoints[0].Fields["query:q"]; summary.Clients != 2 {
		t.Errorf("clients = %d after a second client, want 2", summary.Clients)
	}
}

func TestFieldLearningCapsHold(t *testing.T) {
	t.Parallel()
	store := newFieldLearningStore()
	// A high-cardinality path flood: far more endpoints than the cap.
	for i := 0; i < fieldLearningMaxEndpoints+50; i++ {
		store.observe(learningObservation{site: 1, method: "GET", path: fmt.Sprintf("/flood/%d", i), client: "client", fields: []learningField{{source: "query", name: "x", value: "1"}}, window: time.Hour})
	}
	snapshot := store.snapshot(1)
	if len(snapshot.Endpoints) > fieldLearningMaxEndpoints {
		t.Errorf("endpoints = %d, cap is %d", len(snapshot.Endpoints), fieldLearningMaxEndpoints)
	}
	// A parameter flood on one endpoint: the field cap holds.
	base := []learningField{}
	for i := 0; i < fieldLearningMaxFields+50; i++ {
		base = append(base, learningField{source: "query", name: fmt.Sprintf("f%d", i), value: "1"})
	}
	store.observe(learningObservation{site: 2, method: "GET", path: "/params", client: "client", fields: base, window: time.Hour})
	snapshot = store.snapshot(2)
	if len(snapshot.Endpoints) != 1 {
		t.Fatalf("endpoints = %d, want 1", len(snapshot.Endpoints))
	}
	if count := len(snapshot.Endpoints[0].Fields); count > fieldLearningMaxFields {
		t.Errorf("fields = %d, cap is %d", count, fieldLearningMaxFields)
	}
}

func TestFieldLearningSiteCapEvicts(t *testing.T) {
	t.Parallel()
	store := newFieldLearningStore()
	for i := 0; i < fieldLearningMaxSites+10; i++ {
		store.observe(learningObservation{site: int64(i), method: "GET", path: "/p", client: "client", fields: []learningField{{source: "query", name: "x", value: "1"}}, window: time.Hour})
	}
	if len(store.sites) > fieldLearningMaxSites {
		t.Errorf("sites = %d, cap is %d", len(store.sites), fieldLearningMaxSites)
	}
}

func TestFieldLearningEmptyValueSkipped(t *testing.T) {
	t.Parallel()
	store := newFieldLearningStore()
	store.observe(learningObservation{site: 1, method: "GET", path: "/search", client: "client-a", fields: []learningField{{source: "query", name: "q", value: ""}}, window: time.Hour})
	if stored := store.snapshot(1); len(stored.Endpoints) != 0 {
		t.Fatalf("an empty value must teach nothing, got %+v", stored)
	}
	store.observe(learningObservation{site: 1, method: "GET", path: "/search", client: "client-a", window: time.Hour, fields: []learningField{
		{source: "query", name: "q", value: ""},
		{source: "query", name: "page", value: "2"},
	}})
	snapshot := store.snapshot(1)
	if len(snapshot.Endpoints) != 1 || len(snapshot.Endpoints[0].Fields) != 1 {
		t.Fatalf("only the non-empty field must be recorded, got %+v", snapshot.Endpoints)
	}
	if _, ok := snapshot.Endpoints[0].Fields["query:page"]; !ok {
		t.Errorf("the non-empty field must be recorded, got %+v", snapshot.Endpoints[0].Fields)
	}
}

// TestFieldLearningGateArms pins every arm of the poisoning gate: a request
// carrying any of them teaches nothing.
func TestFieldLearningGateArms(t *testing.T) {
	t.Parallel()
	if (&requestFlow{}).requestTeachesNothing() {
		t.Error("an unflagged request must teach")
	}
	arms := []struct {
		name string
		flow *requestFlow
	}{
		{"blocked", &requestFlow{blocked: true}},
		{"protection blocked", &requestFlow{protectionBlocked: true}},
		{"managed blocked", &requestFlow{managedBlocked: true}},
		{"bot blocked", &requestFlow{botBlocked: true}},
		{"method blocked", &requestFlow{methodBlocked: true}},
		{"network blocked", &requestFlow{network: networkAccessResult{Blocked: true}}},
		{"bot scored", &requestFlow{botDecision: botResult{Score: 1}}},
		{"managed rule hit", &requestFlow{managedResult: managedSignatureResult{RuleIDs: []int{942100}}}},
		{"custom rule result", &requestFlow{results: []RuleResult{{RuleID: 7, Action: "observe", Result: "matched"}}}},
	}
	for _, arm := range arms {
		if !arm.flow.requestTeachesNothing() {
			t.Errorf("%s: the request must teach nothing", arm.name)
		}
	}
}

// fieldLearningAPI starts a replica with an administrator session and an
// upstream, so a test can save a policy and probe through the public path.
func fieldLearningAPI(t *testing.T) (*App, testAPI, string) {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "field learning password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "field learning password 123"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	return a, api, up.URL
}

// fieldLearningPolicyInput is the policy the end-to-end test saves: the
// documented configuration surface, managed signatures observing so the
// inspection (where the capture runs) is active.
func fieldLearningPolicyInput(t *testing.T, name string, site int64, learning *fieldLearningSettings) policyInput {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	return policyInput{Spec: policySpecInput{Name: name, Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "observe"}, FieldLearning: learning, Groups: []policyGroupInput{}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
}

// fieldLearningRead is the management read's shape for the end-to-end test.
type fieldLearningRead struct {
	Endpoints []struct {
		Method string `json:"method"`
		Path   string `json:"path"`
		Fields map[string]struct {
			Samples int            `json:"samples"`
			Clients int            `json:"clients"`
			Shapes  map[string]int `json:"shapes"`
		} `json:"fields"`
	} `json:"endpoints"`
}

// TestFieldLearningPolicySpecEndToEnd drives the documented configuration
// surface end to end: field_learning saved on the policy spec reaches the
// compiled binding, an allowed request through the public path teaches the
// observer, and the management read returns the summary. A policy without the
// option overrides a site-protection value, like every other overlaid field.
func TestFieldLearningPolicySpecEndToEnd(t *testing.T) {
	a, api, upstreamURL := fieldLearningAPI(t)
	ctx := context.Background()
	// The site's own protection observes, and the policy saved below does not
	// carry the option: the policy overlay wins and learning stays off.
	protection := defaultProtection()
	protection.FieldLearning = &fieldLearningSettings{Mode: "observe"}
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Field learning app", "hostnames": []string{"fields.test"}, "upstream": upstreamURL, "enabled": true, "redirect_https": false, "protection": protection}, 200))
	policy := mustID(t, api.call("POST", "/api/policies", fieldLearningPolicyInput(t, "No learning", site, nil), 200))
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	binding := selectPolicy(a.active.Load().policyBindings[site], netip.MustParseAddr("198.51.100.7"), true)
	if binding == nil || binding.Protection.FieldLearning != nil {
		t.Fatalf("a policy without field_learning must override the site's value, got %+v", binding)
	}
	probe := func(path string) int {
		r := httptest.NewRequestWithContext(ctx, "POST", "http://fields.test"+path, strings.NewReader("note=thanks+that+helps"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "198.51.100.7:3000"
		w := httptest.NewRecorder()
		a.Public(w, r)
		return w.Code
	}
	if code := probe("/search?q=status:ok"); code != 200 {
		t.Fatalf("allowed request must forward, got %d", code)
	}
	if stored := a.learning().snapshot(site); len(stored.Endpoints) != 0 {
		t.Fatalf("learning must stay off while no policy observes, got %+v", stored)
	}
	// An invalid mode is refused, never silently dropped.
	rejected := fieldLearningPolicyInput(t, "No learning", site, &fieldLearningSettings{Mode: "on"})
	rejected.Revision = 1
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), rejected, 400)
	// Saving the documented key stores it and arms the observer.
	enabled := fieldLearningPolicyInput(t, "No learning", site, &fieldLearningSettings{Mode: "observe"})
	enabled.Revision = 1
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), enabled, 200)
	var stored []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	saved := false
	for _, view := range stored {
		if view.ID == policy {
			saved = view.Spec.FieldLearning != nil && view.Spec.FieldLearning.Mode == "observe"
		}
	}
	if !saved {
		t.Fatalf("field_learning was dropped from the saved policy spec: %+v", stored)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	binding = selectPolicy(a.active.Load().policyBindings[site], netip.MustParseAddr("198.51.100.7"), true)
	if binding == nil || binding.Protection.FieldLearning == nil || binding.Protection.FieldLearning.Mode != "observe" {
		t.Fatalf("the policy's field_learning must reach the compiled binding, got %+v", binding)
	}
	if code := probe("/search?q=status:ok"); code != 200 {
		t.Fatalf("allowed request must forward, got %d", code)
	}
	var read fieldLearningRead
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/field-learning?site_id=%d", site), nil, 200), &read); e != nil {
		t.Fatal(e)
	}
	if len(read.Endpoints) != 1 || len(read.Endpoints[0].Fields) != 2 {
		t.Fatalf("expected one endpoint with the query and body fields, got %+v", read.Endpoints)
	}
	for name, shape := range map[string]string{"query:q": "search", "body:note": "prose"} {
		field, ok := read.Endpoints[0].Fields[name]
		if !ok || field.Samples != 1 || field.Clients != 1 || field.Shapes[shape] != 1 {
			t.Fatalf("field %s summary = %+v (present=%v)", name, field, ok)
		}
	}
}

// TestFieldLearningSettingsRefusalsCarryStableCodes pins the refusal shape of
// the field-learning option on the policy save path and of the site_id filter
// on the field-learning reads: each refusal keeps its sentence and 400 status
// beside the stable code, the field path, the received value, the range limit
// or allowed values, and a hint.
func TestFieldLearningSettingsRefusalsCarryStableCodes(t *testing.T) {
	_, api, _, site := refusalFixture(t)
	input := policyInput{Spec: policySpecInput{Name: "Field learning refusal", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	policy := mustID(t, api.call("POST", "/api/policies", input, 200))
	cases := []struct {
		Name     string
		Learning *fieldLearningSettings
		Code     string
		Field    string
		Received any
		Limit    *refusalLimit
		Allowed  []string
		Sentence string
	}{
		{"mode", &fieldLearningSettings{Mode: "on"}, codeInvalidValue, "spec.field_learning.mode", "on", nil, []string{"off", "observe"}, "field_learning mode must be off or observe"},
		{"min_samples", &fieldLearningSettings{Mode: "observe", MinSamples: fieldLearningMaxMinSamples + 1}, codeOutOfRange, "spec.field_learning.min_samples", fieldLearningMaxMinSamples + 1, rangeLimit(1, fieldLearningMaxMinSamples), nil, "field_learning min_samples must be between 1 and 100000"},
		{"min_clients", &fieldLearningSettings{Mode: "observe", MinClients: fieldLearningMaxClients + 1}, codeOutOfRange, "spec.field_learning.min_clients", fieldLearningMaxClients + 1, rangeLimit(fieldLearningMinClients, fieldLearningMaxClients), nil, "field_learning min_clients must be between 2 and 128"},
		{"window_seconds", &fieldLearningSettings{Mode: "observe", WindowSeconds: fieldLearningMinWindowSeconds - 1}, codeOutOfRange, "spec.field_learning.window_seconds", fieldLearningMinWindowSeconds - 1, rangeLimit(fieldLearningMinWindowSeconds, fieldLearningMaxWindowSeconds), nil, "field_learning window_seconds must be between 60 and 86400"},
	}
	for _, c := range cases {
		input.Spec.FieldLearning = c.Learning
		input.Revision = 1
		body := decodeRefusalBody(t, string(api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), input, 400)))
		if body.Code != c.Code || body.Field != c.Field || body.Error != c.Sentence || body.Hint == "" {
			t.Fatalf("%s refusal = %+v, want code=%s field=%s sentence=%q", c.Name, body, c.Code, c.Field, c.Sentence)
		}
		if fmt.Sprint(body.Received) != fmt.Sprint(c.Received) {
			t.Fatalf("%s received = %v, want %v", c.Name, body.Received, c.Received)
		}
		if c.Limit != nil && (body.Limit == nil || fmt.Sprint(body.Limit.Minimum) != fmt.Sprint(c.Limit.Minimum) || fmt.Sprint(body.Limit.Maximum) != fmt.Sprint(c.Limit.Maximum)) {
			t.Fatalf("%s limit = %+v, want %+v", c.Name, body.Limit, c.Limit)
		}
		if c.Allowed != nil && fmt.Sprint(body.Allowed) != fmt.Sprint(c.Allowed) {
			t.Fatalf("%s allowed = %v, want %v", c.Name, body.Allowed, c.Allowed)
		}
	}
	read := decodeRefusalBody(t, string(api.call("GET", "/api/field-learning?site_id=abc", nil, 400)))
	if read.Code != codeInvalidValue || read.Field != "site_id" || read.Error != "site_id must be a positive integer" || read.Hint == "" {
		t.Fatalf("site_id refusal = %+v", read)
	}
}

// TestFieldLearningGateEndToEnd drives the poisoning gate through the real
// request path: an allowed request teaches, a request the managed engine
// flags in Observe mode teaches nothing, a custom rule observing a match
// teaches nothing, a managed-blocked request teaches nothing, and a
// bot-flagged request teaches nothing.
func TestFieldLearningGateEndToEnd(t *testing.T) {
	a, api, upstreamURL := fieldLearningAPI(t)
	ctx := context.Background()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Field learning gate app", "hostnames": []string{"gate.test"}, "upstream": upstreamURL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	input := fieldLearningPolicyInput(t, "Learning gate", site, &fieldLearningSettings{Mode: "observe"})
	policy := mustID(t, api.call("POST", "/api/policies", input, 200))
	revision := int64(1)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	send := func(query, userAgent string) (int, accessEvent) {
		r := httptest.NewRequestWithContext(ctx, "GET", "http://gate.test/search"+query, nil)
		r.Header.Set("User-Agent", userAgent)
		r.RemoteAddr = "198.51.100.7:3000"
		w := httptest.NewRecorder()
		a.Public(w, r)
		return w.Code, <-a.access
	}
	snapshotJSON := func() string {
		data, e := json.Marshal(a.learning().snapshot(site))
		if e != nil {
			t.Fatal(e)
		}
		return string(data)
	}
	code, event := send("?q=search+term", "Mozilla/5.0")
	if code != 200 || len(event.managed.RuleIDs) != 0 {
		t.Fatalf("an allowed request must forward unflagged, got %d with rules %v", code, event.managed.RuleIDs)
	}
	baseline := snapshotJSON()
	if baseline == `{"endpoints":[]}` {
		t.Fatalf("the allowed request must teach, got %s", baseline)
	}
	update := func() {
		input.Revision = revision
		api.callContext(ctx, "PUT", fmt.Sprintf("/api/policies/%d", policy), input, 200)
		revision++
		if e := a.refresh(ctx); e != nil {
			t.Fatal(e)
		}
	}
	// Observe-mode rule hit: allowed, flagged, and excluded from learning.
	code, event = send("?q="+url.QueryEscape("1 UNION SELECT password FROM users"), "Mozilla/5.0")
	if code != 200 || len(event.managed.RuleIDs) == 0 {
		t.Fatalf("an observe-mode rule hit must forward and be flagged, got %d rules %v", code, event.managed.RuleIDs)
	}
	if got := snapshotJSON(); got != baseline {
		t.Fatalf("a rule-flagged request taught: %s", got)
	}
	// Custom rule observe match: allowed, recorded on the access row, and
	// excluded from learning.
	rule := probeRule("query", "q", "contains", "custom-marker")
	rule.Scope.SiteID, rule.Action = site, "observe"
	ruleID := mustID(t, api.call("POST", "/api/rules", rule, 200))
	input.Spec.Groups = []policyGroupInput{{Name: "Custom observe", RuleIDs: []int64{ruleID}}}
	update()
	code, event = send("?q="+url.QueryEscape("custom-marker value"), "Mozilla/5.0")
	if code != 200 || len(event.results) == 0 || len(event.managed.RuleIDs) != 0 {
		t.Fatalf("a custom observe match must forward and be recorded, got %d results %+v rules %v", code, event.results, event.managed.RuleIDs)
	}
	if got := snapshotJSON(); got != baseline {
		t.Fatalf("a custom-rule-flagged request taught: %s", got)
	}
	// Managed block: denied, and excluded from learning. The policy mode
	// must be block too, or the compiled options downgrade to observe.
	input.Spec.ManagedSignatures.Mode = "block"
	input.Spec.Mode = "block"
	update()
	code, event = send("?q="+url.QueryEscape("1 UNION SELECT password FROM users"), "Mozilla/5.0")
	if code != 403 || !event.blocked || len(event.managed.RuleIDs) == 0 {
		t.Fatalf("a blocked request must be denied and flagged, got %d blocked=%v rules %v", code, event.blocked, event.managed.RuleIDs)
	}
	if got := snapshotJSON(); got != baseline {
		t.Fatalf("a blocked request taught: %s", got)
	}
	// Bot-flagged: forwarded in Observe mode, and excluded from learning.
	input.Spec.Mode = "observe"
	input.Spec.ManagedSignatures.Mode = "observe"
	input.Spec.BotEnabled = true
	input.Spec.BotChallenge = botChallengeSettings{Enabled: true, Threshold: 60, ClearanceMinutes: 30, RequestsPerSecond: 25, Burst: 50}
	update()
	code, event = send("?q=search+term", "headlesschrome")
	if code != 200 || event.bot.Score == 0 || len(event.managed.RuleIDs) != 0 {
		t.Fatalf("a bot-flagged request must forward unflagged by signatures, got %d bot %+v rules %v", code, event.bot, event.managed.RuleIDs)
	}
	if got := snapshotJSON(); got != baseline {
		t.Fatalf("a bot-flagged request taught: %s", got)
	}
}

func TestFieldLearningNormalizeAndCompose(t *testing.T) {
	t.Parallel()
	if _, e := normalizeFieldLearning(&fieldLearningSettings{Mode: "on"}); e == nil {
		t.Error("an unknown mode must be refused")
	}
	if got, e := normalizeFieldLearning(nil); e != nil || got != nil {
		t.Errorf("nil settings must stay nil, got %+v (%v)", got, e)
	}
	members := []scopeMember{
		{Spec: policySpec{FieldLearning: &fieldLearningSettings{Mode: "off"}}},
		{Spec: policySpec{FieldLearning: &fieldLearningSettings{Mode: "observe"}}},
	}
	if got := composeFieldLearning(members); got == nil || got.Mode != "observe" {
		t.Errorf("any observing member must arm the composed scope, got %+v", got)
	}
	if got := composeFieldLearning([]scopeMember{{Spec: policySpec{}}}); got != nil {
		t.Errorf("no member observing must leave the composed setting nil, got %+v", got)
	}
}

func BenchmarkFieldLearningObserve(b *testing.B) {
	store := newFieldLearningStore()
	fields := make([]learningField, 8)
	for i := range fields {
		fields[i] = learningField{source: "query", name: fmt.Sprintf("f%d", i), value: "sample value for the benchmark"}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.observe(learningObservation{site: 1, method: "GET", path: "/bench", client: "client", fields: fields, window: time.Hour})
	}
}
