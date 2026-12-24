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
	"strings"
	"testing"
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
		store.observe(1, "GET", "/search", "client-a", fields)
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
	store.observe(1, "GET", "/search", "client-b", fields)
	if summary := store.snapshot(1).Endpoints[0].Fields["query:q"]; summary.Clients != 2 {
		t.Errorf("clients = %d after a second client, want 2", summary.Clients)
	}
}

func TestFieldLearningCapsHold(t *testing.T) {
	t.Parallel()
	store := newFieldLearningStore()
	// A high-cardinality path flood: far more endpoints than the cap.
	for i := 0; i < fieldLearningMaxEndpoints+50; i++ {
		store.observe(1, "GET", fmt.Sprintf("/flood/%d", i), "client", []learningField{{source: "query", name: "x", value: "1"}})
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
	store.observe(2, "GET", "/params", "client", base)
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
		store.observe(int64(i), "GET", "/p", "client", []learningField{{source: "query", name: "x", value: "1"}})
	}
	if len(store.sites) > fieldLearningMaxSites {
		t.Errorf("sites = %d, cap is %d", len(store.sites), fieldLearningMaxSites)
	}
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
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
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
	// The site's own protection observes, and the policy saved below does not
	// carry the option: the policy overlay wins and learning stays off.
	protection := defaultProtection()
	protection.FieldLearning = &fieldLearningSettings{Mode: "observe"}
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"name": "Field learning app", "hostnames": []string{"fields.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false, "protection": protection}, 200))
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
		store.observe(1, "GET", "/bench", "client", fields)
	}
}
