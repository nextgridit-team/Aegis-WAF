package app

import (
	"context"
	"fmt"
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
	a, runtime := packRuntime(t)
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://learn.test/page?q=search+term&user=sam42", strings.NewReader("notes=thanks+that+helps&count=7"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(context.WithValue(r.Context(), fieldLearningKey{}, true))
	result, blocked, _ := a.inspectManaged(runtime, r, netip.MustParseAddr("203.0.113.4"))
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
