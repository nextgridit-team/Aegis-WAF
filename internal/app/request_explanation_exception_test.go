package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestExplainRequestSuggestsNarrowScopedException proves a managed-signature
// block returns the narrowest scoped exclusion in the exact input shape, and
// that applying it as a scoped exclusion allows the same request.
func TestExplainRequestSuggestsNarrowScopedException(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	app := managedPublicFixture(t, up.URL)
	input := explainRequestInput{Request: &explainRequestSpec{Host: "managed.test", Method: "GET", Path: "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", ClientIP: "192.0.2.1"}}
	explained := explainRequestFor(t, app, input)
	if explained.Decision != "block" || explained.Layer != "managed_signatures" || explained.SuggestedException == nil {
		t.Fatalf("managed block suggestion missing: %+v", explained)
	}
	suggestion := explained.SuggestedException
	if len(suggestion.RuleIDs) == 0 || suggestion.PathPrefix != "/" || len(suggestion.Parameters) != 1 || suggestion.Parameters[0] != "q" {
		t.Fatalf("suggestion = %+v, want rule ids, path / and parameter q", suggestion)
	}
	for _, id := range suggestion.RuleIDs {
		if !exceptionRuleEligible(id) {
			t.Fatalf("suggested rule %d is not an exception rule id: %+v", id, suggestion)
		}
	}
	raw, e := json.Marshal(suggestion)
	if e != nil {
		t.Fatal(e)
	}
	var exception signatureException
	if e := json.Unmarshal(raw, &exception); e != nil {
		t.Fatal(e)
	}
	normalized, e := normalizeSignatureExceptions([]signatureException{exception})
	if e != nil {
		t.Fatalf("suggestion is not a valid scoped exclusion: %v (%s)", e, raw)
	}
	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer up2.Close()
	allowed := managedPublicFixture(t, up2.URL, managedSignatureOptions{Mode: "block", ScopedExclusions: normalized})
	after := explainRequestFor(t, allowed, input)
	if after.Decision == "block" {
		t.Fatalf("suggested exception did not allow the request: %+v", after)
	}
	// A non-managed block has no scoped-exclusion suggestion.
	plain := newExplainFixture(t)
	custom := explainRequestFor(t, plain.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/blocked", ClientIP: "198.51.100.5"}})
	if custom.SuggestedException != nil {
		t.Fatalf("custom-rule block suggested an exception: %+v", custom.SuggestedException)
	}
}
