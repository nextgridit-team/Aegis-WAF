package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

// TestExplainRequestSuggestsExceptionWhileWatching proves an application that
// only watches still gets the narrowest scoped exclusion for the managed
// matches its policy recorded, that the explanation names the rules it would
// stop scoring, and that applying it lets the same request pass under a
// blocking policy (#1443).
func TestExplainRequestSuggestsExceptionWhileWatching(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	watching := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "observe"})
	input := explainRequestInput{Request: &explainRequestSpec{Host: "managed.test", Method: "GET", Path: "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", ClientIP: "192.0.2.1"}}
	explained := explainRequestFor(t, watching, input)
	if explained.Decision != "allow" {
		t.Fatalf("watching decision = %q, want allow: %+v", explained.Decision, explained)
	}
	if !explanationLayerObserved(explained) {
		t.Fatalf("watching explanation has no observe outcome on the managed layer: %+v", explained.Layers)
	}
	suggestion := explained.SuggestedException
	if suggestion == nil {
		t.Fatalf("watching explanation carries no suggested exception: %+v", explained)
	}
	if len(suggestion.RuleIDs) == 0 || suggestion.PathPrefix != "/" || len(suggestion.Parameters) != 1 || suggestion.Parameters[0] != "q" {
		t.Fatalf("suggestion = %+v, want rule ids, path / and parameter q", suggestion)
	}
	named := false
	for _, rule := range explained.Rules {
		if rule.Layer == "managed_signatures" && int(rule.ID) == suggestion.RuleIDs[0] && rule.Name != "" {
			named = true
		}
	}
	if !named {
		t.Fatalf("suggested rule is not named among the matched rules: %+v", explained.Rules)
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
	if after := explainRequestFor(t, allowed, input); after.Decision == "block" {
		t.Fatalf("suggestion from watching did not allow the request under a blocking policy: %+v", after)
	}
	// The exception names one rule class and one argument: another class on
	// the same argument and the same class on another argument stay blocked.
	for name, other := range map[string]explainRequestInput{
		"other class, same argument": {Request: &explainRequestSpec{Host: "managed.test", Method: "GET", Path: "/?q=%3Cscript%3Ealert(1)%3C/script%3E", ClientIP: "192.0.2.1"}},
		"same class, other argument": {Request: &explainRequestSpec{Host: "managed.test", Method: "GET", Path: "/?x=1%27%20UNION%20SELECT%20password%20FROM%20users--", ClientIP: "192.0.2.1"}},
	} {
		if result := explainRequestFor(t, allowed, other); result.Decision != "block" {
			t.Errorf("%s: passed with the suggested exception applied: %+v", name, result)
		}
	}
}

// explanationLayerObserved reports whether the explanation carries the
// managed layer's observe outcome: matches recorded without blocking.
func explanationLayerObserved(explanation requestExplanation) bool {
	for _, layer := range explanation.Layers {
		if layer.Layer == "managed_signatures" && layer.Outcome == "observe" && layer.Reason == "managed_signature_matches" {
			return true
		}
	}
	return false
}

// TestSimulatePayloadSuggestionWhileWatching proves a simulation test payload
// whose managed layer only observed carries the scoped-exclusion suggestion,
// and that a payload no rule matches carries none (#1446).
func TestSimulatePayloadSuggestionWhileWatching(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	watching := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "observe"})
	snap := watching.active.Load()
	payload := simulationPayload{Host: "managed.test", Method: "GET", Path: "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", ClientIP: "192.0.2.1"}
	explained, e := simulatePayloadExplanation(context.Background(), watching, snap, payload)
	if e != nil {
		t.Fatal(e)
	}
	if explained.Decision != "allow" || !explanationLayerObserved(explained) {
		t.Fatalf("simulation explanation = %+v, want allow with the managed layer observing", explained)
	}
	suggestion := explained.SuggestedException
	if suggestion == nil || len(suggestion.RuleIDs) == 0 || suggestion.PathPrefix != "/" || len(suggestion.Parameters) != 1 || suggestion.Parameters[0] != "q" {
		t.Fatalf("simulation suggestion = %+v, want rule ids, path / and parameter q", suggestion)
	}
	clean, e := simulatePayloadExplanation(context.Background(), watching, snap, simulationPayload{Host: "managed.test", Method: "GET", Path: "/?q=hello", ClientIP: "192.0.2.1"})
	if e != nil {
		t.Fatal(e)
	}
	if clean.SuggestedException != nil {
		t.Fatalf("simulation suggestion for a non-matching payload = %+v, want none", clean.SuggestedException)
	}
}

// TestExceptionAppliesOnlyToManagedSignatures proves a scoped exclusion is
// suggested only when the managed layer is what the request turns on: a block
// or challenge from another layer carries none, also while managed signatures
// observed matches.
func TestExceptionAppliesOnlyToManagedSignatures(t *testing.T) {
	observed := explainLayer{Layer: "managed_signatures", Outcome: "observe", Reason: "managed_signature_matches"}
	for name, tc := range map[string]struct {
		explanation requestExplanation
		want        bool
	}{
		"managed block":               {requestExplanation{Decision: "block", Layer: "managed_signatures"}, true},
		"custom block while watching": {requestExplanation{Decision: "block", Layer: "custom_rule", Layers: []explainLayer{observed}}, false},
		"challenge while watching":    {requestExplanation{Decision: "challenge", Layer: "bot", Layers: []explainLayer{observed}}, false},
		"watching match":              {requestExplanation{Decision: "allow", Layers: []explainLayer{observed}}, true},
		"below the threshold":         {requestExplanation{Decision: "allow", Layers: []explainLayer{{Layer: "managed_signatures", Outcome: "allow", Reason: "below_threshold"}}}, false},
		"no layers":                   {requestExplanation{Decision: "allow"}, false},
	} {
		builder := &decisionBuilder{exp: tc.explanation}
		if got := builder.exceptionApplies(); got != tc.want {
			t.Errorf("%s: exceptionApplies() = %v, want %v", name, got, tc.want)
		}
	}
}

// TestWatchedManagedSuggestion proves the recorded watched-match suggestion
// comes from an observe-mode stored result only, and never from a block-mode
// result or one without matches.
func TestWatchedManagedSuggestion(t *testing.T) {
	watched := []byte(`{"mode":"observe","rule_ids":[942100,949110],"targets":{"942100":["ARGS:q"]}}`)
	got := watchedManagedSuggestion(watched, "/search")
	if got == nil || got.PathPrefix != "/search" || len(got.Parameters) != 1 || got.Parameters[0] != "q" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != 942100 {
		t.Fatalf("watched suggestion = %+v", got)
	}
	for name, raw := range map[string][]byte{
		"block mode":   []byte(`{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}`),
		"no matches":   []byte(`{"mode":"observe","rule_ids":[]}`),
		"unreadable":   []byte(`{`),
		"empty result": nil,
	} {
		if got := watchedManagedSuggestion(raw, "/search"); got != nil {
			t.Errorf("%s: watched suggestion = %+v, want none", name, got)
		}
	}
}

// TestExplainRecordedSuggestionRequiresManagedBlockMode proves a recorded
// blocked row stores a suggestion only when its managed result ran in block
// mode; the watching case is watchedManagedSuggestion's, never this one.
func TestExplainRecordedSuggestionRequiresManagedBlockMode(t *testing.T) {
	blockRaw := []byte(`{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}`)
	if got := recordedManagedSuggestion(blockRaw, "/search"); got == nil || got.PathPrefix != "/search" || len(got.Parameters) != 1 || got.Parameters[0] != "q" {
		t.Fatalf("block-mode managed result suggestion = %+v", got)
	}
	observeRaw := []byte(`{"mode":"observe","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}`)
	if got := recordedManagedSuggestion(observeRaw, "/search"); got != nil {
		t.Fatalf("observe-mode managed matches suggested an exception: %+v", got)
	}
}

// TestExplainRequestToolDescriptionMentionsSuggestion proves the MCP tool
// description an agent reads names the suggested exception it returns.
func TestExplainRequestToolDescriptionMentionsSuggestion(t *testing.T) {
	for _, tool := range (&App{}).agentTools() {
		if tool.name != "explain_request" {
			continue
		}
		if !strings.Contains(tool.description, "suggested scoped exception") {
			t.Fatalf("explain_request description does not mention the suggested exception: %s", tool.description)
		}
		return
	}
	t.Fatal("explain_request tool is not registered")
}
