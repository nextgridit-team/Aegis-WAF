package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

// TestExplainRecordedSuggestionRequiresManagedBlockMode proves a recorded
// row stores a suggestion only when its managed result ran in block mode.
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

// TestExplainRecordedSuggestionCarriesRowPath proves a recorded suggestion
// takes the retained path when present and otherwise the literal leading
// segments of the stored path class, resolved the way a scoped exclusion
// matches them, and is withheld when neither names a narrow path, so its
// path_prefix never covers the whole application by accident.
func TestExplainRecordedSuggestionCarriesRowPath(t *testing.T) {
	blockRaw := []byte(`{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}`)
	if got := recordedSuggestion(blockRaw, "/search", "/other"); got == nil || got.PathPrefix != "/search" {
		t.Fatalf("retained path suggestion = %+v", got)
	}
	if got := recordedSuggestion(blockRaw, "/api/admin", normalizePathClass("/api/admi\x00n")); got == nil || got.PathPrefix != "/api/" {
		t.Fatalf("retained path beside a rewritten class suggested %+v, want path prefix /api/", got)
	}
	if got := recordedSuggestion(blockRaw, "", "/api/items/{id}"); got == nil || got.PathPrefix != "/api/items/" || len(got.Parameters) != 1 || got.Parameters[0] != "q" {
		t.Fatalf("path class suggestion = %+v", got)
	}
	if got := recordedSuggestion(blockRaw, "", "/{id}"); got != nil {
		t.Fatalf("suggestion with unknown path = %+v", got)
	}
	if got := recordedSuggestion(blockRaw, "", pathClassOverflow); got != nil {
		t.Fatalf("suggestion with overflow path class = %+v", got)
	}
	if got := recordedSuggestion(blockRaw, "", "/x/../y/{id}"); got == nil || got.PathPrefix != "/y/" {
		t.Fatalf("dot-dot path class suggestion = %+v", got)
	}
	for _, class := range []string{"/x/../{id}", "/x/..", "/a/b/../../{id}", ""} {
		if got := recordedSuggestion(blockRaw, "", class); got != nil {
			t.Fatalf("class %q suggested %+v, want withheld", class, got)
		}
	}
	if got := recordedSuggestion(blockRaw, "/x/..", ""); got != nil {
		t.Fatalf("retained path resolving to the root suggested %+v, want withheld", got)
	}
	if got := recordedSuggestion(blockRaw, "/", ""); got == nil || got.PathPrefix != "/" {
		t.Fatalf("retained root path suggestion = %+v", got)
	}
}

// TestExplainRecordedSuggestionNeverWidensPastRequestPath applies the
// suggestion a recorded row carries unchanged as a scoped exclusion and reads
// its effective scope through the matcher exceptions use: it allows the
// recorded request's own path and waives nothing on an unrelated path, and a
// recorded path that resolves to "/" carries no suggestion at all.
func TestExplainRecordedSuggestionNeverWidensPastRequestPath(t *testing.T) {
	blockRaw := []byte(`{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}`)
	cases := []struct {
		name, retainedPath, class, requestPath, wantPrefix string
	}{
		{"static class", "", "/search", "/search", "/search"},
		{"bucket class", "", "/api/items/{id}", "/api/items/42", "/api/items/"},
		{"dot-dot class withheld", "", "/x/../{id}", "/x/../42", ""},
		{"dot-dot class ending the path withheld", "", "/x/..", "/x/..", ""},
		{"dot-dot class narrowing to a literal", "", "/x/../y/{id}", "/x/../y/9", "/y/"},
		{"retained path kept", "/search", "", "/search", "/search"},
		{"retained path resolving to the root withheld", "/x/..", "", "/x/..", ""},
		{"retained root path kept", "/", "", "/", "/"},
		{"NUL-rewritten class ends the prefix", "", normalizePathClass("/a/\x00b"), "/a/\x00b", "/a/"},
		{"NUL-rewritten leading segment withheld", "", normalizePathClass("/\x00a/b"), "/\x00a/b", ""},
		{"NUL-rewritten class overrides the retained path", "/api/admin", normalizePathClass("/api/admi\x00n"), "/api/admi\x00n", "/api/"},
		{"NUL-rewritten leading class withholds the retained path", "/api/admin", normalizePathClass("/\x00api/admin"), "/\x00api/admin", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := recordedSuggestion(blockRaw, tc.retainedPath, tc.class)
			if tc.wantPrefix == "" {
				if got != nil {
					t.Fatalf("suggestion = %+v, want withheld", got)
				}
				return
			}
			if got == nil || got.PathPrefix != tc.wantPrefix {
				t.Fatalf("suggestion = %+v, want path prefix %q", got, tc.wantPrefix)
			}
			saved := signatureException{RuleIDs: got.RuleIDs, PathPrefix: got.PathPrefix, Parameters: got.Parameters}
			if !exceptionInScope(saved, matchPath(tc.requestPath), exceptionRequest{}, time.Now()) {
				t.Fatalf("saved suggestion %+v does not allow the recorded request %q", saved, tc.requestPath)
			}
			effective := matchPath(saved.PathPrefix)
			if effective != "/" && strings.HasPrefix(matchPath("/unrelated/admin"), effective) {
				t.Fatalf("saved suggestion %+v waives an unrelated path (effective %q)", saved, effective)
			}
		})
	}
}

// TestExplainRecordedSuggestionNeverSplicesARewrittenCapturePath runs the
// recorded flow end to end for the shapes whose stored path class no longer
// carries the rewrite marker: the capture marks the retained path rewritten,
// recordedPath reports the path unknown, the prefix is taken from the class
// alone, and the suggestion saved unchanged as a scoped exclusion allows the
// recorded request while waiving nothing on an unrelated path.
func TestExplainRecordedSuggestionNeverSplicesARewrittenCapturePath(t *testing.T) {
	blockRaw := []byte(`{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}`)
	full := &pathClassTracker{}
	for i := 0; i < pathClassCapPerSite; i++ {
		full.classify(1, fmt.Sprintf("/fill%d", i))
	}
	cutSegment := strings.Repeat("z.", 32) + "\x00b"
	hashSegment := strings.Repeat("d", 70) + "\xff"
	cases := []struct {
		name, requestPath, class, wantClass, wantPrefix string
	}{
		{"overflow fold withholds", "/api/admi\x00n", full.classify(1, "/api/admi\x00n"), pathClassOverflow, ""},
		{"rewrite past the segment cut ends the prefix", "/api/" + cutSegment, (&pathClassTracker{}).classify(2, "/api/"+cutSegment), "/api/" + strings.Repeat("z.", 32), "/api/"},
		{"invalid byte cut into a bucket ends the prefix", "/files/" + hashSegment, (&pathClassTracker{}).classify(3, "/files/"+hashSegment), "/files/{hash}", "/files/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.class != tc.wantClass {
				t.Fatalf("path class = %q, want %q", tc.class, tc.wantClass)
			}
			fact := capturedFact("path", Fact{State: "present", Values: []string{tc.requestPath}})
			evidence := TrafficEvidence{SchemaVersion: 1, Facts: map[string]Fact{factKey("path", ""): fact}}
			path, known := recordedPath(evidence)
			if known {
				t.Fatalf("recordedPath = %q, want unknown for a rewritten path", path)
			}
			got := recordedSuggestion(blockRaw, path, tc.class)
			if tc.wantPrefix == "" {
				if got != nil {
					t.Fatalf("suggestion = %+v, want withheld", got)
				}
				return
			}
			if got == nil || got.PathPrefix != tc.wantPrefix {
				t.Fatalf("suggestion = %+v, want path prefix %q", got, tc.wantPrefix)
			}
			saved := signatureException{RuleIDs: got.RuleIDs, PathPrefix: got.PathPrefix, Parameters: got.Parameters}
			if !exceptionInScope(saved, matchPath(tc.requestPath), exceptionRequest{}, time.Now()) {
				t.Fatalf("saved suggestion %+v does not allow the recorded request %q", saved, tc.requestPath)
			}
			if effective := matchPath(saved.PathPrefix); effective == "/" || strings.HasPrefix(matchPath("/unrelated/admin"), effective) {
				t.Fatalf("saved suggestion %+v waives an unrelated path (effective %q)", saved, effective)
			}
		})
	}
}

// TestAssembleSuggestionWithholdsPathNamingEveryPath proves a suggestion is
// never emitted without a path or with one whose effective scope is the whole
// application, while the root request and a path that still narrows keep
// their path prefix.
func TestAssembleSuggestionWithholdsPathNamingEveryPath(t *testing.T) {
	withheld := []string{"", "/x/..", "/..", "//", "/a/b/../..", "relative/path", "/" + strings.Repeat("a", 1024)}
	for _, path := range withheld {
		if got := assembleSuggestion([]int{942100}, []string{"q"}, path); got != nil {
			t.Fatalf("assembleSuggestion(%q) = %+v, want withheld", path, got)
		}
	}
	if got := assembleSuggestion([]int{942100}, []string{"q"}, "/"); got == nil || got.PathPrefix != "/" || len(got.Parameters) != 1 {
		t.Fatalf("root suggestion = %+v", got)
	}
	if got := assembleSuggestion([]int{942100}, []string{"q"}, "/x/../search"); got == nil || got.PathPrefix != "/x/../search" {
		t.Fatalf("narrowing dot path suggestion = %+v", got)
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
