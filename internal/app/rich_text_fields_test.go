package app

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// The two benign editor saves from the red-first corpus
// (tests/efficacy/legit/corpus.json): a markdown article draft with a code
// fence and an escaped entity, and a landing-page save with a style
// attribute and headings. Both block at the default threshold without
// declarations (issue #192).
const (
	richTextMarkdownBody = "title=Enabling+audit+logs&body=%23+Overview%0A%0AUse+%3Cstrong%3ESettings+%26gt%3B+Audit%3C%2Fstrong%3E.%0A%0A%60%60%60bash%0Aaegis+audit+enable%0A%60%60%60"
	richTextHTMLBody     = "slug=about-us&content=%3Csection+style%3D%22max-width%3A48rem%22%3E%3Ch2%3EAbout%3C%2Fh2%3E%3Cp%3EWe+build+tooling+for+small+teams.%3C%2Fp%3E%3C%2Fsection%3E"
)

func richTextRuntime(t testing.TB, mode string, fields ...richTextField) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	// Markup confirmation (#231) is off so these tests isolate the declaration.
	a, runtime, options := proseRuntime(t, mode, func(o *managedSignatureOptions) { o.RichTextFields, o.MarkupConfirmation = fields, "off" })
	return a, runtime, options
}

func TestRichTextFieldsLetBenignEditorSavesThrough(t *testing.T) {
	// Baseline: without declarations the corpus saves block at the default
	// threshold — the red-first precondition the feature exists for. Markup
	// confirmation is off so the declaration is the only waiver family, as
	// the declared cases below also isolate.
	plain, plainRuntime, plainOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.MarkupConfirmation = "off" })
	for name, r := range map[string]*http.Request{
		"markdown": proseRequest("POST", "/kb/articles/draft", richTextMarkdownBody),
		"html":     proseRequest("POST", "/pages/44/save", richTextHTMLBody),
	} {
		if result, blocked, status := plain.inspectManaged(plainRuntime, plainOptions, r, netip.MustParseAddr("203.0.113.4")); !blocked || status != http.StatusForbidden {
			t.Fatalf("%s: precondition failed — the save must block without declarations (blocked=%v %d %+v)", name, blocked, status, result)
		}
	}
	a, runtime, options := richTextRuntime(t, "block",
		richTextField{PathPrefix: "/kb/articles", ArgumentNames: []string{"body"}},
		richTextField{PathPrefix: "/pages/", ArgumentNames: []string{"content"}},
	)
	for name, r := range map[string]*http.Request{
		"markdown": proseRequest("POST", "/kb/articles/draft", richTextMarkdownBody),
		"html":     proseRequest("POST", "/pages/44/save", richTextHTMLBody),
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if blocked {
				t.Fatalf("benign editor save blocked: %d %+v", status, result)
			}
			if len(result.RichTextWaived) == 0 {
				t.Fatalf("waived hits must be listed for review: %+v", result)
			}
			for _, id := range result.RichTextWaived {
				if !richTextWaivedRules[id] {
					t.Errorf("rule %d is outside the waiver set", id)
				}
				if !slices.Contains(result.RuleIDs, id) {
					t.Errorf("waived rule %d must stay logged in the rule ids", id)
				}
			}
			if slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Fatalf("949110 reported for a request below the threshold: %+v", result)
			}
		})
	}
	// Observe mode reports the waiver without blocking.
	observe, observeRuntime, observeOptions := richTextRuntime(t, "observe",
		richTextField{PathPrefix: "/pages/", ArgumentNames: []string{"content"}},
	)
	result, blocked, _ := observe.inspectManaged(observeRuntime, observeOptions, proseRequest("POST", "/pages/44/save", richTextHTMLBody), netip.MustParseAddr("203.0.113.4"))
	if blocked || len(result.RichTextWaived) == 0 {
		t.Fatalf("observe mode must report the waiver without blocking: blocked=%v %+v", blocked, result)
	}
}

func TestRichTextFieldsKeepAttacksBlocked(t *testing.T) {
	a, runtime, options := richTextRuntime(t, "block",
		richTextField{PathPrefix: "/pages/", ArgumentNames: []string{"content"}},
	)
	// Every payload sits in the DECLARED argument of a declared path.
	for name, payload := range map[string]string{
		"script tag":    "<script>alert(document.cookie)</script>",
		"event handler": "<img src=x onerror=alert(1)>",
		"js uri":        "javascript:alert(document.domain)",
		"svg onload":    "<svg/onload=alert(1)>",
	} {
		t.Run(name, func(t *testing.T) {
			body := "slug=about-us&content=" + url.QueryEscape(payload)
			result, blocked, status := a.inspectManaged(runtime, options, proseRequest("POST", "/pages/44/save", body), netip.MustParseAddr("203.0.113.4"))
			if !blocked || status != http.StatusForbidden {
				t.Errorf("attack in a declared field passed: %d %+v", status, result)
			}
			if !slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Errorf("block lost its 949110 attribution: %+v", result)
			}
			for _, id := range result.RichTextWaived {
				if !richTextWaivedRules[id] {
					t.Errorf("rule %d outside the waiver set", id)
				}
			}
		})
	}
	// An attack in an UNDECLARED argument of the same request keeps its
	// full weight: the waiver is per declared argument name.
	body := "slug=" + url.QueryEscape("<script>alert(document.cookie)</script>") + "&content=About+us"
	if result, blocked, _ := a.inspectManaged(runtime, options, proseRequest("POST", "/pages/44/save", body), netip.MustParseAddr("203.0.113.4")); !blocked {
		t.Fatalf("attack in an undeclared argument passed: %+v", result)
	}
	// The same argument name on an undeclared path keeps its weight too.
	if result, blocked, _ := a.inspectManaged(runtime, options, proseRequest("POST", "/comments", "slug=about-us&content="+url.QueryEscape("<script>alert(document.cookie)</script>")), netip.MustParseAddr("203.0.113.4")); !blocked {
		t.Fatalf("attack on an undeclared path passed: %+v", result)
	}
}

func TestRichTextFieldsScopeAndValidation(t *testing.T) {
	// Path scoping: a declaration for /kb/articles does not waive a save to
	// /pages/44/save even when the argument name matches.
	scoped, scopedRuntime, scopedOptions := richTextRuntime(t, "block",
		richTextField{PathPrefix: "/kb/articles", ArgumentNames: []string{"content"}},
	)
	if result, blocked, _ := scoped.inspectManaged(scopedRuntime, scopedOptions, proseRequest("POST", "/pages/44/save", richTextHTMLBody), netip.MustParseAddr("203.0.113.4")); !blocked {
		t.Fatalf("declaration leaked across paths: %+v", result)
	}
	// Path matching uses the normalized spelling (#63): dot segments and
	// duplicate slashes cannot dodge a prefix.
	if names := richTextWaivedNames([]richTextField{{PathPrefix: "/pages/", ArgumentNames: []string{"content"}}}, "//pages/./44/save"); !names["content"] {
		t.Fatalf("dot-segment path escaped the declaration: %v", names)
	}
	// Off by default: no declarations, no waiver.
	if names := richTextWaivedNames(nil, "/pages/44/save"); names != nil {
		t.Fatalf("undeclared policy waived arguments: %v", names)
	}
	// Normalization canonicalizes and dedupes so two policies declaring
	// the same fields compile one engine.
	normalized, e := normalizeManagedSignatures(managedSignatureOptions{RichTextFields: []richTextField{
		{PathPrefix: "/b", ArgumentNames: []string{"z", "a", "a"}},
		{PathPrefix: "/a", ArgumentNames: []string{"x"}},
		{PathPrefix: "/a", ArgumentNames: []string{"x"}},
	}})
	if e != nil {
		t.Fatal(e)
	}
	want := []richTextField{
		{PathPrefix: "/a", ArgumentNames: []string{"x"}},
		{PathPrefix: "/b", ArgumentNames: []string{"a", "z"}},
	}
	if len(normalized.RichTextFields) != len(want) {
		t.Fatalf("declarations not deduped: %+v", normalized.RichTextFields)
	}
	for n := range want {
		if normalized.RichTextFields[n].PathPrefix != want[n].PathPrefix || !slices.Equal(normalized.RichTextFields[n].ArgumentNames, want[n].ArgumentNames) {
			t.Fatalf("declaration %d not canonical: %+v want %+v", n, normalized.RichTextFields[n], want[n])
		}
	}
	// Invalid declarations are rejected by name.
	for name, fields := range map[string][]richTextField{
		"empty path":     {{PathPrefix: "", ArgumentNames: []string{"body"}}},
		"path without /": {{PathPrefix: "kb/articles", ArgumentNames: []string{"body"}}},
		"path too long":  {{PathPrefix: "/" + strings.Repeat("a", 1024), ArgumentNames: []string{"body"}}},
		"no names":       {{PathPrefix: "/kb", ArgumentNames: nil}},
		"too many names": {{PathPrefix: "/kb", ArgumentNames: func() []string {
			names := make([]string, 17)
			for n := range names {
				names[n] = "field"
			}
			return names
		}()}},
		"bad name": {{PathPrefix: "/kb", ArgumentNames: []string{"body content"}}},
		"too many entries": func() []richTextField {
			entries := make([]richTextField, 33)
			for n := range entries {
				entries[n] = richTextField{PathPrefix: "/kb", ArgumentNames: []string{"body"}}
			}
			return entries
		}(),
	} {
		if _, e := normalizeManagedSignatures(managedSignatureOptions{RichTextFields: fields}); e == nil {
			t.Errorf("%s: invalid declarations accepted", name)
		}
	}
	// A misspelled key inside a declaration is rejected by name before the
	// strict decode would drop it silently (#157).
	raw := `{"spec":{"managed_signatures":{"rich_text_fields":[{"path_prefix":"/kb","argumet_names":["body"]}]}}}`
	if e := rejectUnknownRichTextFieldKeys([]byte(raw)); e == nil || !strings.Contains(e.Error(), "argumet_names") {
		t.Fatalf("unknown rich-text key not rejected by name: %v", e)
	}
}

// #157-style: the management API rejects a policy save whose rich-text
// declaration carries an unknown key, naming the key and the declaration
// index.
func TestRichTextFieldStrictKeysIntegration(t *testing.T) {
	api := exceptionsAPITest(t)
	spec := func(fields any) map[string]any {
		return map[string]any{
			"spec": map[string]any{
				"name":                     "Rich text policy",
				"mode":                     "observe",
				"requests_per_second":      100,
				"burst":                    200,
				"site_requests_per_second": 100,
				"site_burst":               200,
				"groups":                   []any{},
				"managed_signatures": map[string]any{
					"mode":             "off",
					"rich_text_fields": fields,
				},
			},
			"applications": []any{},
		}
	}
	// Misspelled argument-names key alongside a valid declaration.
	body := api.call("POST", "/api/policies", spec([]any{
		map[string]any{"path_prefix": "/kb", "argument_names": []string{"body"}},
		map[string]any{"path_prefix": "/pages", "argumet_names": []string{"content"}},
	}), 400)
	if !strings.Contains(string(body), "argumet_names") || !strings.Contains(string(body), "rich-text field 2") {
		t.Fatalf("rejection does not name the key and declaration index: %s", body)
	}
}

// Known keys survive a save and read-back canonicalized, not dropped.
func TestRichTextFieldsRoundTrip(t *testing.T) {
	api := exceptionsAPITest(t)
	id := mustID(t, api.call("POST", "/api/policies", map[string]any{
		"spec": map[string]any{
			"name":                     "Rich text round trip",
			"mode":                     "observe",
			"requests_per_second":      100,
			"burst":                    200,
			"site_requests_per_second": 100,
			"site_burst":               200,
			"groups":                   []any{},
			"managed_signatures": map[string]any{
				"mode": "off",
				"rich_text_fields": []any{
					map[string]any{"path_prefix": "/kb", "argument_names": []string{"draft", "body", "draft"}},
				},
			},
		},
		"applications": []any{},
	}, 200))
	var stored []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	for _, p := range stored {
		if p.ID != id {
			continue
		}
		saved := p.Spec.ManagedSignatures.RichTextFields
		if len(saved) != 1 || saved[0].PathPrefix != "/kb" || !slices.Equal(saved[0].ArgumentNames, []string{"body", "draft"}) {
			t.Fatalf("rich-text fields lost or not canonicalized on round trip: %+v", saved)
		}
		return
	}
	t.Fatal("saved policy not returned")
}
