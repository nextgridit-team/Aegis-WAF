package app

import (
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

// richTextRuntime compiles the shared engine the way a policy would: the
// declarations live on the application, so the runtime never sees them.
// Markup confirmation (#231) is off so these tests isolate the declaration.
func richTextRuntime(t testing.TB, mode string) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	a, runtime, options := proseRuntime(t, mode, func(o *managedSignatureOptions) { o.MarkupConfirmation = "off" })
	return a, runtime, options
}

// declared inspects one request the way the request path does: the
// application's declarations are attached to the request only, never to the
// engine, so two applications with different declarations still share the
// engine compiled from the same policy options (#236).
func (a *App) declared(t testing.TB, runtime *managedSignatureRuntime, options managedSignatureOptions, declarations []fieldDeclaration, r *http.Request) (managedSignatureResult, bool, int) {
	t.Helper()
	r = r.WithContext(withDeclarationWaivers(r.Context(), effectiveDeclarationWaivers(options, declarations, r.URL.Path)))
	return a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"), true)
}

// editorDeclarations is the application-side equivalent of the old policy
// declaration for these corpora: the editor fields on the editor paths. A
// form declaration plus a query declaration per name reproduces the old
// argument_names entry exactly — the old waiver matched either placement.
func editorDeclarations(prefixes ...string) []fieldDeclaration {
	out := make([]fieldDeclaration, 0, len(prefixes)*4)
	for _, prefix := range prefixes {
		for _, name := range []string{"body", "content"} {
			out = append(out,
				fieldDeclaration{PathPrefix: prefix, Location: "form", FieldName: name, ContentType: "rich-text"},
				fieldDeclaration{PathPrefix: prefix, Location: "query", FieldName: name, ContentType: "rich-text"},
			)
		}
	}
	return out
}

func TestRichTextDeclarationsLetBenignEditorSavesThrough(t *testing.T) {
	t.Parallel()
	// Baseline: without declarations the corpus saves block at the default
	// threshold — the red-first precondition the feature exists for.
	plain, plainRuntime, plainOptions := richTextRuntime(t, "block")
	for name, r := range map[string]*http.Request{
		"markdown": proseRequest("POST", "/kb/articles/draft", richTextMarkdownBody),
		"html":     proseRequest("POST", "/pages/44/save", richTextHTMLBody),
	} {
		if result, blocked, status := plain.declared(t, plainRuntime, plainOptions, nil, r); !blocked || status != http.StatusForbidden {
			t.Fatalf("%s: precondition failed — the save must block without declarations (blocked=%v %d %+v)", name, blocked, status, result)
		}
	}
	a, runtime, options := richTextRuntime(t, "block")
	declarations := editorDeclarations("/kb/articles", "/pages/")
	for name, r := range map[string]*http.Request{
		"markdown": proseRequest("POST", "/kb/articles/draft", richTextMarkdownBody),
		"html":     proseRequest("POST", "/pages/44/save", richTextHTMLBody),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result, blocked, status := a.declared(t, runtime, options, declarations, r)
			if blocked {
				t.Fatalf("benign editor save blocked: %d %+v", status, result)
			}
			if len(result.RichTextWaived) == 0 {
				t.Fatalf("waived hits must be listed for review: %+v", result)
			}
			for _, id := range result.RichTextWaived {
				if !richTextDeclarationRules[id] {
					t.Errorf("rule %d is outside the waiver set", id)
				}
				if !slices.Contains(result.RuleIDs, id) {
					t.Errorf("waived rule %d must stay logged in the rule ids", id)
				}
			}
			if slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Fatalf("949110 reported for a request below the threshold: %+v", result)
			}
			if len(result.FieldDeclarationWaivers) == 0 {
				t.Fatalf("evidence must name the rich-text declaration: %+v", result)
			}
			for _, waiver := range result.FieldDeclarationWaivers {
				if waiver.ContentType != "rich-text" || waiver.Location != "form" || waiver.PathPrefix == "" || waiver.FieldName == "" || len(waiver.WaivedRuleIDs) == 0 {
					t.Fatalf("rich-text evidence does not name its declaration and rules: %+v", waiver)
				}
			}
		})
	}
	// Observe mode reports the waiver without blocking.
	observe, observeRuntime, observeOptions := richTextRuntime(t, "observe")
	result, blocked, _ := observe.declared(t, observeRuntime, observeOptions, editorDeclarations("/pages/"), proseRequest("POST", "/pages/44/save", richTextHTMLBody))
	if blocked || len(result.RichTextWaived) == 0 {
		t.Fatalf("observe mode must report the waiver without blocking: blocked=%v %+v", blocked, result)
	}
}

func TestRichTextDeclarationsKeepAttacksBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	declarations := editorDeclarations("/pages/")
	// Every payload sits in the DECLARED argument of a declared path.
	for name, payload := range map[string]string{
		"script tag":    "<script>alert(document.cookie)</script>",
		"event handler": "<img src=x onerror=alert(1)>",
		"js uri":        "javascript:alert(document.domain)",
		"svg onload":    "<svg/onload=alert(1)>",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			body := "slug=about-us&content=" + url.QueryEscape(payload)
			result, blocked, status := a.declared(t, runtime, options, declarations, proseRequest("POST", "/pages/44/save", body))
			if !blocked || status != http.StatusForbidden {
				t.Errorf("attack in a declared field passed: %d %+v", status, result)
			}
			if !slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Errorf("block lost its 949110 attribution: %+v", result)
			}
			for _, id := range result.RichTextWaived {
				if !richTextDeclarationRules[id] {
					t.Errorf("rule %d outside the waiver set", id)
				}
			}
		})
	}
	// An attack in an UNDECLARED argument of the same request keeps its
	// full weight: the waiver is per declared field name.
	body := "slug=" + url.QueryEscape("<script>alert(document.cookie)</script>") + "&content=About+us"
	if result, blocked, _ := a.declared(t, runtime, options, declarations, proseRequest("POST", "/pages/44/save", body)); !blocked {
		t.Fatalf("attack in an undeclared argument passed: %+v", result)
	}
	// The same argument name on an undeclared path keeps its weight too.
	if result, blocked, _ := a.declared(t, runtime, options, declarations, proseRequest("POST", "/comments", "slug=about-us&content="+url.QueryEscape("<script>alert(document.cookie)</script>"))); !blocked {
		t.Fatalf("attack on an undeclared path passed: %+v", result)
	}
}

// A declaration names its request placement. A form declaration covers body
// arguments and a query declaration covers URL arguments, and one does not
// cover the other: that is the application-level precision the move from
// policies bought (#301). A JSON declaration covers the body path the engine
// reports with a json. prefix.
func TestRichTextDeclarationsArePlacementScoped(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	formOnly := []fieldDeclaration{{PathPrefix: "/pages/", Location: "form", FieldName: "content", ContentType: "rich-text"}}
	queryPayload := richTextHTMLBody[strings.Index(richTextHTMLBody, "content=")+len("content="):]
	// The benign HTML corpus in the query string: a form-only declaration
	// must not waive it.
	query := proseRequest("GET", "/pages/44/save?content="+queryPayload, "")
	if result, blocked, _ := a.declared(t, runtime, options, formOnly, query); !blocked {
		t.Fatalf("form declaration waived a query argument: %+v", result)
	}
	// And a query-only declaration must not waive the body argument.
	queryOnly := []fieldDeclaration{{PathPrefix: "/pages/", Location: "query", FieldName: "content", ContentType: "rich-text"}}
	if result, blocked, _ := a.declared(t, runtime, options, queryOnly, proseRequest("POST", "/pages/44/save", richTextHTMLBody)); !blocked {
		t.Fatalf("query declaration waived a body argument: %+v", result)
	}
	// Both placements together reproduce the old argument_names behaviour
	// exactly: either placement of the declared name is waived.
	both := append(append([]fieldDeclaration{}, formOnly...), queryOnly...)
	if result, blocked, _ := a.declared(t, runtime, options, both, query); blocked {
		t.Fatalf("form+query declarations did not waive the query argument: %+v", result)
	}
	if result, blocked, _ := a.declared(t, runtime, options, both, proseRequest("POST", "/pages/44/save", richTextHTMLBody)); blocked {
		t.Fatalf("form+query declarations did not waive the body argument: %+v", result)
	}
	// A JSON declaration covers the JSON body path the engine reports as
	// json.content — written without the prefix, like a scoped exclusion.
	jsonOnly := []fieldDeclaration{{PathPrefix: "/pages/", Location: "json", FieldName: "content", ContentType: "rich-text"}}
	jsonBody := `{"slug":"about-us","content":"<section style=\"max-width:48rem\"><h2>About</h2><p>We build tooling for small teams.</p></section>"}`
	if result, blocked, _ := a.declared(t, runtime, options, jsonOnly, jsonRequest("/pages/44/save", jsonBody)); blocked {
		t.Fatalf("json declaration did not waive the body path: %+v", result)
	}
	// The same body path is not waived by a form declaration: the engine
	// reports it as a json. argument, which a form name does not match.
	if result, blocked, _ := a.declared(t, runtime, options, formOnly, jsonRequest("/pages/44/save", jsonBody)); !blocked {
		t.Fatalf("form declaration waived a JSON body path: %+v", result)
	}
}

func jsonRequest(target, body string) *http.Request {
	r := proseRequest("POST", target, body)
	r.Header.Set("Content-Type", "application/json")
	return r
}

// The policy's declarations switch is the only policy-side control: off
// turns every application declaration off, and the content-type allowlist
// can narrow which declarations are honoured.
func TestRichTextDeclarationPolicySwitch(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	declarations := editorDeclarations("/pages/")
	off, offRuntime, offOptions := richTextRuntime(t, "block")
	offOptions.Declarations = "off"
	if result, blocked, _ := off.declared(t, offRuntime, offOptions, declarations, proseRequest("POST", "/pages/44/save", richTextHTMLBody)); !blocked {
		t.Fatalf("policy with declarations off still waived: %+v", result)
	}
	// An empty or missing allowlist honours every known content type.
	if waivers := effectiveDeclarationWaivers(options, declarations, "/pages/44/save"); waivers.empty() {
		t.Fatal("empty allowlist must honour rich-text declarations")
	}
	narrowed := options
	narrowed.DeclarationContentTypes = []string{"rich-text"}
	if waivers := effectiveDeclarationWaivers(narrowed, declarations, "/pages/44/save"); waivers.empty() {
		t.Fatal("allowlist naming rich-text must honour rich-text declarations")
	}
	// A request that carries no declared argument never reports waivers.
	if result, blocked, _ := a.declared(t, runtime, options, declarations, proseRequest("POST", "/pages/44/save", "slug=about-us")); blocked || len(result.RichTextWaived) != 0 {
		t.Fatalf("undeclared request must not block or report waivers: blocked=%v %+v", blocked, result)
	}
}

// Path scoping and the normalized path spelling (#63): dot segments and
// duplicate slashes cannot dodge a declaration, and a declaration for one
// prefix does not leak onto another path with the same argument name.
func TestRichTextDeclarationPathScope(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	scoped := []fieldDeclaration{{PathPrefix: "/kb/articles", Location: "form", FieldName: "content", ContentType: "rich-text"}}
	if result, blocked, _ := a.declared(t, runtime, options, scoped, proseRequest("POST", "/pages/44/save", richTextHTMLBody)); !blocked {
		t.Fatalf("declaration leaked across paths: %+v", result)
	}
	if waivers := effectiveDeclarationWaivers(options, editorDeclarations("/pages/"), "//pages/./44/save"); len(waivers.form["content"]) == 0 {
		t.Fatalf("dot-segment path escaped the declaration: %+v", waivers)
	}
}
