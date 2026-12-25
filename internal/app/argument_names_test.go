package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// The form and query processors file an argument also under the name a PHP
// application folds it to. Aegis's waivers, declarations and prose
// confirmations apply to the argument name the operator wrote: a value sent
// under a folded spelling must never be confirmed as the literal name.
func TestFoldedArgumentNameIsNotConfirmedAsLiteral(t *testing.T) {
	t.Parallel()
	_, runtime, options := richTextRuntime(t, "block")
	declarations := []fieldDeclaration{
		{PathPrefix: "/pages/", Location: "form", FieldName: "content_body", ContentType: "rich-text"},
		{PathPrefix: "/pages/", Location: "query", FieldName: "content_body", ContentType: "rich-text"},
	}
	waivers := effectiveDeclarationWaivers(options, declarations, "/pages/44/save")
	if len(waivers.form["content_body"]) == 0 || len(waivers.query["content_body"]) == 0 {
		t.Fatalf("declaration did not reach both placements: %+v", waivers)
	}
	for _, test := range []struct {
		name, folded string
		add          func(transaction, string, string)
		waivers      declarationWaivers
	}{
		{"form dot", "content.body", func(tx transaction, k, v string) { tx.AddPostRequestArgument(k, v) }, waivers},
		{"form space", "content body", func(tx transaction, k, v string) { tx.AddPostRequestArgument(k, v) }, waivers},
		{"query dot", "content.body", func(tx transaction, k, v string) { tx.AddGetRequestArgument(k, v) }, waivers},
		{"query space", "content body", func(tx transaction, k, v string) { tx.AddGetRequestArgument(k, v) }, waivers},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx := runtime.WAF.NewTransaction()
			defer tx.Close()
			// The literal name is present as a benign decoy, so a lookup that
			// only counts stored values would confirm every match under the key.
			test.add(tx, "content_body", "About us")
			test.add(tx, test.folded, "<section><h2>About</h2></section>")
			state, ok := tx.(plugintypes.TransactionState)
			if !ok {
				t.Fatal("transaction is not a transaction state")
			}
			var col collection.Keyed = state.Variables().ArgsPost()
			if strings.HasPrefix(test.name, "query") {
				col = state.Variables().ArgsGet()
			}
			matches := col.FindString("content_body")
			if len(matches) < 2 {
				t.Fatalf("the folded spelling was not filed as an alias: %+v", matches)
			}
			for _, data := range matches {
				if _, ok := declarationArgument(state, test.waivers, 941160, data); ok {
					t.Errorf("declaration confirmed a folded spelling: %+v", data)
				}
				if proseArgument(state, data, waiverModes{}) {
					t.Errorf("prose confirmation accepted a folded spelling: %+v", data)
				}
				if values := argumentValues(state, data); len(values) != 0 {
					t.Errorf("argument lookup returned values for a folded spelling: %+v -> %q", data, values)
				}
			}
		})
	}
}

// transaction is the argument-adding subset of the engine transaction used
// by the table above.
type transaction interface {
	AddPostRequestArgument(key, value string)
	AddGetRequestArgument(key, value string)
}

// Dotted and spaced argument names in form and query bodies are not covered
// by a declaration for the literal underscore name; a declaration that names
// the dotted argument literally still applies to it.
func TestDeclaredFieldDoesNotCoverAnotherSpelling(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	payload := "<section style=\"max-width:48rem\"><h2>About</h2><p>We build tooling for small teams.</p></section>"
	literal := []fieldDeclaration{{PathPrefix: "/pages/", Location: "form", FieldName: "content_body", ContentType: "rich-text"},
		{PathPrefix: "/pages/", Location: "query", FieldName: "content_body", ContentType: "rich-text"}}
	for _, test := range []struct {
		name string
		r    func() *http.Request
	}{
		{"form dot", func() *http.Request {
			return proseRequest("POST", "/pages/44/save", "content_body=About+us&content.body="+url.QueryEscape(payload))
		}},
		{"form space", func() *http.Request {
			return proseRequest("POST", "/pages/44/save", "content_body=About+us&content+body="+url.QueryEscape(payload))
		}},
		{"query dot", func() *http.Request {
			return proseRequest("GET", "/pages/44/save?content_body=About+us&content.body="+url.QueryEscape(payload), "")
		}},
		{"query space", func() *http.Request {
			return proseRequest("GET", "/pages/44/save?content_body=About+us&content+body="+url.QueryEscape(payload), "")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if result, blocked, _ := a.declared(t, runtime, options, literal, test.r()); !blocked {
				t.Fatalf("declaration covered another spelling: %+v", result)
			}
		})
	}
	// The declaration is still honoured when it names the dotted argument.
	dotted := []fieldDeclaration{{PathPrefix: "/pages/", Location: "form", FieldName: "content.body", ContentType: "rich-text"},
		{PathPrefix: "/pages/", Location: "query", FieldName: "content.body", ContentType: "rich-text"}}
	for _, r := range []*http.Request{
		proseRequest("POST", "/pages/44/save", "content.body="+url.QueryEscape(payload)),
		proseRequest("GET", "/pages/44/save?content.body="+url.QueryEscape(payload), ""),
	} {
		if result, blocked, _ := a.declared(t, runtime, options, dotted, r); blocked {
			t.Fatalf("literal dotted declaration was not honoured: %+v", result)
		}
	}
}

// A scoped exclusion naming an argument applies to that literal name only.
// A request sent under a spelling the engine folds to the same PHP name keeps
// inspecting that argument.
func TestScopedExclusionDoesNotCoverFoldedArgumentName(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	runtime, options, e := compileManagedSignatures(set, managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20})
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}()
	app := &App{managedSlots: make(chan struct{}, 64)}
	ip := netip.MustParseAddr("198.51.100.1")
	attack := "1' OR '1'='1' --"
	probe := proseRequest("POST", "/s", "user_name="+url.QueryEscape(attack))
	result, blocked, _ := app.inspectManaged(runtime, options, probe, ip)
	if !blocked {
		t.Fatal("precondition: the attack must block without an exclusion")
	}
	ids := make([]int, 0, len(result.RuleIDs))
	for _, id := range result.RuleIDs {
		if id >= 910000 && id < 949000 {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		t.Fatalf("no request detection rule fired: %v", result.RuleIDs)
	}
	scoped := options
	scoped.ScopedExclusions = []signatureException{{RuleIDs: ids, PathPrefix: "/s", Parameters: []string{"user_name"}}}
	runtime, scoped, e = compileManagedSignatures(set, scoped)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}()
	for _, test := range []struct {
		name    string
		r       *http.Request
		blocked bool
	}{
		{"literal form", proseRequest("POST", "/s", "user_name="+url.QueryEscape(attack)), false},
		{"dotted form", proseRequest("POST", "/s", "user.name="+url.QueryEscape(attack)), true},
		{"spaced form", proseRequest("POST", "/s", "user+name="+url.QueryEscape(attack)), true},
		{"literal query", proseRequest("GET", "/s?user_name="+url.QueryEscape(attack), ""), false},
		{"dotted query", proseRequest("GET", "/s?user.name="+url.QueryEscape(attack), ""), true},
		{"spaced query", proseRequest("GET", "/s?user+name="+url.QueryEscape(attack), ""), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, blocked, _ := app.inspectManaged(runtime, scoped, test.r, ip)
			if blocked != test.blocked {
				t.Fatalf("blocked=%v want=%v rules=%v", blocked, test.blocked, got.RuleIDs)
			}
			if test.blocked && len(got.RuleIDs) == 0 {
				t.Fatalf("blocked without a rule: %+v", got)
			}
		})
	}
}
