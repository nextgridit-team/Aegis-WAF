package app

import (
	"context"
	"net/http"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Field declaration waivers at request time (issues #192, #230, #301). The
// declarations themselves live on the application; this file decides, for one
// scored request, whether a matched value is a declared field and whether its
// content type waives the rule that matched.
//
// The content types map to fixed rule families, documented in
// docs/management-api/19-application-declarations.md and tested in
// declaration_content_types_test.go. Operators choose a content type; they
// cannot edit the mapping.
//
//   - rich-text: the #207 fixed set, unchanged — libinjection's XSS detector
//     (941100) and the HTML-tag and code-block rules (941160, 932235, 932370).
//     Script tags, event handlers, URL schemes and every other rule still
//     count.
//   - markdown: what fenced code and inline HTML need — the rich-text fixed
//     set plus the command-injection and file-access families (CRS 930 and
//     932) that fenced code blocks trigger. Script tags and event handlers
//     are still never waived.
//   - shell: the command-injection and file-access families, CRS 930 and 932.
//   - code: the same 930 and 932 families for general source code; XSS (941)
//     is never waived by this content type.
//   - sql: the SQL-injection family, CRS 942.
//
// Waived hits stay in the rule IDs. A rich-text declaration also keeps the
// legacy rich_text_waived_rule_ids list and the rich_text_waived signal; every
// declaration type records a field_declaration_waivers entry that names the
// declaration and the rule IDs it waived. Unknown content types and
// undeclared fields waive nothing (fail closed).

// richTextDeclarationRules is the fixed waiver set of the rich-text (#192)
// and markdown content types. The dangerous XSS classes are never in it: a
// script-tag, event-handler or URL-scheme payload keeps its own critical
// rules.
var richTextDeclarationRules = map[int]bool{941100: true, 941160: true, 932235: true, 932370: true}

// declarationWaivesRule reports whether a field content type waives one
// matched rule id. The mapping is fixed here; unknown types waive nothing.
func declarationWaivesRule(contentType string, id int) bool {
	switch contentType {
	case "rich-text":
		return richTextDeclarationRules[id]
	case "markdown":
		return richTextDeclarationRules[id] || ruleInFamily(id, 930) || ruleInFamily(id, 932)
	case "shell", "code":
		return ruleInFamily(id, 930) || ruleInFamily(id, 932)
	case "sql":
		return ruleInFamily(id, 942)
	default:
		return false
	}
}

// ruleInFamily reports whether a rule id belongs to one CRS family
// (930, 932, 942, ...).
func ruleInFamily(id, family int) bool {
	return id >= family*1000 && id < (family+1)*1000
}

// declarationWaivers is the per-request waiver set: the declarations of one
// application that match the request path and the policy's content-type
// allowlist, separated by request placement. A form declaration covers
// urlencoded and multipart body arguments, a query declaration covers URL
// arguments, and a json declaration covers JSON body paths, whose argument
// names the engine reports with a json. prefix. A name declared in one
// placement is not waived in another: that is the application-level precision
// the move from policies bought (#301).
type declarationWaivers struct {
	form, query, json map[string][]fieldDeclaration
}

// empty reports whether no declaration contributes to this request.
func (w declarationWaivers) empty() bool {
	return len(w.form) == 0 && len(w.query) == 0 && len(w.json) == 0
}

// add records one matched declaration under its placement and field name.
// Unknown locations are ignored, so a malformed stored row cannot widen a
// request.
func (w *declarationWaivers) add(declaration fieldDeclaration) {
	var set *map[string][]fieldDeclaration
	switch declaration.Location {
	case "form":
		set = &w.form
	case "query":
		set = &w.query
	case "json":
		set = &w.json
	}
	if set == nil {
		return
	}
	if *set == nil {
		*set = map[string][]fieldDeclaration{}
	}
	(*set)[declaration.FieldName] = append((*set)[declaration.FieldName], declaration)
}

// jsonPrefix is the namespace the engine gives JSON body arguments, so a
// JSON declaration's field name (a body path) maps onto the reported
// argument name.
const jsonPrefix = "json."

// declarationWaiversKey carries one request's waiver set. The set is computed
// per request from the application's declarations (#301) and read where
// the managed inspection assembles its confirmation options, the same way
// endpoint profiles and response state ride the request context.
type declarationWaiversKey struct{}

// withDeclarationWaivers attaches a request's waiver set to its context.
func withDeclarationWaivers(ctx context.Context, waivers declarationWaivers) context.Context {
	return context.WithValue(ctx, declarationWaiversKey{}, waivers)
}

// requestDeclarationWaivers returns the waiver set of the request being
// inspected; a request that carries none waives nothing.
func requestDeclarationWaivers(r *http.Request) declarationWaivers {
	if waivers, ok := r.Context().Value(declarationWaiversKey{}).(declarationWaivers); ok {
		return waivers
	}
	return declarationWaivers{}
}

// declarationArgument finds the declaration that waives one matched rule on a
// request argument, and reports whether one does. The placement is taken from
// the argument collections, because a rule matching the ARGS union does not
// say where the value came from: a name is body-sourced when the body
// argument collection carries it and query-sourced when the query collection
// does. Header inspection arguments (header.<name>) and URL path segments
// (path.<n>) are not request arguments a declaration can name.
func declarationArgument(state plugintypes.TransactionState, waivers declarationWaivers, id int, data types.MatchData) (fieldDeclaration, bool) {
	if waivers.empty() {
		return fieldDeclaration{}, false
	}
	name := data.Variable().Name()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return fieldDeclaration{}, false
	}
	key := data.Key()
	var candidates []fieldDeclaration
	if strings.HasPrefix(key, jsonPrefix) {
		candidates = waivers.json[strings.TrimPrefix(key, jsonPrefix)]
	} else {
		if bodyArgument(state, key) {
			candidates = append(candidates, waivers.form[key]...)
		}
		if queryArgument(state, key) {
			candidates = append(candidates, waivers.query[key]...)
		}
	}
	for _, declaration := range candidates {
		if declarationWaivesRule(declaration.ContentType, id) {
			return declaration, true
		}
	}
	return fieldDeclaration{}, false
}

// bodyArgument reports whether the body argument collection carries the
// name: a form, multipart or JSON value.
func bodyArgument(state plugintypes.TransactionState, key string) bool {
	post := state.Variables().ArgsPost()
	return post != nil && len(post.Get(key)) > 0
}

// queryArgument reports whether the query-string argument collection
// carries the name.
func queryArgument(state plugintypes.TransactionState, key string) bool {
	get := state.Variables().ArgsGet()
	return get != nil && len(get.Get(key)) > 0
}
