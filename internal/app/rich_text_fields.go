package app

import (
	"context"
	"net/http"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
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
//   - sql: the SQL-injection family, CRS 942, and the detection pack's SQL
//     statement rules, which legitimate SQL text trips the same way.
//   - theme-css: a theme custom CSS field. It waives no rule here: the
//     stylesheet confirmation of prose confirmation reads its import_hosts
//     instead (css_stylesheet.go), so the value still has to be a plain
//     stylesheet whose imports are same-origin or name a declared host.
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

// sqlDeclarationRules are the detection pack's SQL statement rules, the
// pack's counterparts of the 942 statement rules: legitimate SQL text in a
// field an operator declared as SQL trips them the same way as the family,
// so the content type leaves their weight out with it.
var sqlDeclarationRules = map[int]bool{
	statementLineRule:       true,
	statementAfterWordsRule: true,
	statementLevelOneRule:   true,
	semicolonStatementRule:  true,
}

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
		return ruleInFamily(id, 942) || sqlDeclarationRules[id]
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
// the move from policies bought (#301). A match is left out only when every
// placement that carries the name is declared for the matched rule.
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
// request argument, and reports whether one does. A declaration names one
// placement (query string, form body or JSON body path), but the ARGS union a
// rule matches does not say where the matched value came from. A match is left
// out only when every placement the request carries the argument name in is
// covered by a declaration whose content type leaves out the rule; a name that
// also occurs in an undeclared placement keeps its weight (fail closed), and
// so does a name under which any argument collection of the request files a
// folded alias, whatever the placement. Several values under one name in a
// declared placement still pass. Header inspection arguments (header.<name>)
// and URL path segments (path.<n>) are not request arguments a declaration can
// name.
func declarationArgument(state plugintypes.TransactionState, waivers declarationWaivers, id int, data types.MatchData) (fieldDeclaration, bool) {
	if waivers.empty() {
		return fieldDeclaration{}, false
	}
	name := data.Variable().Name()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return fieldDeclaration{}, false
	}
	key := data.Key()
	places := argumentPlaces(state, key)
	if places == 0 {
		return fieldDeclaration{}, false
	}
	return waiverForPlaces(waivers, id, key, places)
}

// argumentPlace is one of the request placements a field declaration names,
// as a bit so an argument name carried in several placements holds several.
type argumentPlace uint8

const (
	queryPlace argumentPlace = 1 << iota
	formPlace
	jsonPlace
)

// argumentPlaces returns the placements of one request that carry an argument
// name. The JSON body processor reports body paths under the json. namespace
// and a form body reports plain names, so the body processor tells a JSON body
// path from a form field named json.<path>; a JSON placement counts only when
// the body was parsed as JSON.
//
// When any argument collection of the request files a folded alias under the
// name, no placement is returned: no declaration applies, whatever placement
// carries the alias and whichever placement a declaration names (fail closed).
func argumentPlaces(state plugintypes.TransactionState, key string) argumentPlace {
	variables := state.Variables()
	get, post := variables.ArgsGet(), variables.ArgsPost()
	if foldedAliasFiled(get, key) || foldedAliasFiled(post, key) {
		return 0
	}
	var places argumentPlace
	if collectionCarries(get, key) {
		places |= queryPlace
	}
	if !strings.EqualFold(variables.RequestBodyProcessor().Get(), jsonProcessor) {
		if collectionCarries(post, key) {
			places |= formPlace
		}
		return places
	}
	if strings.HasPrefix(key, jsonPrefix) && collectionCarries(post, key) {
		places |= jsonPlace
	}
	return places
}

// foldedAliasFiled reports whether an argument collection files a folded
// alias under the name: a spelling the engine folds to the same PHP argument
// name (dots, spaces, brackets, NUL). Get returns only the values stored under
// the literal name while FindString also returns the aliases, so differing
// counts mean an alias is filed under the key.
func foldedAliasFiled(arguments collection.Map, key string) bool {
	if arguments == nil || key == "" {
		return false
	}
	keyed, ok := arguments.(collection.Keyed)
	return ok && len(keyed.FindString(key)) != len(keyed.Get(key))
}

// collectionCarries reports whether an argument collection holds a value
// under a name literally, rejecting names that only match an alias Coraza
// v3.8.2 folds to the same PHP name. A match the engine reports under a
// folded spelling must never be waived as the declared name.
func collectionCarries(arguments collection.Map, key string) bool {
	if arguments == nil {
		return false
	}
	keyed, ok := arguments.(collection.Keyed)
	return ok && len(literalArgumentValues(keyed, key)) > 0
}

// waiverForPlaces reports the declaration that covers every placement carrying
// the key, and fails closed when any of them has no declaration that leaves
// out the matched rule.
func waiverForPlaces(waivers declarationWaivers, id int, key string, places argumentPlace) (fieldDeclaration, bool) {
	var chosen fieldDeclaration
	for _, place := range [...]argumentPlace{queryPlace, formPlace, jsonPlace} {
		if places&place == 0 {
			continue
		}
		declaration, ok := waiverAtPlace(waivers, id, key, places, place)
		if !ok {
			return fieldDeclaration{}, false
		}
		chosen = declaration
	}
	return chosen, true
}

// waiverAtPlace reports the declaration that covers one placement of an
// argument name for the matched rule.
func waiverAtPlace(waivers declarationWaivers, id int, key string, places, place argumentPlace) (fieldDeclaration, bool) {
	switch place {
	case queryPlace:
		return declarationCovering(waivers.query[key], id)
	case formPlace:
		return declarationCovering(waivers.form[key], id)
	case jsonPlace:
		// A JSON declaration applies only when the body was parsed as JSON
		// and neither the query nor a form carries the prefixed name.
		if places&(queryPlace|formPlace) != 0 {
			return fieldDeclaration{}, false
		}
		return declarationCovering(waivers.json[strings.TrimPrefix(key, jsonPrefix)], id)
	}
	return fieldDeclaration{}, false
}

// declarationCovering returns the first declaration whose content type leaves
// out the matched rule.
func declarationCovering(declarations []fieldDeclaration, id int) (fieldDeclaration, bool) {
	for _, declaration := range declarations {
		if declarationWaivesRule(declaration.ContentType, id) {
			return declaration, true
		}
	}
	return fieldDeclaration{}, false
}
