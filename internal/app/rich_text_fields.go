package app

import (
	"context"
	"net/http"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Rich-text waiver matching at request time (issues #192, #301). The
// declarations themselves live on the application; this file only decides,
// for one scored request, whether a matched value is a declared rich-text
// field. Rich-text editors legitimately submit markup and code blocks, which
// is exactly what the HTML-tag XSS rule (941160), the code-block command
// rules (932235, 932370) and libinjection's detector (941100, which fires on
// ordinary element markup such as <section style=…><h2>…</h2></section>)
// score. On declared fields ONLY, the weight of 941100, 941160, 932235 and
// 932370 is not counted toward the inbound threshold; the hits stay in the
// rule IDs and are listed in rich_text_waived_rule_ids with the
// rich_text_waived signal. Every other rule still counts on the declared
// fields — the script-tag (941110), event-handler (941120) and URL-scheme
// (941170, 941210) XSS classes keep a payload in a declared field blocked —
// and all rules count everywhere else.

// richTextWaivedRules is the fixed waiver set on declared fields. The
// dangerous classes are never in it: a script-tag, event-handler or
// URL-scheme payload in a declared field keeps its own critical rules.
var richTextWaivedRules = map[int]bool{941100: true, 941160: true, 932235: true, 932370: true}

// richTextWaivers is the per-request waiver set: the declared field names of
// one application, separated by request placement. A form declaration
// covers urlencoded and multipart body arguments, a query declaration covers
// URL arguments, and a json declaration covers JSON body paths, whose
// argument names the engine reports with a json. prefix. A name declared in
// one placement is not waived in another: that is the application-level
// precision the move from policies bought (#301).
type richTextWaivers struct {
	form, query, json map[string]bool
}

// empty reports whether no declaration contributes to this request.
func (w richTextWaivers) empty() bool {
	return len(w.form) == 0 && len(w.query) == 0 && len(w.json) == 0
}

// jsonPrefix is the namespace the engine gives JSON body arguments, so a
// JSON declaration's field name (a body path) maps onto the reported
// argument name.
const jsonPrefix = "json."

// richTextWaiversKey carries one request's waiver set. The set is computed
// per request from the application's declarations (#301) and read where
// the managed inspection assembles its confirmation options, the same way
// endpoint profiles and response state ride the request context.
type richTextWaiversKey struct{}

// withRichTextWaivers attaches a request's waiver set to its context.
func withRichTextWaivers(ctx context.Context, waivers richTextWaivers) context.Context {
	return context.WithValue(ctx, richTextWaiversKey{}, waivers)
}

// requestRichTextWaivers returns the waiver set of the request being
// inspected; a request that carries none waives nothing.
func requestRichTextWaivers(r *http.Request) richTextWaivers {
	if waivers, ok := r.Context().Value(richTextWaiversKey{}).(richTextWaivers); ok {
		return waivers
	}
	return richTextWaivers{}
}

// richTextArgument reports whether a matched value is a request argument
// whose name is declared rich text for this application. The placement is
// taken from the argument collections, because a rule matching the ARGS
// union does not say where the value came from: a name is body-sourced when
// the body argument collection carries it and query-sourced when the query
// collection does. Header inspection arguments (header.<name>) and URL path
// segments (path.<n>) are not request arguments a declaration can name.
func richTextArgument(state plugintypes.TransactionState, waivers richTextWaivers, data types.MatchData) bool {
	if waivers.empty() {
		return false
	}
	name := data.Variable().Name()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return false
	}
	key := data.Key()
	if strings.HasPrefix(key, jsonPrefix) {
		return waivers.json[strings.TrimPrefix(key, jsonPrefix)]
	}
	if waivers.form[key] && bodyArgument(state, key) {
		return true
	}
	return waivers.query[key] && queryArgument(state, key)
}

// bodyArgument reports whether the body argument collection carries the
// name: a form, multipart or JSON value.
func bodyArgument(state plugintypes.TransactionState, key string) bool {
	post := state.Variables().ArgsPost()
	if post == nil {
		return false
	}
	keyed, ok := post.(collection.Keyed)
	return ok && len(literalArgumentValues(keyed, key)) > 0
}

// queryArgument reports whether the query-string argument collection
// carries the name.
func queryArgument(state plugintypes.TransactionState, key string) bool {
	get := state.Variables().ArgsGet()
	if get == nil {
		return false
	}
	keyed, ok := get.(collection.Keyed)
	return ok && len(literalArgumentValues(keyed, key)) > 0
}
