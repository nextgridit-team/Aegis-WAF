package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// The detection pack scores a request value that consists only of a command
// substitution in backticks (rule 600190): the whole value is one substitution
// with a Unix command name the paranoia-level-1 command lists leave out, bare
// or with arguments, in every placement. Backtick-quoted words inside a
// sentence stay documentation text and keep passing.

func TestCodeSpanCommandValuesScore(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	inspect := func(r *http.Request) (managedSignatureResult, bool) {
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if closer, ok := r.Body.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
		return result, blocked
	}
	jsonValue := func(value string) *http.Request {
		return beaconRequest("application/json", `{"run":"`+value+`"}`, nil)
	}
	query := func(rawQuery string) *http.Request {
		r := beaconRequest(beaconType, "x=1", nil)
		r.URL.RawQuery = rawQuery
		return r
	}
	for name, request := range map[string]func() *http.Request{
		"text/plain body": func() *http.Request { return beaconRequest(beaconType, "run=`id`", nil) },
		"urlencoded body": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "run=`id`", nil)
		},
		"urlencoded encoded": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "run=%60id%60", nil)
		},
		"json body":           func() *http.Request { return jsonValue("\\u0060id\\u0060") },
		"json body with args": func() *http.Request { return jsonValue("\\u0060nc example.com 80\\u0060") },
		"query string":        func() *http.Request { return query("run=" + url.QueryEscape("`id`")) },
		"query string encoded": func() *http.Request {
			return query("run=%60id%60")
		},
		"surrounding spaces": func() *http.Request { return beaconRequest(beaconType, "run= `id` ", nil) },
		"doubled backticks":  func() *http.Request { return beaconRequest(beaconType, "run=``id``", nil) },
		"space inside span":  func() *http.Request { return beaconRequest(beaconType, "run=` id`", nil) },
		"long arguments": func() *http.Request {
			return beaconRequest(beaconType, "run=`python -c "+strings.Repeat("x", 300)+"`", nil)
		},
		"argument name": func() *http.Request { return beaconRequest(beaconType, "`id`=1", nil) },
	} {
		result, blocked := inspect(request())
		if !blocked || !slices.Contains(result.RuleIDs, 600190) {
			t.Errorf("%s: blocked=%v rules=%v; want rule 600190", name, blocked, result.RuleIDs)
		}
	}
}

func TestCodeSpanCommandSentencesPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	for name, value := range map[string]string{
		"field name in a sentence": "Use the `id` field of the record.",
		"option in a fragment":     "The `sort` option",
		"command in a sentence":    "Run `npm install` before you start.",
		"command with options":     "The `tar -xzf` example unpacks the archive.",
		"span of ordinary words":   "`example phrase`",
		"command name as a prefix": "`idx`",
		"capitalised command name": "`ID`",
		"span inside a sentence":   "set the field to `id` there",
		"wiki text":                "## Setup\n\n1. Copy `.env.example` to `.env`\n2. Run `npm install`\n3. Start with `npm run dev`\n",
	} {
		r := beaconRequest(beaconType, "note="+url.QueryEscape(value), nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		_ = r.Body.Close()
		if blocked || slices.Contains(result.RuleIDs, 600190) {
			t.Errorf("%s: blocked=%v rules=%v; must pass", name, blocked, result.RuleIDs)
		}
	}
}
