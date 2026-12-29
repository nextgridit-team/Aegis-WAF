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
// substitution in backticks (rule 600200): the whole value is one substitution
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
		if !blocked || !slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; want rule 600200", name, blocked, result.RuleIDs)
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
		"two spans in a sentence":  "set the field to `id` then `sort`",
		"multiline documentation":  "Run `npm install`\nthen `npm run dev`",
		"wiki text":                "## Setup\n\n1. Copy `.env.example` to `.env`\n2. Run `npm install`\n3. Start with `npm run dev`\n",
	} {
		r := beaconRequest(beaconType, "note="+url.QueryEscape(value), nil)
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		_ = r.Body.Close()
		if blocked || slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; must pass", name, blocked, result.RuleIDs)
		}
	}
}

// TestCodeSpanCommandJoinedValuesScore: a value that consists only of
// substitutions is scored when the argument text spans lines and when several
// substitutions make up the whole value, in every placement a request value
// reaches an application.
func TestCodeSpanCommandJoinedValuesScore(t *testing.T) {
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
	form := func(body string) *http.Request {
		return beaconRequest("application/x-www-form-urlencoded", body, nil)
	}
	for name, request := range map[string]func() *http.Request{
		"form line break in args": func() *http.Request { return form("run=`id x\ny`") },
		"form line break encoded": func() *http.Request { return form("run=%60id%20x%0Ay%60") },
		"form carriage return":    func() *http.Request { return form("run=%60id%20x%0Dy%60") },
		"json line break in args": func() *http.Request {
			return beaconRequest("application/json", `{"run":"`+"`id x\\ny`"+`"}`, nil)
		},
		"query line break in args": func() *http.Request {
			r := beaconRequest(beaconType, "x=1", nil)
			r.URL.RawQuery = "run=" + url.QueryEscape("`id x\ny`")
			return r
		},
		"text line break in args": func() *http.Request {
			return beaconRequest(beaconType, "run=`id x\ny`", nil)
		},
		"multipart line break in args": func() *http.Request {
			return multipartField("b9", `form-data; name="run"`, "`id x\ny`")
		},
		"form two substitutions":      func() *http.Request { return form("run=%60id%60+%60id%60") },
		"form adjacent substitutions": func() *http.Request { return form("run=%60id%60%60id%60") },
		"json two substitutions": func() *http.Request {
			return beaconRequest("application/json", `{"run":"`+"`id` `id`"+`"}`, nil)
		},
		"query two substitutions": func() *http.Request {
			r := beaconRequest(beaconType, "x=1", nil)
			r.URL.RawQuery = "run=%60id%60+%60id%60"
			return r
		},
		"text two substitutions": func() *http.Request {
			return beaconRequest(beaconType, "run=`id` `id`", nil)
		},
		"form substitutions across lines": func() *http.Request { return form("run=%60id%60%0A%60id%60") },
	} {
		result, blocked := inspect(request())
		if !blocked || !slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; want rule 600200", name, blocked, result.RuleIDs)
		}
	}
}

// TestCodeSpanCommandPlacementsScore: a whole-value substitution in a request
// header, a cookie value or name, and an XML body element or attribute is
// scored like the same value in the placements the rule already read.
func TestCodeSpanCommandPlacementsScore(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	for name, request := range map[string]func() *http.Request{
		"user agent header": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"User-Agent": "`id`"})
		},
		"referer header": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Referer": "`nc example.com 80`"})
		},
		"cookie value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "run=`id`"})
		},
		"cookie name": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "`id`=1"})
		},
		"cookie value encoded": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "run=%60id%60"})
		},
		"xml element": func() *http.Request {
			return beaconRequest("application/xml", "<report><host>`id`</host></report>", nil)
		},
		"xml attribute": func() *http.Request {
			return beaconRequest("application/xml", `<report meta="`+"`id`"+`">x</report>`, nil)
		},
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, request(), ip)
		if !blocked || !slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; want rule 600200", name, blocked, result.RuleIDs)
		}
	}
}

// TestCodeSpanCommandPlacementSentencesPass: documentation text with code
// spans inside sentences keeps passing in the placements the change adds.
func TestCodeSpanCommandPlacementSentencesPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	for name, request := range map[string]func() *http.Request{
		"user agent sentence": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"User-Agent": "Use the `id` field of the record."})
		},
		"cookie sentence": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "note=Use the `id` field of the record."})
		},
		"xml sentence": func() *http.Request {
			return beaconRequest("application/xml", "<doc><note>Use the `id` field of the record.</note></doc>", nil)
		},
		"xml attribute sentence": func() *http.Request {
			return beaconRequest("application/xml", `<doc note="The `+"`sort`"+` option">x</doc>`, nil)
		},
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, request(), ip)
		if blocked || slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; must pass", name, blocked, result.RuleIDs)
		}
	}
}
