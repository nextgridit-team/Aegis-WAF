package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// sqlCommentRule is the detection pack rule for a SQL comment sign directly
// behind a quote that ends a value.
const sqlCommentRule = 600170

// sqlCommentAttacks are values whose quote is directly followed by a SQL
// comment sign, in the spellings the rule reads: dashes with anything behind
// them, a hash sign, or a block comment opener, behind a single or a double
// quote, after letters, digits and other characters a value can end with.
var sqlCommentAttacks = []string{
	"admin'--",
	"admin'-- ",
	"admin'--x",
	"admin'-- note",
	"admin'#",
	"admin'#x",
	"123'#",
	"a_b'-- x",
	"admin!'-- x",
	"admin)'#",
	"admin-'#",
	"admin.'#",
	"admin/'#",
	"admin'/*x*/",
	"admin'--\rx",
	"hello\nadmin'#",
	`admin"-- `,
	`admin"#`,
	`admin"/*`,
}

// sqlCommentOrdinaryText is ordinary text with quotes in front of dashes and
// hash signs: quoted colours, tickets and labels open the quote in front of
// the sign, prose keeps white space around dashes, and Markdown headings,
// contractions and quoted speech carry no comment sign behind a closing
// quote.
var sqlCommentOrdinaryText = []string{
	"'#fff'",
	"use '#fff' or '#000'",
	"see '#123",
	"'#123'",
	`"#1"`,
	`{"color": "#fff"}`,
	`<p>See <a href="#returns">returns</a>.</p>`,
	`<ds:Reference URI="#_r7"><ds:Transforms></ds:Transforms></ds:Reference>`,
	"url('#accent')",
	"find('#id')",
	"call('#main')",
	"replace('#','x')",
	"<p>'#fff' is a colour</p>",
	"See <br/>'#fff' below",
	"colour: #ff0000",
	"she said 'wait' -- then left",
	"he said \"no\" -- and left",
	"# heading",
	"## subheading #anchor",
	"don't #tag",
	"rock 'n' roll--great song",
	"it's--fine",
	"the '90s were great",
	"he wrote '#ff0000' in the notes",
	"'-- and then it happened",
}

// sqlCommentRequests returns one request per placement for the value: a
// query parameter, a form field, a JSON body field and a multipart part, the
// part both plain and percent-encoded, as a client that encodes it sends it.
func sqlCommentRequests(t testing.TB, value string) []struct {
	name string
	r    *http.Request
} {
	t.Helper()
	escaped := url.QueryEscape(value)
	document, e := json.Marshal(map[string]string{"user": value, "pass": "x"})
	if e != nil {
		t.Fatal(e)
	}
	body := "user=" + escaped + "&pass=x"
	return []struct {
		name string
		r    *http.Request
	}{
		{"query", decodeRequest("GET", "/login?user="+escaped+"&pass=x", "", "", nil)},
		{"form", decodeRequest("POST", "/login", "application/x-www-form-urlencoded", body, nil)},
		{"json", decodeRequest("POST", "/api/login", "application/json", string(document), nil)},
		{"multipart", multipartField("b7", `form-data; name="user"`, value)},
		{"multipart encoded", multipartField("b7", `form-data; name="user"`, escaped)},
	}
}

// TestSQLCommentSignsAfterClosedValuesRefused: a quote that ends a value and
// is directly followed by a SQL comment sign is refused in every placement,
// with the detection pack rule in the rule IDs, with prose confirmation on
// (the default) and off.
func TestSQLCommentSignsAfterClosedValuesRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range sqlCommentAttacks {
		for _, request := range sqlCommentRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !slices.Contains(result.RuleIDs, sqlCommentRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, sqlCommentRule) {
				t.Errorf("%q, %s: rule weight left out: %v", value, request.name, result.ProseWaived)
			}
		}
	}
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	offOptions := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, ProseConfirmation: "off"}
	off, offOptions, e := compilePackRuntime(t, set, offOptions, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := off.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	for _, value := range sqlCommentAttacks {
		request := decodeRequest("POST", "/login", "application/x-www-form-urlencoded", "user="+url.QueryEscape(value)+"&pass=x", nil)
		if _, blocked := inspectAdvisory(t, a, off, offOptions, request); !blocked {
			t.Errorf("%q, prose off: passed", value)
		}
	}
}

// TestSQLCommentSignsOrdinaryTextPasses: the close look-alikes of ordinary
// text keep passing in every placement, without the detection pack rule.
func TestSQLCommentSignsOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range sqlCommentOrdinaryText {
		for _, request := range sqlCommentRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, sqlCommentRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}

// TestSQLCommentSignsBehindOpenersStayUncovered: a comment sign behind a
// quote that follows white space, behind a quote at the start of a value, or
// behind a character that opens a quoted value in markup and structured text
// (`=`, `:`, `,`, `[`, `{`) or inside a call, a CSS fragment URL or a markup
// text node (`(`, `>`) reads like an opening quote in ordinary text and keeps
// its recorded limit: the rule does not match it. A value that ends in one of
// the opener characters directly before the quote stays uncovered with it.
func TestSQLCommentSignsBehindOpenersStayUncovered(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{"admin' -- x", "admin' #", "'-- x", "'#", `"-- x`, "x='#", `x="#`, "x:'#", `x:"-- `, "x,'#", `x["#`, "x{#", "user='#note'", `x('#`, `x("#`, `x>'#`, "url('#accent')"} {
		request := decodeRequest("POST", "/login", "application/x-www-form-urlencoded", "user="+url.QueryEscape(value)+"&pass=x", nil)
		result, _ := inspectAdvisory(t, a, runtime, options, request)
		if slices.Contains(result.RuleIDs, sqlCommentRule) {
			t.Errorf("%q: rule matched: %v", value, result.RuleIDs)
		}
	}
}

// TestSQLCommentUnspacedSignsInTextStayScored: a sign directly behind a word
// or a closing quote without white space (an elision in front of a hashtag, a
// dash directly behind a quotation) cannot be told from a value that ends
// there and keeps its weight: the recorded refusal class of the rule.
func TestSQLCommentUnspacedSignsInTextStayScored(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{"n'#actu", "he said 'no'--and left"} {
		request := decodeRequest("POST", "/login", "application/x-www-form-urlencoded", "user="+url.QueryEscape(value)+"&pass=x", nil)
		result, blocked := inspectAdvisory(t, a, runtime, options, request)
		if !blocked || !slices.Contains(result.RuleIDs, sqlCommentRule) {
			t.Errorf("%q: blocked=%v rules=%v", value, blocked, result.RuleIDs)
		}
	}
}
