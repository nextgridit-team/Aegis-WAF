package app

import (
	"slices"
	"testing"
)

// homoglyphHostURLSyntaxAttacks are homoglyph hosts behind URL-syntax
// spellings outside the scheme:// shape: any URL scheme name, the WHATWG
// scheme-separator forms (zero, one or many slashes or backslashes), the
// scheme-relative // prefix, and ASCII tab, CR or LF inside the scheme or
// between its separators (clients strip them before fetching). The widened
// spellings require a label dot in the authority, so the homoglyph may sit
// before or after that dot, and a standard scheme:// single-label host still
// matches. Hosts are made up; nothing contacts any host.
var homoglyphHostURLSyntaxAttacks = []string{
	"http:/ⓔxample.com/fetch",
	"https:/ⓔxample.com/fetch",
	"http:///ⓔxample.com/fetch",
	"http:ⓔxample.com/fetch",
	"http:\\ⓔxample.com/fetch",
	"http:\\\\ⓔxample.com/fetch",
	"http:\\/ⓔxample.com/fetch",
	"http:/\\ⓔxample.com/fetch",
	"//ⓔxample.com/fetch",
	"//example.ⓔxample.com/fetch",
	"//sub.examⓔle.com/fetch",
	"//ⓔxample.123.com/fetch",
	"http:ⓔxample.123.com/fetch",
	"ssh://ⓔxample.com/repo",
	"ssh://example.ⓔxample.com/repo",
	"http:sub.examⓔle.com/fetch",
	"file://ⓕⓧⓐⓦⓝⓤⓕ/share/config",
	"ws://ⓔxample.com/socket",
	"wss://ⓔxample.com/socket",
	"gopher://ⓔxample.com/_probe",
	"git+ssh://ⓔxample.com/repo.git",
	"ws:ⓔxample.com/socket",
	"WS:ⓔxample.com/socket",
	"ht\ttp://ⓔxample.com/fetch",
	"h\tttp://ⓔxample.com/fetch",
	"h\rt\ntp://ⓔxample.com/fetch",
	"http:\n//ⓔxample.com/fetch",
	"http:/\t/ⓔxample.com/fetch",
}

// homoglyphHostURLSyntaxOrdinaryText keeps no URL-host shape: homoglyphs in
// the path of a URL of any scheme-separator spelling, scheme names that carry
// no authority (mailto, urn, a bare label), Windows paths with backslashes,
// fullwidth or halfwidth ideographic sentence stops in CJK prose, which are
// not label dots, fullwidth prose directly after a scheme-relative // prefix
// and after a bare scheme colon, neither of which carries a label dot.
var homoglyphHostURLSyntaxOrdinaryText = []string{
	"http://example.com/ⓔxample.com",
	"http:/example.com/ⓔxample.com",
	"http:///example.com/ⓔxample.com",
	"//example.com/ⓔxample.com",
	"ssh://example.com/ⓔxample.com",
	"mailto:ⓔxample@example.com",
	"urn:ⓔxample",
	"note:ⓔxample",
	"C:\\Users\\ⓔxample.com",
	"C:\\\\Users\\\\ⓔxample.com",
	"詳細はｗｅｂ。example.com を参照",
	"詳細はｗｅｂ｡example.com を参照",
	"update //ＡＩ搭載機能",
	"//ＦＵＬＬＷＩＤＴ steps",
	"note: //Ｎｅｘｔ steps",
	"http:ＴＥＳＴ plain prose",
	"update //Ｖ２．０の修正",
	"//２．０リリースノート",
	"see //ｖ２.０ changes",
	"http:１．２ plain",
	"http:２．０ plain",
}

// TestHomoglyphHostURLSyntaxRefused: a homoglyph host behind any URL scheme
// name and the WHATWG scheme-separator spellings, including tabs or line
// breaks inside the scheme, is refused in every placement with the detection
// pack rule in the rule IDs.
func TestHomoglyphHostURLSyntaxRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphHostURLSyntaxAttacks {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, homoglyphHostRule) {
				t.Errorf("%q, %s: rule weight left out: %v", value, request.name, result.ProseWaived)
			}
		}
	}
}

// TestHomoglyphHostURLSyntaxOrdinaryTextPasses: homoglyphs in the path of a
// URL, scheme names that carry no authority, Windows paths and CJK sentence
// stops keep passing in every placement without the detection pack rule.
func TestHomoglyphHostURLSyntaxOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphHostURLSyntaxOrdinaryText {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}
