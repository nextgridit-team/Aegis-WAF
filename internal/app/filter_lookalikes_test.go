package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const footnoteText = "Fields with a star (*) are required."

func TestFilterLookalikes(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		footnoteText, "(*) required", "20 € (**), 30 € (***)", "a hotel (4*) there", "one (*The Harbour*) and (**Two, three.**)", "dates (see **Calendar**)", "(* a note – it’s old *)",
		"(a+b)(a-b) = c", "(x - 3)(x + 5) = 0", "(2n+1)(n-4)(0,5x³ − 1)", "(x^2+1)(-x·3)(1)", "(0049)(30) 123", "<p>(&euro; 12)</p>", "(&nbsp;)", "50% (*) off",
		"(x+3)(x-3)", "(x+2)(x-2) = 0", "(a+b)(a-b)", "(p+4)(p-4)", "(x+5)(x+5)", "(x 2 + 1)(x - 1)",
		"Expand:\na) (x+3)(x-3)\nb) (2a-b)^2\nc) (x+1)(x+2)(x+3)", "1) (x+3)(x-3)\n2) (x+2)(x-2)", "A) (x+3)(x-3)\nB) (a+b)(a-b)",
		`^/a/(.*)$`, `^/(/.*)?([^/]*)/(\.[a-z]*)$`, `(?:.*)(?=.*[a-z])(?!x).+`, `^(\d+)(px|em)$`, `(\d{4})([0-9]{2})(.{2,})(x)`, `([a-zA-Z]{1,3})(\w?)(b)`,
	} {
		if !filterSign.MatchString(value) || !onlyFilterLookalikes([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyFilterLookalikes([]string{"text :)", footnoteText}) || onlyFilterLookalikes(nil) || onlyFilterLookalikes([]string{"text"}) {
		t.Error("wrong verdict on several values, on none, or without a sign")
	}
	if half := footnoteText + strings.Repeat(" a", filterMaxBytes/5); !onlyFilterLookalikes([]string{half}) || onlyFilterLookalikes([]string{half, half, half}) {
		t.Error("the size is not bounded over all values")
	}
}

func TestInjectedFilters(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"item": "(uid=a)", "wildcard": "(uid=*)", "item with spaces": "( uid = a)", "greater": "(uid>=a)", "less": "(uid<=a)", "approximate": "(uid~=a)", "extensible": "(cn:dn:=a)", "options": "(cn;lang-de=a)", "OID": "(2.5.4.3=a)",
		"negated item": "(!uid=a)", "branch with an item": "(&uid=a)", "branch behind a space": "( &uid=a)", "branch": "( &  (a))", "alternative": "( | (a))", "negation": "(! (a))", "absolute true": "(&)", "absolute false": "(|)", "entity with an item": "(&amp;(uid=a))", "entity as a branch": "(&amp;uid=a)", "other entity": "(&calc;)",
		"close": "*)", "close behind a word": "a*)", "close and open": "x)(y", "only a close": "(*))", "only an open": "( (*)", "close first": ")(*)(", "hexadecimal": `(*) \2a`, "hexadecimal close": `(*) \29`, "hexadecimal capital": `(*) \2A`,
		"percent": "(*) %29", "wide percent": "(*) %u0029", "NUL": "(*)\x00", "invalid UTF-8": "(*)\xff", "large": footnoteText + strings.Repeat("a", filterMaxBytes),
		"assertion": "(uid=kim)", "and filter": "(&(objectClass=person)(uid=*))", "or filter": "(|(cn=a)(cn=b))", "mail filter": "(mail=kim@example.com)",
		"assertion after product": "(x+3)(x-3) (uid=kim)", "and filter after product": "(x+3)(x-3) (&(objectClass=person)(uid=*))",
		"or filter after product": "(x+3)(x-3) (|(cn=a)(cn=b))", "mail filter after product": "(x+3)(x-3) (mail=kim@example.com)",
		"sheet assertion": "Expand:\na) (x+3)(x-3)\nb) (uid=kim)", "sheet branch": "Expand:\na) (x+3)(x-3)\nb) (&)",
		"sheet close": "Expand:\na) (x+3)(x-3)\nb) *)", "marker item": "a) (x+3)(x-3)\nb) (uid=*)",
		"marker branch":    "a) (x+3)(x-3)\nb) (|(cn=a)(cn=b))",
		"line-start close": "a)(b)", "line-start close letter": "x)(y)", "line-start close digit": "1)(x)", "line-start close two digits": "12)(x)",
		"line-start close with sum": "a)(x+1)(y-2)", "line-start close with product": "a)(x+3)(x-3)", "line-start close with footnote": "a)(*)",
		"line-start close after marker": "Expand:\na) (x+3)(x-3)\nb)(x-3)",
	} {
		if onlyFilterLookalikes([]string{value}) {
			t.Errorf("%s: confirmed %.80q", name, value)
		}
		if onlyFilterLookalikes([]string{footnoteText + " " + value}) {
			t.Errorf("%s: confirmed beside a footnote", name)
		}
	}
}

func TestCallsThroughParentheses(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"name": "(alert)(1)", "short name": "(x)(1)", "list": "(0,ab)(1)", "function": "(x=>{ab(1)})(1)", "empty group": "(ab())()", "joined name": "(sy.(st).em)(id)", "alternatives": "(ab|ab)(id)", "index": "([system]{0})(id)", "class": "([a-z])(id)",
		"count of a name": "(ab{2})(id)", "result of a call": "f(1)(2)", "result with a sum": "f(a+b)(2)", "result of a method": "a.b(1)(2)", "result behind a bracket": "a[0](1)(2)", "result of an optional call": "f?.(1)(2)", "result behind a question mark": "f?(1)(2)", "result behind a digit": "f1(1)(2)", "result behind a comment": "f/**/(1)(2)", "foreign letter": "é(1)(2)", "variable": "$(1)(2)",
		"string": `(ab||"+)(?")(1)`, "string with one quote": `(ab||'+)(?')(1)`, "template": "(ab||`+)(?`)(1)", "regular expression": "(ab||/[+)(?]/)(1)", "regular expression in front": "(ab||/[) (?=]/)(1)", "comment": "(ab/*.*)(?*/)(1)", "line comment": "(ab#+)(x\n)(1)", "return": "(ab)\n(?\r)(1)", "long": "(" + strings.Repeat("1", groupMaxBytes+1) + ")(1)",
		"double quote inside": `(a"+)(1)`, "single quote inside": `(a'+)(1)`, "backtick inside": "(a`+)(1)", "slash inside": "(a/+)(1)", "number sign inside": "(a#+)(1)", "line feed inside": "(a\n+)(1)", "carriage return inside": "(a\r+)(1)",
		"power of a name": "(abc+1)(2)", "text": "(first floor)(garden side)", "call with a star": "COUNT(*)", "stars of a name": "f(*)(1)", "eight stars": "(8*)", "four stars": "(****)", "sign in emphasis": "(*a$b*)", "two words in front": "(cat now *a*)", "name in a pattern": "(cat .*)", "path in a pattern": "(/etc/.*)", "quote in a class": `(["]*)`, "open emphasis": "(a*)", "entity of a call": "f(&quot;a&quot;)",
	} {
		if onlyFilterLookalikes([]string{value}) {
			t.Errorf("%s: confirmed %.80q", name, value)
		}
	}
}

func TestFilterLookalikePassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	field := "text=" + url.QueryEscape(footnoteText)
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes", field))
	if blocked || !slices.Equal(result.ProseWaived, []int{filterRule}) || !slices.Contains(result.RuleIDs, filterRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for attack, more := range map[string]string{
		"second value": "&text=" + url.QueryEscape("x)(y"), "other field": "&b=" + url.QueryEscape("x)(y"), "name of a field": "&" + url.QueryEscape("(*)") + "=1", "same value": url.QueryEscape(" *)(uid=*"),
		"encoded twice": url.QueryEscape("%29%28uid=a"), "command": url.QueryEscape("\ncat /etc/passwd"), "SQL injection": url.QueryEscape("' union select a, b from c-- "),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	// The off case carries the per-transaction options like a binding does:
	// the runtime never holds them, so a copy is mutated and validated by
	// the same compile the pack policy uses.
	offOptions := options
	offOptions.ProseConfirmation = "off"
	pack, _ := bundledDetectionPack(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	off, offOptions, e := compilePackRuntime(t, set, offOptions, pack)
	if e != nil {
		t.Fatal(e)
	}
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/notes", field)); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func TestBracketedSumsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, text := range map[string]string{
		"product":        "(x+3)(x-3)",
		"spaced power":   "(x 2 + 1)(x - 1)",
		"exercise sheet": "Expand:\na) (x+3)(x-3)\nb) (2a-b)^2\nc) (x+1)(x+2)(x+3)",
	} {
		field := "text=" + url.QueryEscape(text)
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/exercises", field))
		if blocked || !slices.Equal(result.ProseWaived, []int{filterRule}) || !slices.Contains(result.RuleIDs, filterRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for name, text := range map[string]string{
		"assertion":        "(x+3)(x-3) (uid=kim)",
		"and filter":       "(x+3)(x-3) (&(objectClass=person)(uid=*))",
		"or filter":        "(x+3)(x-3) (|(cn=a)(cn=b))",
		"mail":             "(x+3)(x-3) (mail=kim@example.com)",
		"sheet":            "Expand:\na) (x+3)(x-3)\nb) (uid=kim)",
		"line-start close": "a)(b)", "line-start close with product": "a)(x+3)(x-3)",
	} {
		field := "text=" + url.QueryEscape(text)
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/exercises", field)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	offOptions := options
	offOptions.ProseConfirmation = "off"
	pack, _ := bundledDetectionPack(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	off, offOptions, e := compilePackRuntime(t, set, offOptions, pack)
	if e != nil {
		t.Fatal(e)
	}
	for _, text := range []string{"(x+3)(x-3)", "(x 2 + 1)(x - 1)", "Expand:\na) (x+3)(x-3)\nb) (2a-b)^2"} {
		field := "text=" + url.QueryEscape(text)
		if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/exercises", field)); !blocked || len(result.ProseWaived) > 0 {
			t.Errorf("off %q: blocked=%v waived=%v", text, blocked, result.ProseWaived)
		}
	}
}

func FuzzFilterLookalikes(f *testing.F) {
	for _, seed := range []string{footnoteText, "(", ")", "(a+b)(a-b)", "(.*)(", "(?", "(&euro;", "/*", "\"", "(x 2 + 1)(x - 1)", "a) (x+3)(x-3)\nb) (x+2)(x-2)"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{value + " *)(uid=*", value + "(&)", "*)(uid=*" + value, value + "%29", value + ")(cn=a))(|(b=c", value + "\nb)(uid=*)", value + "\nb)(&)", value + "\n*)", value + "\na)(b)", value + "\na)(x+3)(x-3)"} {
			if onlyFilterLookalikes([]string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkFilterLookalikes(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, filterMaxBytes/len(part)) }
	for name, value := range map[string]string{"footnote": footnoteText, "footnotes": fill(" (*)"), "patterns": fill("(.*)"), "formulas": fill("(a+b)"), "products": fill("(x+3)(x-3) "), "sheets": fill("a) (x+3)(x-3)\n"), "nested": strings.Repeat("(", 4000) + "1" + strings.Repeat("+)(1)", 2400), "open": "(*)" + fill("(")[3:], "class": "(*)([" + fill("a")[5:], "text": "(*)" + fill("Some words. ")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyFilterLookalikes([]string{value})
			}
		})
	}
}
