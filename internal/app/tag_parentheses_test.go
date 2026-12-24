package app

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const taggedRemark = "<p>(from 9 am)</p>"

// remarkCommands returns the pattern of 932235 of the shipped rule set.
func remarkCommands(t testing.TB) *regexp.Regexp {
	t.Helper()
	_, runtime, _ := proseRuntime(t, "block", nil)
	if runtime.UnixCommands == nil {
		t.Fatal("no pattern for Unix commands")
	}
	return runtime.UnixCommands
}

func TestTagParentheses(t *testing.T) {
	t.Parallel()
	commands := remarkCommands(t)
	for _, value := range []string{
		taggedRemark, "<td>(incl. VAT)</td>", "<b>Note:</b> (see below)", "<br>(c) 2026", "<h2>Prices</h2>(all in euros)", "<b>all</b>(!)", "<li>(12) Tables", "<p>(1st floor)", "<p>(and/or)", "<p>(100% cotton)", "<p>(früher Beginn)", "size >(about) 30", "size > (about) 30", "size <(about) 30", "<p>( from 9)",
		"<p>(Closed on Mondays)", "<br/>(Sundays)", "<br />(Sundays)", `<a href="https://www.example.com/a" title="Our menu">(PDF)</a>`,
		"<b>x</b> (gluten free)", "<b>x</b>\t(gluten free)", "<p><em>(gluten free)", "x</p><em>(gluten free)", "<p></p>(gluten free)", "<em>(gluten free)</em></p>", "<em>(gluten free)</em><br>",
		"<ul><li>(12)", "Tables:<br>(12)", "Tables: <br>(12)", "Tables;<br>(12)", "Tables,<br>(12)", "Free!<br>(12)", "Hall<br>(12 rooms)", "Hall<br>(First floor)", "size>(12)", strings.Repeat("<b>", tagMaxCount-1) + "(12)",
		"<p>(from 9)</p>\n<p>(until 10)</p>", "<p>(" + strings.Repeat("a ", remarkMaxBytes/2) + ")",
		"<i>(door slams)</i>", "<p>(gluten free)</p>", "<p>Opening hours <strong>(closed Mondays)</strong> on the door.</p>",
		"<p>Rooms from 89 EUR <b>(breakfast included)</b> per night.</p>", "<p>Winter coat <em>(sold out)</em> until March.</p>",
		"<p>Note <span>(two words)</span> after the tag.</p>", `<p>See the map <a href="https://www.example.com/map">(show map)</a> for details.</p>`,
		"<p>Tables <strong>(six seats)</strong> for groups.</p>", "<i>(door slams)</i> and more",
	} {
		if !onlyTagParentheses(commands, []string{value}) {
			t.Errorf("not confirmed: %.90q", value)
		}
	}
	if !onlyTagParentheses(commands, []string{"text", taggedRemark}) || onlyTagParentheses(commands, nil) || onlyTagParentheses(commands, []string{"text (from 9)"}) {
		t.Error("wrong verdict on several values, on none, or without a remark")
	}
	if half := taggedRemark + strings.Repeat(" a", tagTextMaxBytes/5); !onlyTagParentheses(commands, []string{half}) || onlyTagParentheses(commands, []string{half, half, half}) {
		t.Error("the size is not bounded over all values")
	}
}

func TestTagParenthesesCommands(t *testing.T) {
	t.Parallel()
	commands := remarkCommands(t)
	for name, value := range map[string]string{
		"command": "x <b>(id)", "arguments": "x <b>(mytool now)", "closing tag": "x </b>(id)", "tag and suffix": "<i>(id)</i> x", "carriage return behind": "<i>(id)</i>\r\n", "no tag": "x >(id)", "input": "x <(id)", "two spaces": "x <b>(  id)",
		"second command": "<p>(from; id)", "background": "<p>(from & id)", "pipe": "<p>(from | id)", "line break": "<p>(from\nid)", "backtick": "<p>(from `id`)", "substitution": "<p>(from $(id))", "variable": "<p>(from $x)", "nested": "<p>(from <(id))", "redirection": "<p>(from >x)", "assignment": "<p>(A=1 id)", "quotes": `<p>("id")`, "wildcard": "<p>(from *)", "backslash": `<p>(from \x)`, "home": "<p>(from ~)", "negation": "<p>(! id)", "dot": "<p>(. x)", "zsh loop": "<p>(until id)", "option": "<b>x</b> (from -c id)", "capital with option": "<p>(Python -c x)",
		"later command": "<p>(from x; id)", "later background": "<p>(from x & id)", "later line": "<p>(from x\nid)", "later assignment": "<p>(from x=1 id)", "later quotes": `<p>(from "x")`, "later single quotes": "<p>(from 'x')", "indented remark": "<p>(  from 9)", "number in a name": "<p>(9z now)", "word in a name": "<p>(fromdos now)",
		"absolute path": "<p>(/bin/id)", "path behind a word": "<p>(from /etc/passwd)", "relative path": "<p>(./run)", "path without a dot": "<p>(bin/run now)",
		"known command": "<b>x</b> (whoami)", "known command in capitals": "<p>(Curl example.com)", "request command": "<p>(GET example.com)", "X command": "<p>(Xvfb now)", "mail": "<p>(Mail user)",
		"capital without a tag": "x >(Calc)", "space without a tag": "x > (id)", "input with a space": "x <b>x < (id)", "quoted bracket": `x "<b" >(Calc)`, "quote in an attribute": `x '<a b="x'" >(Calc)`, "escaped bracket": `x <b\>(Calc)`, "single quotes": `<a b='x'>(Calc)`,
		"line break in front": "<b>x</b>\n(id)", "carriage return in front": "<b>x</b>\r(id)", "space and return": "<b>x</b> \r(id)", "escaped first tag": `<p\><b>(id)`, "quoted first tag": `"<p>"<b>(id)`, "escaped tag behind": `<b>(id)</b\><i>`, "tags apart": "<p> <b>(id)", "tags apart behind": "<b>(id)</b> <i>",
		"line break behind a tag": "<br>\n(id)", "carriage return behind a tag": "<br>\r(id)", "space and return behind a tag": "<br> \r(id)", "call in front of a space": "alert <x>(1)",
		"call": "alert<x>(1)", "call behind a closing tag": "alert</x>(1)", "call behind two tags": "alert<x><y>(origin)", "call behind apart tags": "alert<x> <y>\n(1)", "call with a space": "alert<x> (origin)", "call with a name": "alert<x>(Date)", "call with this": "alert<x>(this)", "call with two arguments": "alert<x>(1, 2)", "call with an operator": "alert<x>(1 in x)", "call with a query": "union<x><y>(select a from b)", "call of an element": "a[b]<x>(1)", "optional call": "alert?.<x>(1)", "bracket in an attribute": `alert<x a="<">(1)`, "comment before a call": "alert/**/<x>(1)", "many tags": ";" + strings.Repeat("<b>", tagMaxCount) + "(1)",
		"dollar parenthesis": "$(id)", "dollar brace": "${x}", "dollar bracket": "$[1]", "class in a path": "/b[i]n", "open expression": "$(id", "quote inside": `x >"(id)`, "separator inside": "x >;(id)", "escaped parenthesis": `x >\(id)`, "space inside": "x > \n(id)",
		"long remark": "<p>(" + strings.Repeat("a ", remarkMaxBytes/2+1) + ")", "NUL": taggedRemark + "\x00", "invalid UTF-8": taggedRemark + "\xff", "large": taggedRemark + strings.Repeat("a", tagTextMaxBytes),
		"pair one word": "<p>(id)</p>", "pair mismatched": "<i>(door slams)</b>", "pair unclosed": "<i>(door slams)", "pair command flag": "<p>(rm -rf tmp)</p>",
		"pair known command": "<p>(wget 192.0.2.1)</p>", "pair command capital": "<p>(Curl example)</p>", "pair address": "<p>(nc 192.0.2.1 4444)</p>", "pair suffix": "<i>(id)</i> x",
		"pair semicolon suffix": "<p>(door slams)</p>; id", "pair newline suffix": "<p>(door slams)</p>\nid", "pair pipe": "<p>(door slams | id)</p>", "pair substituted": "<p>($(id))</p>",
		"pair quoted": `<p>("door slams")</p>`, "pair after separator": "<p>; id <b>(door slams)</b>", "pair with entity": "<p>(door &amp; slams)</p>", "pair with path": "<p>(door slams /etc)</p>",
		"pair with number in a name": "<p>(7z x a.7z)</p>", "pair newline in remark": "<p>(door\nslams)</p>", "pair e-mail": "<p>(door slams@example.com)</p>",
	} {
		if onlyTagParentheses(commands, []string{value}) {
			t.Errorf("%s: confirmed %.80q", name, value)
		}
		if onlyTagParentheses(commands, []string{taggedRemark, value}) || onlyTagParentheses(commands, []string{value, taggedRemark}) || onlyTagParentheses(commands, []string{taggedRemark + "\n" + value}) {
			t.Errorf("%s: confirmed beside a remark", name)
		}
	}
}

func TestTagParenthesesPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	field := "content=" + url.QueryEscape(taggedRemark)
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/pages", field))
	if blocked || !slices.Equal(result.ProseWaived, []int{shellExpressionRule}) || !slices.Contains(result.RuleIDs, shellExpressionRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for attack, more := range map[string]string{
		"second value": "&content=" + url.QueryEscape("x >(id)"), "other field": "&b=" + url.QueryEscape("x >(id)"), "name of a field": "&" + url.QueryEscape("x >(from 9)") + "=1", "same value": url.QueryEscape(" x >(id)"),
		"command": url.QueryEscape("\ncat /etc/passwd"), "script": url.QueryEscape("<script>alert(1)</script>"), "SQL injection": url.QueryEscape("' union select a, b from c-- "),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/pages", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/pages", field)); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func TestTagRemarkPairPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{"<p>Opening hours <strong>(closed Mondays)</strong> on the door.</p>", "<i>(door slams)</i>"} {
		field := "content=" + url.QueryEscape(value)
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/pages", field))
		if blocked || !slices.Equal(result.ProseWaived, []int{shellExpressionRule}) || !slices.Contains(result.RuleIDs, shellExpressionRule) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
		decoded := map[string]any{"html": value}
		raw, e := json.Marshal(decoded)
		if e != nil {
			t.Fatal(e)
		}
		result, blocked = markupInspect(a, runtime, options, decodeRequest("POST", "/api/pages", "application/json", string(raw), nil))
		if blocked || !slices.Contains(result.RuleIDs, shellExpressionRule) {
			t.Errorf("json %q: blocked=%v ids=%v waived=%v", value, blocked, result.RuleIDs, result.ProseWaived)
		}
		_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
		if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/pages", field)); !blocked || len(result.ProseWaived) > 0 {
			t.Errorf("off %q: blocked=%v waived=%v", value, blocked, result.ProseWaived)
		}
	}
	field := "content=" + url.QueryEscape("<i>(door slams)</i>")
	for name, attack := range map[string]string{
		"one word": "<p>(id)</p>", "mismatched tag": "<i>(door slams)</b>", "unclosed": "<i>(door slams)",
		"option": "<p>(rm -rf tmp)</p>", "command": "<p>(wget 192.0.2.1)</p>", "address": "<p>(nc 192.0.2.1 4444)</p>",
		"suffix": "<p>(door slams)</p>; id", "beside": "<i>(door slams)</i> <p>(rm -rf tmp)</p>",
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/pages", field+"&b="+url.QueryEscape(attack))); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
}

func FuzzTagParentheses(f *testing.F) {
	commands := remarkCommands(f)
	for _, seed := range []string{taggedRemark, "<", "<b>(", "\\", `<a b="`, "<p><b>(x)", "<p>(door slams)</p>", "<i>(door slams)</i>"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{value + "\nx >(id)", "x >(id) x\n" + value, value + " <b>(from; id)", value + " $(id)", value + " <p>(rm -rf tmp)</p>", value + " <i>(id)</i> x", value + " <p>(nc 192.0.2.1 4444)</p>", value + " <i>(door slams)</b>"} {
			if onlyTagParentheses(commands, []string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkTagParentheses(b *testing.B) {
	commands := remarkCommands(b)
	fill := func(part string) string { return strings.Repeat(part, tagTextMaxBytes/len(part)) }
	for name, value := range map[string]string{"remark": taggedRemark, "remarks": fill(taggedRemark), "short": fill("<b>(a)"), "names": fill("<b>(Aa)"), "pairs": fill("<b>(aa bb)</b>"), "open": fill("<b>("), "brackets": fill(">"), "spaces": fill(" "), "tags": fill("<b>"), "text": fill("Some words. ")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyTagParentheses(commands, []string{value})
			}
		})
	}
}
