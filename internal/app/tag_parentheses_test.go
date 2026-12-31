package app

import (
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
	commands := runtime.UnixCommands[unixCommandRule]
	if commands == nil {
		t.Fatal("no pattern for Unix commands")
	}
	return commands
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
	} {
		if !onlyTagParenthesesFiles(commands, nil, []string{value}) {
			t.Errorf("not confirmed: %.90q", value)
		}
	}
	if !onlyTagParenthesesFiles(commands, nil, []string{"text", taggedRemark}) || onlyTagParenthesesFiles(commands, nil, nil) || onlyTagParenthesesFiles(commands, nil, []string{"text (from 9)"}) {
		t.Error("wrong verdict on several values, on none, or without a remark")
	}
	if half := taggedRemark + strings.Repeat(" a", tagTextMaxBytes/5); !onlyTagParenthesesFiles(commands, nil, []string{half}) || onlyTagParenthesesFiles(commands, nil, []string{half, half, half}) {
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
	} {
		if onlyTagParenthesesFiles(commands, nil, []string{value}) {
			t.Errorf("%s: confirmed %.80q", name, value)
		}
		if onlyTagParenthesesFiles(commands, nil, []string{taggedRemark, value}) || onlyTagParenthesesFiles(commands, nil, []string{value, taggedRemark}) || onlyTagParenthesesFiles(commands, nil, []string{taggedRemark + "\n" + value}) {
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

func FuzzTagParentheses(f *testing.F) {
	commands := remarkCommands(f)
	for _, seed := range []string{taggedRemark, "<", "<b>(", "\\", `<a b="`, "<p><b>(x)"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{value + "\nx >(id)", "x >(id) x\n" + value, value + " <b>(from; id)", value + " $(id)"} {
			if onlyTagParenthesesFiles(commands, nil, []string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkTagParentheses(b *testing.B) {
	commands := remarkCommands(b)
	fill := func(part string) string { return strings.Repeat(part, tagTextMaxBytes/len(part)) }
	for name, value := range map[string]string{"remark": taggedRemark, "remarks": fill(taggedRemark), "short": fill("<b>(a)"), "names": fill("<b>(Aa)"), "open": fill("<b>("), "brackets": fill(">"), "spaces": fill(" "), "tags": fill("<b>"), "text": fill("Some words. ")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyTagParenthesesFiles(commands, nil, []string{value})
			}
		})
	}
}
