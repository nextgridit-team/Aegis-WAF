package app

import (
	"io/fs"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

// mathForms holds, per rule, one text with a formula that the rule matches.
var mathForms = map[int]string{
	shellExpressionRule: "Expand $(a+b)^2$ now.", braceRule: "Let $m_{i,j} = 0$.", phpVariableCallRule: "Sketch $f(x) = 3x - 2$ now.",
}

func TestMathNotation(t *testing.T) {
	t.Parallel()
	for rule, values := range map[int][]string{
		shellExpressionRule: {
			mathForms[shellExpressionRule], "$(x+1)^2 = 0$ and x = -1", "$(a+b)^n$", "$(a+b)^{10}$", "$(x-y)_{i}$", "$(a+b)(a-b) = a^2 - b^2$", "$(n-1)!$", "$(n + 1)^2 > n^2$", "$(3,4)$", "the point $(0, 1)$, then", "$$(a+b)$$", "$(a+b) = c$", "$(a+b) + c$", "$(a+b), c$", "$(-x+1)$", "$(2x+3y-1)$?", "$(x^2+1)$", "$(1.5+x)$", "$\\{1,2,3\\}$", "$\\{a, b\\}$ and $(a+b)$", "(see $(a+b)$)", "$(a+b)$: a sum", "$(a+b)-c$",
		},
		braceRule: {
			mathForms[braceRule], "$x_{1,2} = \\frac{-b \\pm \\sqrt{b^2 - 4ac}}{2a}$", "a_{i,j}", "a_{i, j} and b_{1,2,3}", "\\lambda_{1,2}", "\\sqrt{x_{1,2}}", "$b-a_{1,2}$", "$\\{1,2\\}$, $a_{1,2}$", "a_{10,20}.",
		},
		phpVariableCallRule: {
			mathForms[phpVariableCallRule], "$P(A|B) = \\frac{P(B|A)P(A)}{P(B)}$", "$$F(x) = \\int_0^x t^2 \\, dt$$", "$f(x)$", "$f(x)$, $g(x)$ and $h(x)$.", "$P(X > 0) = 1/2$", "$f(x)$\nis a function",
		},
	} {
		for _, value := range values {
			if !onlyMathNotation(rule, []string{value}) {
				t.Errorf("%d: not confirmed: %q", rule, value)
			}
		}
	}
	for rule, form := range mathForms {
		if !onlyMathNotation(rule, []string{"text", form}) || onlyMathNotation(rule, []string{"text"}) || onlyMathNotation(rule, nil) {
			t.Errorf("%d: wrong verdict on several values, on none, or without a formula", rule)
		}
		if half := form + strings.Repeat(" a", mathMaxBytes/5); !onlyMathNotation(rule, []string{half, half}) || onlyMathNotation(rule, []string{half, half, half}) {
			t.Errorf("%d: the size is not bounded over all values", rule)
		}
	}
}

func TestMathLookalikes(t *testing.T) {
	t.Parallel()
	for rule, values := range map[int]map[string]string{
		shellExpressionRule: {
			"command": "$(id)$", "letter": "$(w)^2$", "word": "$(ls+a)^2$", "word behind": "$(a+ls)^2$", "path": "$(a/b)^2$", "option": "$(a -b)^2$", "two words": "$(a b+c)^2$", "wildcard": "$(a*b)^2$", "assignment": "$(a=b)^2$", "pipe": "$(a+b|c)^2$", "semicolon": "$(a+b;c)^2$", "line break": "$(a+\nb)^2$", "nested": "$(a+$(b+c))^2$", "long power": "$(a^22+b)$", "long number": "$(1234567890+a)$",
			"command behind": "$(a+b) reboot", "command behind a tab": "$(a+b)\treboot", "command attached": "$(a+b)reboot", "path attached": "$(a+b)/bin/ls", "escape attached": "$(a+b)\\id", "quote attached": "$(a+b)'id'", "equals attached": "$(a+b)=id", "power is a word": "$(a+b)^id", "variable behind": "$(a+b)$x", "empty variable behind": "$(a+b)$! reboot", "quote behind": "$(a+b)$'id'", "minus sign and a command": "$(a+b) - reboot", "minus sign attached and a command": "$(a+b)- reboot", "nothing behind": "$(a+b)", "equals and a word": "$(a+b) =id", "second group is a command": "$(a+b)(id)", "line break behind": "$(a+b)\nreboot",
			"program R": "$(R + 1)^2$", "program w": "$(w + 1)^2$", "program X": "$(X, 1)$ $(X + 1)$", "command r": "$(r - 1)$",
			"set with a word": "$\\{IFS\\}$", "set of words": "$\\{a,ls\\}$", "variable": "${a,b}$", "arithmetic": "$[1+2]$", "process": "<(id)", "hidden by a quote": "$'(id)",
		},
		braceRule: {
			"words": "{cat,x}", "index of words": "x_{ls,a}", "index with an option": "x_{a,-l}", "empty item": "x_{a,}", "word in front": "ab_{a,b}", "digit in front": "a1_{a,b}", "path in front": "/a_{1,2}", "dot in front": ".a_{1,2}", "tilde in front": "~a_{1,2}", "escape in front": "\\a_{1,2}", "letter behind": "a_{1,2}b", "digit behind": "a_{1,2}3", "list behind": "a_{1,2}{c,d}", "bracket behind": "a_{1,2}(b)", "long number": "a_{1000,2}", "long number at the end": "a_{2,1000}", "number in front": "1a_{1,2}", "braces behind": "a_{1,2}{c}", "no letter": "_{1,2}", "power": "^{1,2}", "sequence": "a_{1..3}", "nested": "a_{1,{b,c}}", "variable with a value": "x_1=id;$x_{1,2}", "empty variables and a command": "$x_{1,2} reboot", "empty variables and an escape": "$x_{1,2}\\reboot", "empty variables and a prefix": "$x_{1,2} ! reboot", "set of words": "\\{ls,a\\}",
		},
		phpVariableCallRule: {
			"no end": "$f(x) = 2", "name behind the end": "$f(x) + $y", "brace behind": "$f(x).$ {'a'}", "variable behind": "$f(x).$\n$y", "comment behind": "$f(x).$ /**/{y}", "line comment behind": "$f(x).$ #\n{y}", "comment inside": "$f(x)//$\n;", "block comment inside": "$f(x)/*$ */;", "hash inside": "$f(x)#$\n;", "quote inside": "$f(x).'$ '", "double quote inside": "$f(x).\"$ \"", "backquote inside": "$f(x).`$ `", "semicolon inside": "$f(x);$ ", "line break inside": "$f(x)\n$ ", "text argument": "$f('id')$", "variable argument": "$f($x)$", "word": "$system(x)$", "index": "$_GET[0](x)$", "braces": "${'a'}(x)$", "space in front": "$f (x)$", "comment in front": "$f/**/(x)$", "end tag inside": "$f(x)?>$ ",
		},
	} {
		for name, value := range values {
			if onlyMathNotation(rule, []string{value}) {
				t.Errorf("%d: %s: confirmed %q", rule, name, value)
			}
			if onlyMathNotation(rule, []string{mathForms[rule], value}) || onlyMathNotation(rule, []string{value, mathForms[rule]}) || onlyMathNotation(rule, []string{mathForms[rule] + " " + value}) {
				t.Errorf("%d: %s: confirmed beside a formula", rule, name)
			}
		}
	}
	for rule, form := range mathForms {
		if onlyMathNotation(rule, []string{form + "\xff"}) || onlyMathNotation(rule, []string{form + "\x00"}) {
			t.Errorf("%d: confirmed with invalid UTF-8 or NUL", rule)
		}
	}
	if onlyMathNotation(splittingRule, []string{"$(a+b)^2$"}) {
		t.Error("confirmed for another rule")
	}
}

// mathRules returns the expressions of the three rules in the shipped rule set.
func mathRules(t testing.TB) map[int]*regexp.Regexp {
	t.Helper()
	rules := map[int]*regexp.Regexp{}
	for name, ids := range map[string]map[string]int{
		"932-APPLICATION-ATTACK-RCE": {"932130": shellExpressionRule, "932280": braceRule}, "933-APPLICATION-ATTACK-PHP": {"933180": phpVariableCallRule},
	} {
		raw, e := fs.ReadFile(crs.FS, "rules/@owasp_crs/REQUEST-"+name+".conf")
		if e != nil {
			t.Fatal(e)
		}
		for text, id := range ids {
			before, _, found := strings.Cut(string(raw), `"id:`+text+`,`)
			start := strings.LastIndex(before, `"@rx `)
			if !found || start < 0 {
				t.Fatalf("rule %s not found", text)
			}
			rules[id] = regexp.MustCompile("(?sm)" + before[start+len(`"@rx `):strings.LastIndex(before, `"`)])
		}
	}
	return rules
}

// FuzzMathNotation: whatever the shipped rules match is never confirmed when it
// stands beside a confirmed text, and a text that they do not match has nothing
// to confirm or stays without effect.
func FuzzMathNotation(f *testing.F) {
	rules := mathRules(f)
	for rule, form := range mathForms {
		if !rules[rule].MatchString(form) {
			f.Errorf("%d does not match %q", rule, form)
		}
		f.Add(form)
	}
	for _, seed := range []string{"$(a+b)", "$f(x)$ {", "x_{1,2}", "$\\{a,b\\}", "$$", "$(a+b)$!"} {
		f.Add(seed)
	}
	attacks := map[int][]string{
		shellExpressionRule: {"$(id)", "${x}", "<(id)", "$(a+b) reboot"}, braceRule: {"{ls,-l}", "x_{ls,a}"}, phpVariableCallRule: {"$g('id')", "$_GET[0](1)"},
	}
	f.Fuzz(func(t *testing.T, value string) {
		for rule, texts := range attacks {
			for _, attack := range texts {
				if onlyMathNotation(rule, []string{value + "\n" + attack}) || onlyMathNotation(rule, []string{attack + "\n" + value}) {
					t.Errorf("%d: confirmed %q beside %q", rule, attack, value)
				}
			}
		}
	})
}

func TestMathNotationPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	for rule, form := range mathForms {
		field := "text=" + url.QueryEscape(form)
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/lessons", field))
		if blocked || !slices.Equal(result.ProseWaived, []int{rule}) || !slices.Contains(result.RuleIDs, rule) {
			t.Errorf("%d: blocked=%v waived=%v ids=%v", rule, blocked, result.ProseWaived, result.RuleIDs)
		}
		for attack, more := range map[string]string{
			"second value": "&text=" + url.QueryEscape("$(id)"), "other field": "&b=" + url.QueryEscape("$(id)"), "same value": url.QueryEscape(" $(id)"), "name of a field": "&" + url.QueryEscape("$(id)") + "=1", "SQL injection": url.QueryEscape("' or 1=1-- "),
		} {
			if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/lessons", field+more)); !blocked {
				t.Errorf("%d: %s: passed: ids=%v waived=%v", rule, attack, result.RuleIDs, result.ProseWaived)
			}
		}
		if result, blocked := markupInspect(off, offRuntime, offOptions, proseRequest("POST", "/lessons", field)); !blocked || len(result.ProseWaived) > 0 {
			t.Errorf("%d: off: blocked=%v waived=%v", rule, blocked, result.ProseWaived)
		}
	}
}

func BenchmarkMathNotation(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, mathMaxBytes/len(part)) }
	for name, value := range map[string]string{"form": mathForms[shellExpressionRule], "sums": fill("$(a+b)^2$ "), "open": fill("$("), "index": fill("a_{1,2} "), "calls": fill("$f(x)$ "), "dollars": fill("$"), "text": fill("Some words. ")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				for rule := range mathForms {
					onlyMathNotation(rule, []string{value})
				}
			}
		})
	}
}
