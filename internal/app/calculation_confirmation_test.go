package app

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const calculationPlot = "f(x) = 2*sin(x) + exp(-x^2/2)"

func TestCalculations(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		calculationPlot, "(12.5+7.5)*3/2", "(1+2)*3", " ( 80 - 20 ) / 2 ", "-(3+4)", "sqrt(16)", "SQRT(16)", "Sin(0.5)", "round(17/3, 2)", "max(1, 2, 3)", "log10(200/2)", "atan2(1, 2)", "power(2, 1/2)",
		"sin(30°) = 0.5", "cos(60° ) + sin(30°) = 1", "0.5 = sin(30°)", "sin(30°+x)", "2x + 1", "2.5x", "(a+b)^2", "tan(x)/x", "(4/3)*pi*r^3", "2*PI", "2π*(r+1)", "π*r", "g(t)=sqrt(t)", "h(x) = 1", "F(x) = x^3/3", "1-+2", "abs(-17.5)", "2X*(1+2)", "cos(60° ) = 1/2",
	} {
		if !onlyCalculations([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyCalculations([]string{"1+2", calculationPlot}) || onlyCalculations(nil) {
		t.Error("wrong verdict on several values or on none")
	}
	half := "1" + strings.Repeat("+1", calculationMaxBytes/4-1)
	if !onlyCalculations([]string{half, half}) || onlyCalculations([]string{half, half, half}) {
		t.Error("the size is not bounded over all values")
	}
}

func TestNoCalculations(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"nothing": "", "blank": " ", "word": "price", "words": "a b", "sentence": "one, two",
		"always true": "(1)=(1)", "always true, function": "abs(1)=1", "always true, angle elsewhere": "30° = 30°", "always true, other function": "abs(1°)=1", "always true, longer name": "asin(1°)=1", "angle in front": "sin(30°x)=1", "two comparisons": "sin(30°)=1=1", "comparison behind a definition": "f(x) = 1 = 1", "angle and definition": "f(x) = sin(30°) = 1", "less": "(1)<(2)", "more": "(2)>(1)", "or": "1 or 1", "sign for or": "1||1", "and": "1&&1", "not": "!1", "bits": "~1",
		"definition of a word": "count(x) = 1", "definition of another letter": "s(x) = 1", "definition with a number": "f(1) = 1", "definition with a word": "f(id) = 1", "definition behind a value": "1 f(x) = 1", "call of a letter": "f(x)", "call behind a definition": "f(x) = g(x)",
		"column": "abs(id)", "column with a table": "abs(a.b)", "column with a number": "abs(x1)", "underscore": "abs(_)", "server function": "abs(sleep(5))", "server variable": "abs(@@version)", "random": "rand()", "version": "round(version(),2)", "user": "user()", "count": "count(*)", "function with a number in front": "2sin(1)", "function without a bracket": "sin 1", "word pi in a call": "pi(1)",
		"hexadecimal": "0x41", "hexadecimal, letters": "0xab", "exponent": "1e5", "long number": "1234567890x", "two dots": "1.2.3", "subquery": "abs((select 1))", "quote": "abs('1')", "double quote": "abs(\"1\")", "comment": "1--1", "comment sign": "1#1", "block comment": "1/**/+1", "semicolon": "1;1", "line break": "1\n+1", "comparison in an angle": "sin(1=30°)", "definition with a longer name": "of(x) = 1", "function of a query": "count(1)", "semicolon in a function": "max(1;2)", "percent sign": "10%", "percent": "10%5", "escape": "1%2b1", "backslash": "1\\1", "comma": "1,2", "comma in a bracket": "(1,2)", "open bracket": "(1+2", "closed bracket": "1+2)", "missing number": "1+", "two powers": "2**3", "two numbers": "1 2", "degree sign alone": "°", "degree behind a letter": "sin(x°)", "other letter": "abs(ö)", "code": "{{(1+2)}}", "variable of a shell": "$((1+2))",
	} {
		if onlyCalculations([]string{value}) || onlyCalculations([]string{"(1+2)*3", value}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
		if name == "nothing" || name == "blank" || strings.HasPrefix(name, "definition") || name == "word pi in a call" {
			continue
		}
		if onlyCalculations([]string{"(1+2)*(" + value + ")"}) {
			t.Errorf("%s: confirmed inside a calculation", name)
		}
	}
}

func TestCalculationsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for value, rules := range map[string][]int{
		"(12.5+7.5)*3/2": {sqlDetectorRule}, "sin(30°) = 0.5": {sqlDetectorRule, sqlFunctionRule}, calculationPlot: {phpFunctionRule, sqlFunctionRule},
	} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/calculator", "expr="+url.QueryEscape(value)))
		if blocked || !slices.Equal(result.ProseWaived, rules) || !slices.Contains(result.RuleIDs, rules[0]) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	field := "expr=" + url.QueryEscape(calculationPlot)
	for attack, more := range map[string]string{
		"second value": "&expr=" + url.QueryEscape("1 or 1=1"), "other field": "&b=" + url.QueryEscape("1 or 1=1"), "same value": url.QueryEscape(" or 1=1"), "name of a field": "&" + url.QueryEscape("1' or 1=1-- ") + "=1", "command": url.QueryEscape(";cat /etc/passwd"),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/calculator", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/calculator", field)); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

// FuzzCalculations: every name in a confirmed value is a single letter, pi or a
// listed function, and nothing beside a calculation is confirmed with it.
func FuzzCalculations(f *testing.F) {
	names := regexp.MustCompile(`[A-Za-z][0-9A-Za-z]*`)
	for _, seed := range []string{calculationPlot, "sin(30°) = 0.5", "2.5x", "max(1,2)", "f(x)=", "0x", "((", "π"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if onlyCalculations([]string{value}) {
			for _, name := range names.FindAllString(value, -1) {
				if len(name) > 1 && !strings.EqualFold(name, "pi") && !calculationFunctions[strings.ToLower(name)] {
					t.Errorf("confirmed %q with %q", value, name)
				}
			}
			if strings.ContainsAny(value, "'\"`;#@$&|<>!~\\%\r\n") || strings.Contains(value, "--") || strings.Contains(value, "/*") {
				t.Errorf("confirmed %q", value)
			}
		}
		for _, attack := range []string{value + " or 1=1", value + "=(1)=(1)", "sleep(5)+" + value, value + "-(select 1)", value + "+user()"} {
			if onlyCalculations([]string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkCalculations(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, calculationMaxBytes/len(part)) }
	for name, value := range map[string]string{"plot": calculationPlot, "sums": fill("1+")[1:], "names": fill("x*"), "word": fill("a"), "digits": fill("1"), "brackets": fill("("), "functions": fill("sin(")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyCalculations([]string{value})
			}
		})
	}
}
