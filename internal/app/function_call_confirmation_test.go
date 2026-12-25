package app

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	expressionConcat  = "concat(name, ' <', email, '>')"
	expressionCompare = "length(message) > 20"
)

func TestFunctionCallExpressions(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"trim(message)", "lower(email)", expressionConcat, "upper(code)", "replace(phone, '-', '')",
		"left(order_id, 6)", expressionCompare, "length(message)>20", "20 < length(message)",
		"length(message) >= 3", "length(message) = 0", "length(message) != 0", "length(message) == 0", "length(message) <> 0",
		"trim(lower(email))", "concat(trim(name), ' <', lower(email), '>')", "substring(message, 1, 10)",
		"concat(first_name, ' ', last_name)", "replace(phone, '-', ' ')", "replace(code, ' ', '')",
		"ltrim(message)", "right(code, 4)", "coalesce(name, '')", "initcap(name)", "TRIM(message)", "Concat(name, 'x')",
		" concat(name, ' <', email, '>') ", "concat(name, 'A & B')", "trim(message)\t",
	} {
		if !onlyFunctionCallExpressions([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyFunctionCallExpressions([]string{"trim(message)", expressionConcat}) || onlyFunctionCallExpressions(nil) {
		t.Error("wrong verdict on several values or on none")
	}
	small := "trim('" + strings.Repeat("a", 500) + "')"
	eight := slices.Repeat([]string{small}, 8)
	if !onlyFunctionCallExpressions(eight) || onlyFunctionCallExpressions(append(eight, small)) {
		t.Error("the size is not bounded over all values")
	}
	if !isFunctionCallExpression("trim(" + strings.Repeat("trim(", expressionMaxDepth-1) + "x" + strings.Repeat(")", expressionMaxDepth)) {
		t.Error("a value at the nesting bound must be confirmed")
	}
}

func TestNoFunctionCallExpressions(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"nothing": "", "blank": " ", "word": "message", "words": "trim message", "number": "20", "text": "'x'",
		"unknown": "foo(message)", "unknown nested": "trim(foo(bar))", "unknown front": "myfunc(trim(message))",
		"sleep": "sleep(5)", "sleep nested": "trim(sleep(5))", "benchmark": "benchmark(1,2)", "load file": "load_file('/etc/passwd')",
		"pg sleep": "trim(pg_sleep(5))", "version": "trim(version())", "user": "trim(user())", "md5": "trim(md5(message))",
		"ascii": "ascii(message)", "extract": "extractvalue(1,concat(0x7e,version()))", "updatexml": "updatexml(1,concat(0x7e,version()),1)",
		"subquery": "trim((select password from members))", "subquery arg": "concat(name, (select secret from members))",
		"union": "trim(message) union select password from members", "union in text": "trim(' union select password from members ')",
		"quoted sql": "' or 1=1 --", "quoted sql double": `" or "1"="1`, "quote break": "trim(message)' or '1'='1",
		"quote in call": "trim(' or 1=1 --')", "comment": "trim(message) -- x", "comment tight": "trim(message)--x",
		"block comment": "trim(message)/*x*/", "comment beside": expressionConcat + " -- x", "hash": "trim(message) # x",
		"comment in call": "trim(/*x*/message)", "escape url": "trim(message) %27 or 1=1", "escape unicode": "trim(message) %u0027 or 1=1",
		"escape backslash": `trim(message) \' or 1=1`, "plus": "trim(message) + 1", "encoded space": "trim(message)%20", "encoded a": "trim(message) %41",
		"compare field": "trim(message) = password", "compare text": "trim(message) = 'admin'",
		"compare call": "length(message) > length(password)", "compare and": expressionCompare + " and 1=1",
		"tautology": "1=1", "tautology or": "1=1 or 2=2", "or": "trim(message) or 1=1", "and": "trim(message) and 1=1",
		"not": "not trim(message)", "compare field eq": "trim(message) == email", "compare field gt": "trim(message) > message",
		"bare field gt": "message > 20", "two comparisons": expressionCompare + " and trim(email) > 1", "chained compare": expressionCompare + " = 1",
		"compare two calls": "trim(message) > trim(email)", "two compare signs": expressionCompare + " > 1",
		"call after": "trim(message) concat(name, 'x')", "attack front": "1=1 trim(message)", "semicolon": "trim(message);",
		"two calls": "trim(message) trim(email)", "comma calls": "trim(message),trim(email)", "plus call": "trim(message) + sleep(5)",
		"or bit": "trim(message) || 1", "and bit": "trim(message) && 1",
		"arg plus": "trim(message + password)", "arg equals": "trim(message = password)", "arg minus": "trim(message - 1)",
		"arg times": "trim(message * 2)", "arg divide": "trim(message / 2)", "arg and": "trim(message && password)",
		"arg or": "trim(message || password)", "arg select": "trim(select)", "arg from": "trim(from)", "arg and keyword": "trim(and)",
		"arg null": "trim(null)", "arg true": "trim(true)",
		"no args": "trim()", "open": "trim(", "close": "trim)", "unclosed": "trim(message", "extra close": "trim(message))",
		"double bracket": "trim((message))", "empty arg": "trim(,)", "trailing comma": "trim(message,)", "leading comma": "trim(,message)",
		"double comma": "trim(message,,email)", "space before bracket": "trim (message)", "bracket after": "trim(message)(",
		"call after call": "trim(message)()", "space name": "TRIM (message)",
		"parens in text": "trim('a(b)')", "semicolon in text": "trim('a;b')", "equals in text": "trim('a=b')",
		"double quote in text": `trim('a"b')`, "backslash in text": `trim('a\b')`, "comment in text": "trim('a--b')",
		"block comment in text": "trim('a/*b')", "hash in text": "trim('a#b')", "percent in text": "trim('a%b')",
		"keyword in text": "trim('select')", "or in text": "trim('or')", "from in text": "trim('from')", "delete in text": "trim('delete')",
		"long text":       "trim('" + strings.Repeat("a", expressionMaxLiteralBytes+1) + "')",
		"newline in text": "trim('a\nb')", "nul in text": "trim('a\x00b')", "invalid utf8": "trim('a\xff')",
		"two texts": "trim('a' 'b')", "quote after": "trim('a')'b'", "doubled quote": "trim('a''b')",
		"newline": "trim(message)\n", "cr": "trim(message)\r", "vertical tab": "trim(message)\x0b", "nul": "trim(message)\x00",
		"del": "trim(message)\x7f", "non ascii name": "trim(méssage)", "too long": " " + strings.Repeat(" ", expressionMaxBytes),
	} {
		if onlyFunctionCallExpressions([]string{value}) || onlyFunctionCallExpressions([]string{"trim(message)", value}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
	}
	deep := "trim(" + strings.Repeat("trim(", expressionMaxDepth) + "x" + strings.Repeat(")", expressionMaxDepth+1)
	if isFunctionCallExpression(deep) {
		t.Error("confirmed a value nested past the bound")
	}
	args := "concat(" + strings.Repeat("a,", expressionMaxArgs) + "a)"
	if isFunctionCallExpression(args) {
		t.Error("confirmed a call with too many arguments")
	}
	calls := "concat(" + strings.Repeat("trim(trim(x)),", expressionMaxArgs) + "x)"
	if isFunctionCallExpression(calls) {
		t.Error("confirmed a value with too many calls")
	}
}

func TestFunctionCallExpressionsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for value, rules := range map[string][]int{
		"trim(message)":             {sqlDetectorRule, sqlFunctionRule},
		"lower(email)":              {sqlDetectorRule},
		expressionConcat:            {sqlDetectorRule, sqlFunctionRule},
		expressionCompare:           {sqlDetectorRule},
		"substring(message, 1, 10)": {sqlDetectorRule, sqlFunctionRule},
	} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/automations/test", "expr="+url.QueryEscape(value)))
		if blocked || !slices.Equal(result.ProseWaived, rules) || !slices.Contains(result.RuleIDs, rules[0]) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	field := "expr=" + url.QueryEscape(expressionConcat)
	for attack, more := range map[string]string{
		"second value": "&expr=" + url.QueryEscape("trim(message) and 1=1"), "other field": "&b=" + url.QueryEscape("1' or 1=1 --"),
		"same value": url.QueryEscape(" or 1=1"), "name of a field": "&" + url.QueryEscape("trim(message)") + "=1",
		"command": url.QueryEscape(";cat /etc/passwd"),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/automations/test", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	jsonRequest := decodeRequest("POST", "/api/automations/14/test", "application/json",
		`{"input":{"name":"Sam"},"steps":["trim(message)","lower(email)","concat(name, ' <', email, '>')"]}`, nil)
	if result, blocked := markupInspect(a, runtime, options, jsonRequest); blocked || !slices.Equal(result.ProseWaived, []int{sqlDetectorRule, sqlFunctionRule}) {
		t.Errorf("json: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/automations/test", field)); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

// FuzzFunctionCallExpressions: a confirmed value holds no character that could
// end a string, compare, comment or run a statement, and an attack beside it is
// never confirmed with it.
func FuzzFunctionCallExpressions(f *testing.F) {
	for _, seed := range []string{"trim(message)", expressionConcat, expressionCompare, "trim(lower(email))", "trim('a')", "trim(", "foo(bar)", "1=1"} {
		f.Add(seed)
	}
	unsafe := regexp.MustCompile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f\"`;\\\\#%]")
	f.Fuzz(func(t *testing.T, value string) {
		if isFunctionCallExpression(value) {
			if len(value) > expressionMaxBytes || unsafe.MatchString(value) || strings.Contains(value, "--") ||
				strings.Contains(value, "/*") || strings.Contains(value, "*/") || strings.Count(value, "'")%2 != 0 {
				t.Errorf("confirmed %q with a forbidden character", value)
			}
			trimmed := strings.Trim(value, " \t")
			name := strings.ToLower(expressionName.FindString(trimmed))
			if name == "" || !expressionFunctions[name] {
				t.Errorf("confirmed %q without an ordinary text function", value)
			}
			for _, word := range []string{"select", "union", "insert", "update", "delete", "drop", "alter", "create", "truncate", "grant"} {
				if regexp.MustCompile(`(?i)(?:^|[^a-z_])` + word + `[^a-z_]`).MatchString(value) {
					t.Errorf("confirmed %q with %q", value, word)
				}
			}
		}
		for _, attack := range []string{
			value + " or 1=1", value + "' or '1'='1", value + " -- x", value + " (select 1)", value + "; drop table t",
			"1 and " + value, "sleep(5) + " + value, value + " union select password from members",
		} {
			if isFunctionCallExpression(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkFunctionCallExpressions(b *testing.B) {
	nested := strings.Repeat("trim(", expressionMaxDepth-1) + "x" + strings.Repeat(")", expressionMaxDepth-1)
	literal := "concat(name, '" + strings.Repeat("a", expressionMaxLiteralBytes-2) + "')"
	blanks := "trim(" + strings.Repeat(" ", expressionMaxBytes-16) + "message)"
	for name, value := range map[string]string{
		"trim": "trim(message)", "concat": expressionConcat, "compare": expressionCompare,
		"nested": nested, "literal": literal, "blanks": blanks, "reject words": strings.Repeat("word ", expressionMaxBytes/5),
		"reject quotes": strings.Repeat("'", expressionMaxBytes), "reject nested": strings.Repeat("trim(", expressionMaxBytes/5),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyFunctionCallExpressions([]string{value})
			}
		})
	}
}
