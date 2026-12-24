package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const newUser = "The new user (Kim) cannot sign in."

// functionWordsFiles returns the rule set that is shipped, and checks that the
// patterns of the three rules are found in it.
func functionWordsFiles(tb testing.TB) signatureFS {
	tb.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		tb.Fatal(e)
	}
	for id, text := range map[int]string{databaseNameRule: "schema (a)", sqlFunctionRule: "quote (a)", informationRule: "user (a)"} {
		if pattern := sqlRulePattern(set.Files, id); pattern == nil || !pattern.MatchString(text) || pattern.MatchString("hello") {
			tb.Fatalf("the pattern of %d was not found in the rule set", id)
		}
	}
	return set.Files
}

func TestFunctionWords(t *testing.T) {
	t.Parallel()
	files := functionWordsFiles(t)
	for value, rest := range map[string]string{
		newUser: "The new user   cannot sign in.", "Our database (PostgreSQL) is slow": "Our database   is slow", "our\nquote\t(2)": "our\nquote\t ", "<b>Our</b> <i>our user (Kim)</i>": "<b>Our</b> <i>our user  </i>", "OUR QUOTE (FREE)": "OUR QUOTE  ", "(our quote (free)": "(our quote  ", "one,our quote (free)": "one,our quote  ", "At least (2) people": "At least   people",
		"Quote (valid for 30 days)": "Quote  ", "quote(see above)": "quote ", "Hex (6 digits)": "Hex  ", "interval (every six minutes)": "interval  ", "1.quote (last week)": "1.quote  ", "or quote (last week.)": "or quote  ", "or quote (10 % off, last week!)": "or quote  ", "or quote (für Kim – last week)": "or quote  ",
		"our user (Kim) and our quote (free)": "our user   and our quote  ", "our user (Kim)(password)": "our user  (password)", strings.Repeat("w", wordInFrontBytes+9) + " quote (free)": strings.Repeat("w", wordInFrontBytes+9) + " quote  ",
		"our polygon (blue)": "our polygon  ", "our xyz (free)": "our xyz  ",
	} {
		if got := functionPatterns(files).withoutRemarks(value); got != rest {
			t.Errorf("%q became %q", value, got)
		}
	}
}

func TestFunctionCalls(t *testing.T) {
	t.Parallel()
	files := functionWordsFiles(t)
	for name, value := range map[string]string{
		"call": "quote (password)", "call without a space": "hex(password)", "number": "quote (1)", "empty": "our user ()", "list": "quote (a, b)", "operator in front": "1 or quote (password)", "operator in capitals": "1 OR quote (password)", "operator behind a line": "1 or\r\nquote (password)", "operator behind blanks": "1 or" + strings.Repeat(" ", 2*wordInFrontBytes) + "quote (password)", "operator of one database": "1 concat quote (password)", "apply": "x cross apply quote (password)", "sign in front": "1 + quote (password)", "comma in front": "1, quote (password)",
		"word with a number": "1or quote (password)", "word with a dot": "1.or quote (password)", "word with an underscore": "x_or quote (password)", "word with an at sign": "@or quote (password)", "word with another letter": "ör quote (password)", "tabulator, vertical": "our\x0bquote (password)", "no-break space": "our\u00a0quote (password)",
		"definition behind blanks": "create table" + strings.Repeat(" ", 2*wordInFrontBytes) + "quote (last week)", "long name": strings.Repeat("a", 50) + " (password)", "name with an underscore": "sys_database (last week)",
		"trim both": "trim (both password)", "trim leading": "trim (leading password)", "trim": "trim (both from password)", "distinct": "group_concat (distinct password)", "order": "group_concat (password order by password)", "keyword behind": "json_object (password format)", "keyword in capitals": "group_concat (DISTINCT password)", "interval": "date_add (now, interval 5 days)", "interval in capitals": "date_add (INTERVAL five days)", "pair with a comma": "quote (last, week)", "pair with a dot": "quote (last. week)", "pair with an operator": "quote (last / week)", "pair with another letter": "quote (last wéek)", "pair with another letter first": "quote (lást week)", "pair with a letter": "quote (a b)", "long number": "quote (12345678901 days)",
		"geometry": "polygon (blue one)", "geometry in capitals": "LINESTRING (blue one)", "function of a user": "sys_eval (blue one)",
		"new object": "new xmltype (password)", "new object of a user": "new sys_eval (password)",
		"table": "create table quote (last week)", "definition": "x as quote (last week)", "nested": "our quote ((password))", "nested call": "our quote (hex(password))", "single quote": "our quote ('a')", "double quote": "our quote (\"a\")", "equals": "our quote (a=b)", "star": "our quote (a*b)", "plus": "our quote (a+b)", "semicolon": "our quote (a;b)", "typographic quote": "our quote (a’b)", "letter that looks like a quote": "our quote (aʼb)", "line break in a remark": "our quote (last\nweek)", "long remark": "our quote (" + strings.Repeat("a", 301) + ")", "open": "our quote (last week",
	} {
		if got := functionPatterns(files).withoutRemarks(value); got != value {
			t.Errorf("%s: %q became %q", name, value, got)
		}
	}
}

func TestOnlyFunctionWords(t *testing.T) {
	t.Parallel()
	files := functionWordsFiles(t)
	for name, value := range map[string]string{
		"nothing": "", "no remark": "The new user cannot sign in.", "call behind a text": newUser + " user ()", "call in front of a text": "quote (password) " + newUser + " schema()",
		"encoded": newUser + " %61", "encoded, other form": newUser + " %u0061", "comment": newUser + " /* x", "comment to the end of the line": newUser + " -- x", "two dashes": newUser + " –- x", "zero byte": newUser + "\x00", "vertical tabulator": newUser + "\x0b", "delete": newUser + "\x7f", "invalid UTF-8": newUser + "\xff", "size": newUser + strings.Repeat(" ", functionWordsBytes),
	} {
		for _, id := range []int{sqlDetectorRule, sqlFunctionRule, databaseNameRule, informationRule} {
			if name == "call behind a text" && id == sqlDetectorRule || name == "call in front of a text" && (id == sqlDetectorRule || id == informationRule) {
				continue
			}
			if name == "call behind a text" && id == databaseNameRule || name == "call behind a text" && id == sqlFunctionRule {
				value = newUser + " database ()"
			}
			if onlyFunctionWords(files, id)(value) {
				t.Errorf("%s: %d confirmed %q", name, id, value)
			}
		}
	}
	for id, value := range map[int]string{
		sqlDetectorRule: "1' or '1'='1 " + newUser, sqlFunctionRule: newUser + " hex+(password)", databaseNameRule: newUser + " from pg_catalog", informationRule: newUser + " us#er (a)",
	} {
		if onlyFunctionWords(files, id)(value) || !onlyFunctionWords(files, id)(newUser) {
			t.Errorf("%d: wrong verdict on %q or on the text alone", id, value)
		}
	}
	if onlyFunctionWords(files, sqlDetectorRule)("1+union+select+1 our user (Kim)") || onlyFunctionWords(files, sqlDetectorRule)("(12+3)*2 and 1=1 our database (main server)") {
		t.Error("plus signs, or their decoding, hide a condition from libinjection")
	}
	if onlyFunctionWords(files, sqlFunctionRule)(newUser+" x#database (password)") || onlyFunctionWords(files, informationRule)(newUser+" user+(password)") {
		t.Error("a comment sign or a plus sign hides a call")
	}
	if onlyFunctionWords(signatureFS{}, sqlFunctionRule)("our user (Kim)") {
		t.Error("confirmed without the pattern of the rule")
	}
	if many := strings.Repeat("our user (a) ", functionRemarkCount); !onlyFunctionWords(files, informationRule)(many) || onlyFunctionWords(files, informationRule)(many+"our user (a)") {
		t.Error("the number of remarks is not bounded")
	}
	if functionWordRule(942360) || sqlRulePattern(signatureFS{sqlRuleFile: []byte("SecRule ARGS \"@rx (\" \\\n    \"id:942151,\\")}, sqlFunctionRule) != nil {
		t.Error("accepted another rule or a pattern that does not compile")
	}
}

func TestFunctionWordsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for value, rules := range map[string][]int{
		newUser: {informationRule}, "Our database (PostgreSQL) is slow": {databaseNameRule, sqlFunctionRule, informationRule}, "At least (2) people": {sqlDetectorRule, sqlFunctionRule},
	} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/tickets", "text="+url.QueryEscape(value)))
		if blocked || !slices.Equal(result.ProseWaived, rules) || !slices.Contains(result.RuleIDs, rules[0]) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	field := "text=" + url.QueryEscape(newUser)
	for attack, more := range map[string]string{
		"second value": "&text=" + url.QueryEscape("1 or user ()"), "other field": "&b=" + url.QueryEscape("1 or user ()"), "same value": url.QueryEscape(" 1 or user ()"), "name of a field": "&" + url.QueryEscape("our user (Kim)") + "=1", "command": url.QueryEscape(";cat /etc/passwd"),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/tickets", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	for name, change := range map[string]func(*managedSignatureOptions){
		"prose confirmation": func(o *managedSignatureOptions) { o.ProseConfirmation = "off" }, "structured text": func(o *managedSignatureOptions) { o.ProseStructured = "off" },
	} {
		_, off, offOptions := proseRuntime(t, "block", change)
		if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/tickets", field)); !blocked || len(result.ProseWaived) > 0 {
			t.Errorf("%s off: blocked=%v waived=%v", name, blocked, result.ProseWaived)
		}
	}
}

// FuzzFunctionWords: a value that is confirmed for a rule leaves nothing for the
// rule, and a call behind it is never confirmed.
func FuzzFunctionWords(f *testing.F) {
	files := functionWordsFiles(f)
	for _, seed := range []string{newUser, "Quote (valid for 30 days)", "1 or quote (password)", "user (a b)(c)", "polygon (a b)", "((", "a user (é b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		rest := functionPatterns(files).withoutRemarks(value)
		if len(rest) > len(value) || strings.Count(rest, "(") != strings.Count(value, "(")-(strings.Count(value, ")")-strings.Count(rest, ")")) {
			t.Errorf("%q became %q", value, rest)
		}
		for _, id := range []int{sqlFunctionRule, databaseNameRule, informationRule} {
			check := onlyFunctionWords(files, id)
			if check(value) && sqlRulePattern(files, id).MatchString(rest) {
				t.Errorf("%d: confirmed %q", id, value)
			}
			for _, attack := range []string{value + " or database (x)", "1 or database(x) " + value} {
				if id != informationRule && check(attack) {
					t.Errorf("%d: confirmed %q", id, attack)
				}
			}
		}
	})
}

func BenchmarkFunctionWords(b *testing.B) {
	files := functionWordsFiles(b)
	fill := func(part string) string { return strings.Repeat(part, functionWordsBytes/len(part)) }
	for name, value := range map[string]string{"sentence": newUser, "remarks": fill("our user (a) "), "pairs": fill("user (a bc) "), "unknown names": fill("abc (ab bc) "), "letters": fill("a"), "blanks": fill("our user  ")[:1000] + strings.Repeat(" ", 3000), "brackets": fill("a("), "select": fill("select ") + "x"} {
		for _, id := range []int{sqlFunctionRule, informationRule} {
			check := onlyFunctionWords(files, id)
			b.Run(name+map[int]string{sqlFunctionRule: "/names", informationRule: "/user"}[id], func(b *testing.B) {
				for b.Loop() {
					check(value)
				}
			})
		}
	}
}
