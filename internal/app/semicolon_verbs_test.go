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

const wrongDate = "The date is wrong; update it."

func TestSentenceVerbs(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		wrongDate, "Too old; drop it", "Two are empty; delete them!", "Good idea; create it?", "Good idea; CREATE IT!!", "(if it is wrong; update it)", "(wrong; update it.) Thanks", "Wrong; update it. The rest is fine", "Wrong; update it.\n\nThanks", "Wrong; update it. 2 more follow",
		"<p>Wrong; update it</p>", "<p>Wrong; update it.</p>", "<li>This; select it</li>", "Wrong;\nupdate it\nThanks", "Too old;drop it", "Too old; drop it; create another one",
		"Wrong; update it on Monday", "Wrong; update it when you can", "Too long; alter it by 2 cm", "Wrong; update it and send it", "Too old; delete those in the list", "Wrong; rename it to Moss", "Too old; delete it quickly", "Fine; load that again", "Missing; insert these please",
		"The hall is too small; select another room.", "The key is lost; insert the spare one.", "Wrong; alter the hem", "Wrong; replace the lamp", "Old; update or drop it.", "Old; alter or delete the page", "New; create and edit the list", "Wrong; update and\nrename it", "Old; update or remove it", "Old; update or edit it", "Wrong; update\nit",
		"Wrong; select it; confirm", "(wrong; update it); thanks", "This one; select it", "This one; select it.", "This one; select that!?", "A+B is wrong; update+it.", "I am 100 % sure; update it.", "Wrong; create a list; update it",
	} {
		if !onlySentenceVerbs(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	filler := strings.Repeat(" a", statementMaxBytes/2-10)
	if !onlySentenceVerbs("a; update it."+filler) || onlySentenceVerbs("a; update it."+filler+strings.Repeat(" ", 20)) {
		t.Error("the size is not bounded")
	}
}

func TestStackedStatements(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"no semicolon": "update it", "no verb": "a; b",
		"object": "1; delete members", "table": "1; drop table members", "from": "1; delete from members", "brackets": "1; select (secret) from members", "square brackets": "1; delete [members]", "attached": "1;drop table members", "line break": "1;\ndrop table members", "vertical tab": "1;\x0bdrop table members",
		"alias": "1; delete a from members a", "pronoun alias": "1; delete it from members it", "pronoun alias, line break": "1; delete it\nfrom members it", "pronoun set": "1; update it set x=1 from members it", "pronoun output": "1; delete it output deleted.x", "pronoun where": "1; delete it where 1=1", "pronoun and list": "1; update it, members set x=1", "next statement": "1; delete it exec sp_who", "next drop": "1; delete it drop table members",
		"star": "1; delete it.* from members it", "spaced star": "1; delete it. * from members it", "column": "1; delete it.x from members it", "column behind signs": "1; delete it.!.x", "quoted column": "1; delete it. `x`", "comment": "1; delete it -- x\nfrom members it", "hash": "1; delete it #x\nfrom members it", "colon": "1; delete it: select", "quote": "1; delete it 'x'", "equals": "1; update it=1", "element": "1; delete it<b", "comma": "a; update it, please", "keyword with capitals": "1; delete it FROM members it",
		"table that begins with a pronoun": "1; delete items", "pronoun goes on": "1; delete it_x", "pronoun goes on with a letter": "1; delete itü", "pronoun goes on with a dollar": "1; delete it$x", "word goes on": "1; delete it on_x", "word goes on with a digit": "1; delete it a1", "digit": "1; delete it 1",
		"select from": "1; select it from members it", "select column": "1; select it.x from members it", "select spaced column": "1; select it. x from members it", "select list": "1; select it, x from members it", "select alias": "1; select it x from members it", "select operator": "1; select it ? x from members it", "select and": "1; select it and x from members it", "select in capitals": "1; SELECT it x FROM members it", "select element": "1; select it<b from members it", "select article": "1; select a secret from members",
		"create or replace": "1; create or replace view v as select 1", "create or alter": "1; create or alter view v as select 1", "pair with an object": "1; update or drop table members", "pair with an alias": "1; update or delete it from members it", "pair without an object": "1; update or drop", "pair with other verb": "1; update or truncate it", "or replace": "1; create or replace the view", "or alter": "1; create or alter the view", "pair with as": "1; update as drop it",
		"desc": "1; desc it", "truncate": "1; truncate the list", "truncate in capitals": "1; TRUNCATE the list", "create function": "a; update it. create function x returns string", "comment inside": "1; update/**/members set x=1", "comment elsewhere": "a; update it. /* x */", "encoded": "1%3b drop table members; update it", "encoded elsewhere": "a; update it. See %0a", "other encoding": "a; update it. See %u0041", "plus signs": "1;+drop+table+members", "no-break space": "1; update\u00a0it", "invalid UTF-8": "a; update it. See \xff",
	} {
		if onlySentenceVerbs(value) {
			t.Errorf("%s: confirmed %q", name, value)
		}
		if name == "no semicolon" || name == "no verb" || name == "no-break space" {
			continue
		}
		if onlySentenceVerbs(wrongDate+"\n"+value) || onlySentenceVerbs(value+"; update the list") {
			t.Errorf("%s: confirmed beside a sentence", name)
		}
	}
}

func TestWindowsUpdateClause(t *testing.T) {
	t.Parallel()
	_, patterns := bundledWindowsCommands(t)
	pattern := patterns[windowsCommandRule]
	for value, harmless := range map[string]bool{
		wrongDate: true, "Old; update the list before Friday!": true, "Old; Update or drop it.": true, "<p>Old;update it.</p>": true, "Old; update": true,
		"x; update /quiet": false, "x; update --install=x": false, "x; update.exe x": false, "x; update it; cmd /c x": false, "x; update it | cmd": false, "x; update it & cmd": false, "x; update $x": false, "x; update a.exe": false, "x; update (x)": false, "x; update \"it\"\ncmd /c x": false, "x| update it": false,
	} {
		if !pattern.MatchString(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if got := onlyWindowsSentences(pattern, []string{value}); got != harmless {
			t.Errorf("%q: confirmed=%v", value, got)
		}
	}
}

// stackedPattern returns the expression of the rule in the shipped rule set.
func stackedPattern(t testing.TB) *regexp.Regexp {
	t.Helper()
	raw, e := fs.ReadFile(crs.FS, "rules/@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf")
	if e != nil {
		t.Fatal(e)
	}
	before, _, found := strings.Cut(string(raw), `"id:942350,`)
	start := strings.LastIndex(before, `"@rx `)
	if !found || start < 0 {
		t.Fatal("rule 942350 not found")
	}
	return regexp.MustCompile("(?s)" + before[start+len(`"@rx `):strings.LastIndex(before, `"`)])
}

// FuzzSentenceVerbs: in a confirmed text, the shipped rule finds nothing but the
// verbs that were judged, and a statement beside it is never confirmed.
func FuzzSentenceVerbs(f *testing.F) {
	rule := stackedPattern(f)
	for _, seed := range []string{wrongDate, "a; update or drop it", "a; select another room", "1; delete it from members it", ";;drop it;\x0bupdate the list", "a; create function b returns c"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if onlySentenceVerbs(value) {
			rest := []byte(strings.ReplaceAll(value, "+", " "))
			for _, verb := range stackedVerb.FindAllSubmatchIndex(rest, -1) {
				copy(rest[verb[2]:verb[3]], "xxxxxxxx"[:verb[3]-verb[2]])
			}
			if found := rule.Find(rest); found != nil {
				t.Errorf("the rule also finds %q in %q", found, value)
			}
		}
		for _, attack := range []string{value + "; delete from members", value + "\n;drop table members", "1; delete members where 1=1;" + value} {
			if onlySentenceVerbs(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func TestSentenceVerbsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	field := "text=" + url.QueryEscape(wrongDate)
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes", field))
	if blocked || !slices.Equal(result.ProseWaived, []int{semicolonStatementRule, windowsCommandRule, stackedRule}) || !slices.Contains(result.RuleIDs, stackedRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for attack, more := range map[string]string{
		"second value": "&text=" + url.QueryEscape("1; drop table members"), "other field": "&b=" + url.QueryEscape("1; drop table members"), "same value": url.QueryEscape("; drop table members"), "name of a field": "&" + url.QueryEscape("1; drop table members") + "=1",
		"command": url.QueryEscape("\n;cat /etc/passwd"), "Windows command": url.QueryEscape("; powershell -enc aQBkAA=="), "SQL injection": url.QueryEscape("' union select a, b from c-- "),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	for name, change := range map[string]func(*managedSignatureOptions){
		"structured off": func(o *managedSignatureOptions) { o.ProseStructured = "off" }, "prose off": func(o *managedSignatureOptions) { o.ProseConfirmation = "off" },
	} {
		if result, blocked := structuredInspect(t, wrongDate, change); !blocked || slices.Contains(result.ProseWaived, stackedRule) {
			t.Errorf("%s: blocked=%v waived=%v", name, blocked, result.ProseWaived)
		}
	}
}

func BenchmarkSentenceVerbs(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, (statementMaxBytes-2)/len(part)) }
	for name, value := range map[string]string{"sentence": wrongDate, "pronouns": fill("; update it."), "articles": fill("; drop the a"), "blanks": "a;" + fill(" "), "semicolons": fill(";"), "text": fill("Some words. ")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlySentenceVerbs(value)
			}
		})
	}
}
