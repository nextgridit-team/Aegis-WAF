package app

import (
	"io/fs"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

const taskSteps = "Moving day (draft):\n\n1) Create a new account\n2) Select your preferred date, then \"Next\""

func TestTaskVerbs(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"- Create an account", "- [ ] delete old banner", "* Insert the battery", "• Rename the file", "3) Drop the second venue; keep one", "✅ Update your profile!", "\"Load the page\"", "+ Update the prices", "\r\n\r\ndelete the draft", "- CREATE A NEW LIST",
		"- Create and edit videos", "- Select and train new colleagues", "- Select a size", "- Select a size.", "- Select a size\n- Pay", "- Select a size\n* Pay", "- Select a date and confirm", "- Select a date or call", "- Select the best photo for us", "- Update the shop's page", "- Create a list (short)",
		"- Create new photos", "- Create an old style poster", "Please\nselect options\n- Update the list",
		"Selection\nDescription: 3 updates\n- Update the list", "Union Station\n- Update the list", "- Update the list 100 % and 5 %",
	} {
		if !onlyTaskVerbs(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	filler := strings.Repeat(" a", statementMaxBytes/2-10)
	if !onlyTaskVerbs("- Update the list"+filler) || onlyTaskVerbs("- Update the list"+filler+"    ") {
		t.Error("the size is not bounded")
	}
}

func TestStatementVerbs(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"no verb": "- a new list", "verb behind a word": "please update the list", "verb alone": "- update",
		"no object word": "1 delete members", "one word": "- create a", "object word is part": "- update the2 list", "comment between": "1 update the/**/list", "vertical tab": "1 update the\x0blist", "no-break space": "1 update the\u00a0list",
		"alias of delete": "1 delete a from members a", "alias of update": "1 update a set x=1 from members a", "table hint": "1 update a with (tablock) set x=1", "values": "1 insert new values (1)", "output": "1 delete the output deleted.x from members the", "next statement": "1 delete old exec sp_who", "label": "1 delete old files: select 1", "label behind a space": "1 delete old files : select 1", "capital keyword": "1 DELETE A FROM members a",
		"word goes on with a digit": "1 update the list2", "word goes on with a letter": "1 update the listü", "word goes on with an underscore": "1 update the list_x", "word goes on with a mark": "1 update the list\u0301", "word goes on with a dollar": "1 update the list$", "word goes on with a hash": "1 update the list#", "word goes on with an at sign": "1 update the list@",
		"select from": "1 select a from members a", "select alias": "1 select a secret from members", "select alias, new line": "1 select a secret\nfrom members", "select alias into": "1 select a secret INTO x", "select columns": "1 select a secret, b from members", "select comment": "1 select a secret -- x\nfrom members", "select block comment": "1 select a secret/**/from members", "select hash": "1 select a secret #\nfrom members", "select quote": "1 select a secret 'x'", "select parenthesis": "1 select a b(1)", "select word goes on": "1 select a secret from2", "select operator": "1 select a div b",
		"capital select": "1 SELECT a secret FROM members", "select number behind": "1 select a secret b2", "vertical tab behind the verb": "1 update\x0bthe list", "plus signs": "1+delete+members", "jump": "1 delete old goto x", "capital function": "- update the list LOAD_FILE", "capital code": "- update the list%0A1",
		"alter": "- alter the hem", "truncate": "- truncate the list", "desc": "1 desc the list", "union": "1 union all", "union select": "1 union\nselect a", "json prefix": "json.1 delete members",
		"load_file": "- update the list load_file", "group_concat": "- update the list group_concat", "regexp": "- update the list ' regexp x", "char": "- update the list, create char", "end": "- update the list end );", "as from": "- update the list x as y from", "encoded": "- update the list%0a1", "encoded, other form": "- update the list%u0031", "invalid UTF-8": "- update the list\xff",
	} {
		if onlyTaskVerbs(value) {
			t.Errorf("%s: confirmed %q", name, value)
		}
		if name == "no verb" || name == "verb behind a word" || name == "verb alone" {
			continue
		}
		if onlyTaskVerbs("- Update the list\n"+value) || onlyTaskVerbs(value+"\n- Update the list") {
			t.Errorf("%s: confirmed beside a task", name)
		}
	}
	if !onlyTaskVerbs("- a new list\n- Update the list") {
		t.Error("a line without a verb is refused")
	}
}

// statementPattern returns the expression of the rule in the shipped rule set.
func statementPattern(t testing.TB) *regexp.Regexp {
	t.Helper()
	raw, e := fs.ReadFile(crs.FS, "rules/@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf")
	if e != nil {
		t.Fatal(e)
	}
	before, _, found := strings.Cut(string(raw), `"id:942360,`)
	start := strings.LastIndex(before, `"@rx `)
	if !found || start < 0 {
		t.Fatal("rule 942360 not found")
	}
	pattern := before[start+len(`"@rx `) : strings.LastIndex(before, `"`)]
	return regexp.MustCompile("(?s)" + strings.ReplaceAll(pattern, `\"`, `"`))
}

// FuzzTaskVerbs: in a confirmed text, the shipped rule finds nothing but the
// verbs that were judged, and a statement beside it is never confirmed.
func FuzzTaskVerbs(f *testing.F) {
	rule := statementPattern(f)
	for _, seed := range []string{taskSteps, "- Update the list", "1 delete a from members a", "\n\x0b1 select a b\n- c", "- update the list\n\"x as y from", "json.1 create a list"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if onlyTaskVerbs(value) {
			rest := []byte(strings.ReplaceAll(value, "+", " "))
			for _, verb := range statementVerb.FindAllSubmatchIndex(rest, -1) {
				at, end := statementVerbSpan(verb)
				for i := at; i < end; i++ {
					rest[i] = 'x'
				}
			}
			if found := rule.Find(rest); found != nil {
				t.Errorf("the rule also finds %q in %q", found, value)
			}
		}
		for _, attack := range []string{value + "\n1 delete from members", value + "\n; drop table members", "1 update members set a=1\n" + value} {
			if onlyTaskVerbs(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func TestTaskVerbsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	field := "text=" + url.QueryEscape(taskSteps)
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes", field))
	if blocked || !slices.Equal(result.ProseWaived, []int{statementLineRule}) || !slices.Contains(result.RuleIDs, statementLineRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for attack, more := range map[string]string{
		"second value": "&text=" + url.QueryEscape("1 delete from members where 1=1"), "other field": "&b=" + url.QueryEscape("1 delete from members where 1=1"), "same value": url.QueryEscape("\n1 delete from members where 1=1"), "name of a field": "&" + url.QueryEscape("1 delete from members") + "=1",
		"command": url.QueryEscape("\n;cat /etc/passwd"), "SQL injection": url.QueryEscape("' union select a, b from c-- "),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/notes", field+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	if result, blocked := structuredInspect(t, taskSteps, func(o *managedSignatureOptions) { o.ProseStructured = "off" }); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func BenchmarkTaskVerbs(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, statementMaxBytes/len(part)) }
	for name, value := range map[string]string{"steps": taskSteps, "tasks": fill("- Update the list\n"), "signs": fill("-"), "lines": fill("\n"), "words": fill("as "), "text": fill("Some words. ")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyTaskVerbs(value)
			}
		})
	}
}

// onlyTaskVerbs reports whether a value has verbs that the rule matches, and
// none of them can begin an SQL statement.
func onlyTaskVerbs(value string) bool {
	if len(value) > statementMaxBytes || !utf8.ValidString(value) {
		return false
	}
	value = strings.ReplaceAll(value, "+", " ") // as the rule does
	if statementOther.MatchString(value) {
		return false
	}
	verbs := statementVerb.FindAllStringSubmatchIndex(value, -1)
	for _, verb := range verbs {
		if midlinePlacement(value, verb[0]) {
			at, _ := statementVerbSpan(verb)
			if !midlineCompleteStatement(value[at:]) {
				continue // ordinary prose behind a word and a number
			}
			return false
		}
		at, _ := statementVerbSpan(verb)
		text := value[at:]
		if lineStartSignWord(text) {
			if completeStatement(text) {
				return false
			}
			continue
		}
		if verb[2] >= 0 {
			return false
		}
		if isLevelOneStatementText(text) {
			if completeStatement(text) {
				return false
			}
			continue
		}
		if !isTask(text) {
			return false
		}
	}
	return len(verbs) > 0
}
