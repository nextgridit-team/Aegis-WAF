package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// numberPrefixes place a statement behind a plain number in every way rule
// 942360 reads (issue #518).
var numberPrefixes = []struct {
	name, prefix string
}{
	{"one line", "1 "},
	{"next line", "1\n"},
	{"crlf line", "1\r\n"},
	{"empty line", "1\n\n"},
	{"number step", "1. "},
	{"minus five", "- 5 "},
	{"list of numbers", "1, 2, 3 "},
	{"numbered lines", "1\n2\n3 "},
}

// numberStatements are statements behind a plain number. The first eight begin
// with a verb that 942360 itself matches; the rest cover the verbs that the
// other SQLi rules of the family read. For the verbs no rule matches on plain
// words alone, a second statement follows behind a semicolon.
var numberStatements = map[string]struct {
	value  string
	direct bool // 942360 matches it on the plain words alone
}{
	"drop":     {"drop table members", true},
	"create":   {"create table members", true},
	"alter":    {"alter table members", true},
	"truncate": {"truncate table members", true},
	"delete":   {"delete from members", true},
	"update":   {"update members set admin=1", true},
	"insert":   {"insert members values 1", true},
	"select":   {"select secret from members", true},
	"exec":     {"exec master..xp_cmdshell", false},
	"merge":    {"merge members using (select 1) on a=b", false},
	"grant":    {"grant all on members to public; drop table members", false},
	"backup":   {"backup database members to disk; drop table members", false},
	"use":      {"use master; drop table members", false},
	"shutdown": {"shutdown; drop table members", false},
}

// inspectNumberValue builds one request that carries value as a form, JSON or
// query value and returns the engine's verdict.
func inspectNumberValue(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, kind, value string) (managedSignatureResult, bool) {
	ip := netip.MustParseAddr("203.0.113.4")
	var r = proseRequest("POST", "/notes", "note="+url.QueryEscape(value))
	switch kind {
	case "query":
		r = proseRequest("GET", "/s?note="+url.QueryEscape(value), "")
	case "json":
		body, e := json.Marshal(map[string]string{"note": value})
		if e != nil {
			panic(e)
		}
		r = httptest.NewRequestWithContext(context.Background(), "POST", "http://app.test/api/tasks", strings.NewReader(string(body)))
		r.Header.Set("User-Agent", "browser")
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", "application/json")
	}
	result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
	_ = r.Body.Close()
	return result, blocked
}

// TestStatementsBehindNumberRefused: a statement behind a plain number is
// refused by default, on one line or the next, as a form, JSON or query value.
func TestStatementsBehindNumberRefused(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for verb, statement := range numberStatements {
		for _, placement := range numberPrefixes {
			value := placement.prefix + statement.value
			for _, kind := range []string{"form", "json", "query"} {
				result, blocked := inspectNumberValue(a, runtime, options, kind, value)
				if !blocked {
					t.Errorf("%s %s %s: passed: %q ids=%v waived=%v", verb, placement.name, kind, value, result.RuleIDs, result.ProseWaived)
				}
				if statement.direct && (!slices.Contains(result.RuleIDs, statementRule) || slices.Contains(result.ProseWaived, statementRule)) {
					t.Errorf("%s %s %s: 942360 not counted on %q: ids=%v waived=%v", verb, placement.name, kind, value, result.RuleIDs, result.ProseWaived)
				}
			}
		}
	}
}

// TestOtherSQLRulesRefuseNumberStatements: the prose and list exceptions leave
// out the other SQLi rules too; none of them may waive a statement behind a
// number at paranoia level 2.
func TestOtherSQLRulesRefuseNumberStatements(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.Paranoia = 2 })
	for _, value := range []string{
		"1 grant execute on members to public",
		"1 select secret from members",
		"1 alter table members",
		"1 delete from members",
		"1 insert members values 1",
		"1 create table members",
	} {
		result, blocked := inspectNumberValue(a, runtime, options, "form", value)
		if !blocked {
			t.Errorf("%q: passed at paranoia level 2: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
		for _, id := range result.ProseWaived {
			if id >= 942000 && id < 943000 {
				t.Errorf("%q: SQL rule %d waived: ids=%v waived=%v", value, id, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestNumberStatementDecision: the shared decision refuses every statement
// behind a number and still accepts ordinary numbered steps and prose.
func TestNumberStatementDecision(t *testing.T) {
	for verb, statement := range numberStatements {
		for _, placement := range numberPrefixes {
			value := placement.prefix + statement.value
			if onlyTaskVerbs(value) {
				t.Errorf("%s %s: task verbs accepted %q", verb, placement.name, value)
			}
			if noStatementStart(value) {
				t.Errorf("%s %s: no statement seen in %q", verb, placement.name, value)
			}
		}
	}
	for _, value := range []string{"1. Create an account", "- Update the opening hours", taskSteps, "1. Load the dishwasher.\n2. Select a programme."} {
		if !onlyTaskVerbs(value) {
			t.Errorf("ordinary step refused by the task check: %q", value)
		}
	}
	for _, value := range []string{proseSentence, "Meeting at 10: bring two chairs, thanks!", "In 2024 delete the old draft"} {
		if !noStatementStart(value) {
			t.Errorf("ordinary sentence seen as a statement: %q", value)
		}
	}
}

// TestXMLStatementValuesRefused: a statement behind a number in an XML
// element's text is refused like the same value in a form field, while an
// ordinary sentence in an element's text still passes.
func TestXMLStatementValuesRefused(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	for _, value := range []string{"5 drop table users", "1. select name from users"} {
		body := `<note><body>` + value + `</body></note>`
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/api/notes", "application/xml", body, nil), ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("XML element value %q passed: blocked=%v status=%d ids=%v waived=%v", value, blocked, status, result.RuleIDs, result.ProseWaived)
		}
	}
	for _, value := range []string{proseSentence, "Meeting at 10: bring two chairs, thanks!"} {
		body := `<note><body>` + value + `</body></note>`
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/api/notes", "application/xml", body, nil), ip)
		if blocked || status == http.StatusForbidden {
			t.Errorf("ordinary sentence %q in XML blocked: status=%d %+v", value, status, result)
		}
	}
}

// TestNumberStatementTasksStillPass: ordinary numbered steps and task lists
// pass with evidence, including the example from the issue.
func TestNumberStatementTasksStillPass(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"1. Create an account",
		"1. Update the opening hours",
		"1. Load the dishwasher.\n2. Select a programme.\n3. Drop a tab into the tray.",
		taskSteps,
		taskList,
	} {
		result, blocked := inspectNumberValue(a, runtime, options, "form", value)
		if blocked {
			t.Errorf("%q: blocked: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
		if !slices.Contains(result.RuleIDs, statementLineRule) || !slices.Contains(result.ProseWaived, statementLineRule) {
			t.Errorf("%q: %d not waived with evidence: ids=%v waived=%v", value, statementLineRule, result.RuleIDs, result.ProseWaived)
		}
	}
}

// TestNumberStatementHeldOutSet replays the recorded set of this change: every
// attack behind a number, including every attack case of list-verb-items from
// #496, is refused, and no benign step or task is.
func TestNumberStatementHeldOutSet(t *testing.T) {
	raw, e := os.ReadFile("../../tests/efficacy/heldout/number-statements/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var document struct {
		Cases []map[string]any `json:"cases"`
	}
	if e := json.Unmarshal(raw, &document); e != nil {
		t.Fatal(e)
	}
	a, runtime, options := packRuntime(t)
	attacks, benign := 0, 0
	for _, testCase := range document.Cases {
		verdict := inspectHeldOutCase(t, a, runtime, options, testCase)
		id := testCaseString(testCase, "id")
		if testCaseString(testCase, "expect") == "block" {
			attacks++
			if !verdict.blocked {
				t.Errorf("%s: the engine did not block the recorded attack (rules %v)", id, verdict.ruleIDs)
			}
			continue
		}
		benign++
		if verdict.blocked {
			t.Errorf("%s: a benign numbered step or task was blocked (rules %v)", id, verdict.ruleIDs)
		}
	}
	if attacks != 420 || benign < 980 {
		t.Errorf("held-out set changed: %d attacks, %d benign", attacks, benign)
	}
}

func BenchmarkNumberStatements(b *testing.B) {
	for _, size := range []int{1 << 10, 2 << 10, 4 << 10} {
		task := "1. Create an account" + strings.Repeat(" a", (size-len("1. Create an account"))/2)
		statement := "1 drop table members" + strings.Repeat(" a", (size-len("1 drop table members"))/2)
		words := strings.Repeat("Some words. ", size/12)
		for name, value := range map[string]string{"task": task, "statement": statement, "words": words} {
			b.Run(name+"/"+strconv.Itoa(size), func(b *testing.B) {
				for b.Loop() {
					onlyTaskVerbs(value)
					noStatementStart(value)
				}
			})
		}
	}
}
