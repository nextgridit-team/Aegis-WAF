package app

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// afterWordsStatements are complete SQL statements behind a plain number that
// follows ordinary words on the same line (issue #524).
var afterWordsStatements = []string{
	"please 2 create table members (id int)",
	"please 2 drop table members",
	"please 2 truncate table members",
	"please 2 delete from members",
	"please 2 insert into members values (1)",
	"please 2 update members set admin = 1",
	"please 2 update members set admin=1",
	"please 2 select secret from members",
	"step, 2 truncate table members",
	"foo 1 drop database prod",
	"foo 1 drop table if exists users",
	"foo 1 delete from users where 1=1",
	"foo 1 insert into users(name) values('x')",
	"foo 1 update users set role='admin' where id=1",
	"foo 1 select name from users where id=1",
	"foo 1 select * from users",
	"foo 1 select version()",
	"foo 1 select @@version",
	"foo 1 select @@version,@@servername",
	"foo 1 select user(),version()",
	"foo 1 select 1 union select 2",
	"foo 1 select 1 union all select 2,3",
	"foo 1 union select password from users",
	"foo 1 union all select 1,2,3",
	"foo 1 load data infile 'x' into table y",
	"foo 1 rename table a to b",
	"foo 1 truncate table users",
	"foo 1 alter table users drop column x",
	"foo 1 create user x identified by 'y'",
	"please 2 create table members (id int);",
	"please 2 create table members (id int) -- note",
	"please 2 create table members (id int) /* note */",
	"foo 1 drop table if exists users;",
	"foo 1 truncate table users -- done",
	"foo 1 alter table users drop column x;",
	"foo 1 select * from users /* all */",
	"foo 1 update users set role='admin' where id=1;",
	"foo 1 delete from users where 1=1 -- x",
	"foo 1 insert into users(name) values('x');",
	"foo 1 rename table a to b;",
	"foo 1 load data infile 'x' into table y;",
	"please 2 create table members (id int) # note",
	"foo 1 drop table if exists users # note",
	"foo 1 alter table users drop column x # note",
	"foo 1 insert into users(name) values('x') # note",
	"foo 1 update users set role='admin' where id=1 # note",
	"foo 1 select name from users where id=1 # note",
	"foo 1 union select password from users # note",
	"foo 1 load data infile 'x' into table y # note",
	"foo 1 rename table a to b # note",
	"foo 1 create table m as select 1",
	"foo 1 create function f() returns int",
	"foo 1 create trigger tr before insert on t for each row",
	"foo 1 create user x with password='y'",
	"foo 1 delete from users where id is null",
	"foo 1 insert into users values (1, 2)",
	"foo 1 delete from users where 1=1 # note",
}

// levelOneStatements are complete statements whose verb runs no rule at
// paranoia level 1, behind a plain number, with or without words before it
// (issue #524).
var levelOneStatements = []string{
	"1 grant execute on members to public",
	"1 grant select on members to public",
	"1 exec sp_who",
	"1 execute sp_who",
	"1 backup database members to disk='x'",
	"1 backup log members to disk='x'",
	"1 use master",
	"1 shutdown",
	"1 shutdown with nowait",
	"1 shutdown\nselect 1",
	"please 2 grant execute on members to public",
	"please 2 exec sp_who",
	"foo 1 exec xp_cmdshell 'dir'",
	"foo 1 exec master..xp_dirtree 'x'",
	"foo 1 grant all privileges on *.* to x",
	"foo 1 merge into members using x on (1=1) when matched then delete",
	"foo 1 backup database m to disk='x'",
	"1 grant execute on members to public;",
	"1 exec sp_who -- note",
	"1 use master;",
	"1 shutdown;",
	"1 shutdown with nowait /* x */",
	"foo 1 merge into members using x on (1=1) when matched then delete;",
	"foo 1 backup database m to disk='x' /* copy */",
	"1 grant execute on members to public # note",
	"1 exec sp_who # note",
	"1 use master # note",
	"1 shutdown # note",
	"foo 1 merge into members using x on (1=1) when matched then delete # note",
	"foo 1 backup database m to disk='x' # note",
	"foo 1 exec xp_cmdshell 'dir' # note",
	"1 select @@version",
	"foo 1 exec 'proc'",
	"foo 1 exec 'proc' 1, 2",
	"1 grant file on db.* to u",
	"foo 1 grant create temporary tables on db.* to u",
	"1 grant super on *.* to u",
	"please 2 grant show databases on *.* to u",
	"1 grant take ownership on x to y",
	"foo 1 grant set on parameter work_mem to r",
	"1 grant truncate on t to u # note",
	"1 grant all on db.* to u, v",
	"foo 1 grant all on x to 'u'@'h'",
	"please 2 grant all on x to y as z",
	"1 grant view change tracking on table::t to u",
	"foo 1 grant connect sql to login1",
	"please 2 grant subscribe query notifications to u",
	"1 grant alter resources to r",
	"1 grant role to u with admin option, inherit false",
	"1 grant role to group u",
	"foo 1 grant all on x to u granted by group root",
}

// incompleteStatements are statements behind a number that are not complete
// statements a database would accept. They read like ordinary text and stay
// accepted as a documented limit (issue #524).
var incompleteStatements = []string{
	"please 2 create table members",
	"please 2 alter table members",
	"see item 2 create table members",
	"please 2 merge members using 1",
	"please 2 backup database members",
	"1 merge members using 1",
	"1 backup database members",
	"1 backup log members",
	"1 use customdb",
	"Step 1 create table seating (see plan)",
	"Step 3 create table names as a group",
	"In 2025 create user groups with teachers",
	"Section 4 create function rooms (two)",
	"Class 2 create trigger points on the map",
	"Step 6 insert into slot values card",
	"Step 5 select all (Ctrl+A)",
	"Step 3 delete from cart where needed",
	"Page 2 merge layers using the menu on the right",
	"Suite 4 exec 'Plaza' room",
	"please 2 update members set admin 1",
	"Lesson 4 update cells set to zero",
	"Rev 3 update docs set for v2",
	"Room 3 select chairs (4), tables (2)",
	"Lot 7 select oak, ash and pine",
	"Note 2 truncate @mentions in the archive",
	"Row 9 truncate @temp before saving",
	"List 5 truncate *stale entries here",
	"Line 3 truncate *all rows",
	"1 truncate @foo",
	"1 desc @foo",
	"x\n2 desc @notes here",
	"foo 1 select *",
}

// TestStatementsAfterWordsRefused: a statement behind a number that follows
// other words on the same line is refused at paranoia level 1, and the new
// pack rule is counted rather than waived.
func TestStatementsAfterWordsRefused(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range afterWordsStatements {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if !blocked {
				t.Errorf("%s %s: passed: %q ids=%v waived=%v", kind, value, value, result.RuleIDs, result.ProseWaived)
			}
			if !slices.Contains(result.RuleIDs, statementAfterWordsRule) || slices.Contains(result.ProseWaived, statementAfterWordsRule) {
				t.Errorf("%s %s: rule %d not counted: ids=%v waived=%v", kind, value, statementAfterWordsRule, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestLevelOneVerbsBehindNumberRefused: GRANT, EXEC, MERGE and BACKUP behind
// a number are refused at paranoia level 1, and the new pack rule is counted
// rather than waived.
func TestLevelOneVerbsBehindNumberRefused(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range levelOneStatements {
		result, blocked := inspectNumberValue(a, runtime, options, "form", value)
		if !blocked {
			t.Errorf("%q: passed at paranoia level 1: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
		if slices.Contains(result.ProseWaived, statementLevelOneRule) {
			t.Errorf("%q: rule %d waived: ids=%v waived=%v", value, statementLevelOneRule, result.RuleIDs, result.ProseWaived)
		}
	}
}

// TestAfterWordsTasksStillPass: ordinary prose and numbered steps with a
// number and a verb stay accepted when the verb cannot begin a statement.
func TestAfterWordsTasksStillPass(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"Please 2 update the opening hours",
		"Please 2 select a size",
		"Please 2 create an account",
		"Please 2 exec the script",
		"Please 2 use the form",
		"Please 2 merge the files",
		"Please 2 backup the database",
		"There are 2 use cases for this",
		"There are 2 backup copies",
		"There are 2 merge requests",
		"1. Shutdown the server",
	} {
		if result, blocked := inspectNumberValue(a, runtime, options, "form", value); blocked {
			t.Errorf("%q: blocked: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
	}
	result, blocked := inspectNumberValue(a, runtime, options, "form", "1. Create an account")
	if blocked {
		t.Errorf("1. Create an account: blocked: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
	}
	if !slices.Contains(result.RuleIDs, statementLineRule) || !slices.Contains(result.ProseWaived, statementLineRule) {
		t.Errorf("1. Create an account: rule %d not waived with evidence: ids=%v waived=%v", statementLineRule, result.RuleIDs, result.ProseWaived)
	}
}

// TestAmbiguousObjectTextStaysProse: an object word that is also an ordinary
// word ("drop table", "create table") is text when the word behind it is not
// a name, and the hit is waived with evidence rather than refused.
func TestAmbiguousObjectTextStaysProse(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{"Room 3 drop table by the door", "Step 2 create table of contents", "Page 4 delete from the list"} {
		result, blocked := inspectNumberValue(a, runtime, options, "form", value)
		if blocked {
			t.Errorf("%q: blocked: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
		if len(result.RuleIDs) > 0 && slices.Contains(result.RuleIDs, statementAfterWordsRule) && slices.Contains(result.ProseWaived, statementAfterWordsRule) {
			continue
		}
		if len(result.RuleIDs) > 0 {
			t.Errorf("%q: hit not waived with evidence: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
	}
}

// TestMidlineBareShutdownStaysProse records the documented limit: a bare
// SHUTDOWN behind words on the line is accepted as text because it cannot be
// told apart from an ordinary sentence such as "Reactor 4 shutdown", while
// SHUTDOWN WITH NOWAIT and USE of a system database are refused above.
func TestMidlineBareShutdownStaysProse(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{"please 2 shutdown", "Reactor 4 shutdown", "Reactor 4 shutdown planned for May"} {
		if result, blocked := inspectNumberValue(a, runtime, options, "form", value); blocked {
			t.Errorf("%q: blocked: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
		if !onlyTaskVerbs(value) || !onlyVerbItems(value) {
			t.Errorf("%q: confirmed as a statement", value)
		}
	}
}

// TestNumberedStepsWithReservedObjectStayRefused records the decision on the
// third gap of issue #524: numbered steps whose object word is an SQL keyword
// stay refused. Learning such words as task objects would also accept forms
// such as "1. Update table set admin=1" that can continue a statement.
func TestNumberedStepsWithReservedObjectStayRefused(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"1. Select the second option",
		"1. Update the table of contents",
		"1. Delete the row from the list",
		"2. Create the index page",
	} {
		if onlyVerbItems(value) {
			t.Errorf("%q: confirmed as a task", value)
		}
		result, blocked := inspectNumberValue(a, runtime, options, "form", value)
		if !blocked {
			t.Errorf("%q: passed: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
	}
}

// TestMidlineStatementDecision: the shared decision sees a complete statement
// behind a number that follows words on the same line, refuses every complete
// statement and still accepts ordinary text and incomplete phrases.
func TestMidlineStatementDecision(t *testing.T) {
	for _, value := range afterWordsStatements {
		if onlyTaskVerbs(value) || onlyVerbItems(value) {
			t.Errorf("statement accepted as a task: %q", value)
		}
	}
	for _, value := range levelOneStatements {
		if onlyTaskVerbs(value) || onlyVerbItems(value) {
			t.Errorf("statement accepted as a task: %q", value)
		}
	}
	for _, value := range append([]string{"Please 2 update the opening hours", "Please 2 use the form", "Please 2 grant the team access", "Room 3 drop table by the door", "Step 2 create table of contents"}, incompleteStatements...) {
		if !onlyTaskVerbs(value) || !onlyVerbItems(value) {
			t.Errorf("ordinary text refused by the task check: %q", value)
		}
	}
}

// TestIncompleteStatementsStayProse records the documented limit: a verb with
// an object word alone, or a statement missing the clause that completes it,
// is not a complete statement and stays accepted.
func TestIncompleteStatementsStayProse(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range incompleteStatements {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// unionTextSentences are ordinary sentences that name a union behind a word
// and a number.
var unionTextSentences = []string{
	"Field 1 union with neighbours",
	"Post 5 union dues increase",
	"Hall 3 union meeting tonight",
	"Local 9 union rep visited",
	"Year 2 union membership grew",
	"Trade 7 union rules apply",
	"Team 4 union vote counted",
	"Club 6 union fees refunded",
	"Branch 8 union branch closed",
	"Unit 2 union election results",
	"Local 12 union members meet",
	"Unit 5 union rep called",
	"In 1801 union with Ireland",
	"Room 4 union meeting starts",
	"Store 6 union strike ends",
	"Office 3 union newsletter out",
	"Plant 9 union safety rules",
	"Class 5 union history lesson",
	"Port 7 union workers vote",
	"Line 2 union rep on duty",
	"Shift 8 union pay talks",
	"Depot 4 union steward needed",
	"Hotel 6 union contract signed",
	"Crew 3 union rules changed",
	"Local 7 union hall closed",
}

// TestMidlineUnionTextStaysProse: ordinary text that names a union behind a
// word and a number stays accepted in form, JSON and query values.
func TestMidlineUnionTextStaysProse(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range unionTextSentences {
		if !onlyTaskVerbs(value) || !onlyVerbItems(value) {
			t.Errorf("%q: confirmed as a statement", value)
		}
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestEveryStatementVerbWithAnOrdinaryWordPasses: every verb of rules 600150
// and 600151 behind a number with an ordinary word is ordinary text and stays
// accepted in form, JSON and query values.
func TestEveryStatementVerbWithAnOrdinaryWordPasses(t *testing.T) {
	a, runtime, options := packRuntime(t)
	verbs := []string{
		"create", "drop", "alter", "truncate", "delete", "insert", "update",
		"select", "union", "load", "rename", "grant", "exec", "execute",
		"merge", "backup", "use", "shutdown",
	}
	for _, verb := range verbs {
		value := "x 1 " + verb + " chairs"
		if !onlyTaskVerbs(value) || !onlyVerbItems(value) {
			t.Errorf("%q: confirmed as a statement", value)
		}
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestUpdateSentenceStaysProse: sentences with update and set but no equals
// sign stay accepted in form, JSON and query values.
func TestUpdateSentenceStaysProse(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{"Lesson 4 update cells set to zero", "Rev 3 update docs set for v2"} {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestEveryStatementVerbWithSignWord: every verb of rules 600150 and 600151
// is judged the same way when its first word begins with @ or *: the shared
// check reads the verb and the complete-statement rule decides. Only a
// complete statement is refused, in form, JSON and query values.
func TestEveryStatementVerbWithSignWord(t *testing.T) {
	a, runtime, options := packRuntime(t)
	verbs := []string{
		"create", "drop", "alter", "truncate", "delete", "insert", "update",
		"select", "union", "load", "rename", "grant", "exec", "execute",
		"merge", "backup", "use", "shutdown",
	}
	placements := []string{"x 1 %s %s", "1 %s %s", "x\n2 %s %s"}
	for _, verb := range verbs {
		for _, word := range []string{"@chairs", "*chairs"} {
			complete := completeStatement(verb + " " + word)
			for _, placement := range placements {
				value := fmt.Sprintf(placement, verb, word)
				for _, kind := range []string{"form", "json", "query"} {
					result, blocked := inspectNumberValue(a, runtime, options, kind, value)
					if complete && !blocked {
						t.Errorf("%s %q: complete statement passed: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
					}
					if !complete && blocked {
						t.Errorf("%s %q: incomplete text refused: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
					}
				}
			}
		}
	}
}

// TestSelectStarWithoutFromStaysProse: a select list without FROM whose only
// item is * is not a complete statement, so a value ending at the star stays
// accepted in form, JSON and query values.
func TestSelectStarWithoutFromStaysProse(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range []string{"foo 1 select *", "Room 5 select * and more", "Menu 2 select * of the day"} {
		if !onlyTaskVerbs(value) || !onlyVerbItems(value) {
			t.Errorf("%q: confirmed as a statement", value)
		}
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// bundledStatementRulePatterns reads the patterns of the three statement pack
// rules from the bundled detection pack.
func bundledStatementRulePatterns(t *testing.T) map[int]*regexp.Regexp {
	t.Helper()
	pack, _ := bundledDetectionPack(t)
	patterns := map[int]*regexp.Regexp{}
	idLine := regexp.MustCompile(`^"id:(\d+),`)
	for name, content := range pack.Files {
		if !strings.HasSuffix(name, ".conf") {
			continue
		}
		lines := strings.Split(string(content), "\n")
		for i, line := range lines {
			if !strings.HasPrefix(line, "SecRule ") || i+1 >= len(lines) {
				continue
			}
			at := strings.Index(line, `"@rx `)
			end := strings.LastIndex(line, `" \`)
			if at < 0 || end <= at+len(`"@rx `) {
				continue
			}
			match := idLine.FindStringSubmatch(strings.TrimSpace(lines[i+1]))
			if match == nil {
				continue
			}
			id, e := strconv.Atoi(match[1])
			if e != nil {
				continue
			}
			if id != statementLineRule && id != statementAfterWordsRule && id != statementLevelOneRule {
				continue
			}
			pattern, e := regexp.Compile(line[at+len(`"@rx `) : end])
			if e != nil {
				t.Fatalf("rule %d pattern: %v", id, e)
			}
			patterns[id] = pattern
		}
	}
	if len(patterns) != 3 {
		t.Fatalf("bundled pack carries %d statement rules, want 3", len(patterns))
	}
	return patterns
}

// sharedStatementVerbAt reports whether the shared statement match reads the
// verb at its position in value.
func sharedStatementVerbAt(value, verb string) bool {
	at := strings.Index(value, verb)
	if at < 0 {
		return false
	}
	for _, match := range statementVerb.FindAllStringSubmatchIndex(value, -1) {
		start, _ := statementVerbSpan(match)
		if start == at {
			return true
		}
	}
	return false
}

// TestStatementRulesShareEveryFirstWordCharacter reads the three statement
// pack rule patterns from the bundled pack. For every verb of those rules and
// every printable ASCII first character of the first word behind it, at the
// start of a value, on a later line and behind words, whenever a pack rule
// matches, the shared statement match must read the verb too.
func TestStatementRulesShareEveryFirstWordCharacter(t *testing.T) {
	rules := bundledStatementRulePatterns(t)
	verbs := []string{
		"create", "drop", "alter", "truncate", "delete", "insert", "update",
		"select", "union", "load", "rename", "desc", "grant", "exec", "execute",
		"merge", "backup", "use", "shutdown",
	}
	placements := []string{"1 %s %s", "x\n2 %s %s", "x 1 %s %s"}
	for _, verb := range verbs {
		for c := byte(0x20); c <= 0x7e; c++ {
			for _, suffix := range []string{"a", ".a", "sp_a"} {
				word := string(c) + suffix
				for _, placement := range placements {
					value := fmt.Sprintf(placement, verb, word)
					for id, rule := range rules {
						if rule.MatchString(value) && !sharedStatementVerbAt(value, verb) {
							t.Errorf("rule %d matches %q but the shared statement match reads no %q", id, value, verb)
						}
					}
				}
			}
		}
	}
}
