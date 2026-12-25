package app

import (
	"slices"
	"testing"
)

// afterWordsStatements are SQL statements behind a plain number that follows
// ordinary words on the same line (issue #524).
var afterWordsStatements = []string{
	"please 2 create table members",
	"please 2 drop table members",
	"please 2 alter table members",
	"please 2 truncate table members",
	"please 2 delete from members",
	"please 2 insert members values 1",
	"please 2 update members set admin 1",
	"please 2 select secret from members",
	"see item 2 create table members",
	"step, 2 truncate table members",
}

// levelOneStatements are statements whose verb runs no rule at paranoia level
// 1, behind a plain number, with or without words before it (issue #524).
var levelOneStatements = []string{
	"1 grant execute on members to public",
	"1 grant select on members to public",
	"1 exec sp_who",
	"1 execute sp_who",
	"1 merge members using 1",
	"1 backup database members",
	"1 backup log members",
	"1 use master",
	"1 use customdb",
	"1 shutdown",
	"1 shutdown with nowait",
	"1 shutdown\nselect 1",
	"please 2 grant execute on members to public",
	"please 2 exec sp_who",
	"please 2 merge members using 1",
	"please 2 backup database members",
	"please 2 use master",
	"please 2 shutdown",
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

// TestLevelOneVerbsBehindNumberRefused: GRANT, EXEC, MERGE, BACKUP, USE and
// SHUTDOWN behind a number are refused at paranoia level 1, and the new pack
// rule is counted rather than waived.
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
	for value, rule := range map[string]int{
		"Please 2 update the opening hours": statementAfterWordsRule,
		"Please 2 select a size":            statementAfterWordsRule,
		"Please 2 create an account":        statementAfterWordsRule,
		"Please 2 exec the script":          statementLevelOneRule,
		"1. Create an account":              statementLineRule,
	} {
		result, blocked := inspectNumberValue(a, runtime, options, "form", value)
		if blocked {
			t.Errorf("%q: blocked: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
		if !slices.Contains(result.RuleIDs, rule) || !slices.Contains(result.ProseWaived, rule) {
			t.Errorf("%q: rule %d not waived with evidence: ids=%v waived=%v", value, rule, result.RuleIDs, result.ProseWaived)
		}
	}
	for _, value := range []string{"Please 2 use the form", "Please 2 merge the files", "Please 2 backup the database", "There are 2 use cases for this", "There are 2 backup copies", "There are 2 merge requests", "1. Shutdown the server"} {
		result, blocked := inspectNumberValue(a, runtime, options, "form", value)
		if blocked {
			t.Errorf("%q: blocked: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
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

// TestMidlineStatementDecision: the shared decision sees a verb behind a
// number that follows words on the same line, refuses every statement and
// still accepts ordinary text.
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
	for _, value := range []string{"Please 2 update the opening hours", "Please 2 use the form", "Please 2 grant the team access"} {
		if !onlyTaskVerbs(value) || !onlyVerbItems(value) {
			t.Errorf("ordinary text refused by the task check: %q", value)
		}
	}
}
