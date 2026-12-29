package app

import (
	"fmt"
	"slices"
	"testing"
)

// spellings777 are complete statements behind a number in the further
// spellings named by issue #777: a comment in place of the white space
// between the number and the verb, an UPDATE whose table name is qualified
// (with or without an alias), a select list of plain words followed by a
// clause that carries its operand or names a set, a qualified table name in
// the other statement readers, and a table alias behind DELETE FROM, SELECT
// FROM and MERGE INTO when a clause with its operand follows.
var spellings777 = []string{
	"foo 1/**/drop table members",
	"foo 1--\ndrop table members",
	"foo 1#\ndrop table members",
	"foo 1 update db.users u set u.role='admin'",
	"foo 1 update db.users set role='admin'",
	"foo 1 update db.users u set role='admin' where id=1",
	"foo 1 select a where b = 1",
	"foo 1 select a, b order by c",
	"foo 1 select a limit 5",
	"foo 1 select a for xml",
	"foo 1 select a offset 5",
	"foo 1 select a group by b",
	"foo 1 select a intersect select b",
	"foo 1 select a where b like c",
	"foo 1/**/grant all on x to y",
	"foo 1/**/exec sp_who",
	"foo 1/**/merge into a using x on (1=1)",
	"foo 1/**/backup database m to disk='x'",
	"foo 1/**/use master",
	"foo 1/**/shutdown with nowait",
	"1/**/use master",
	"1--\nuse master",
	"1#\nuse master",
	"foo 1 delete from db.users where id=1",
	"foo 1 insert into db.users values(1)",
	"foo 1 select a from db.users where b=1",
	"foo 1 select a from users u where b=1",
	"foo 1 delete from users u where id=1",
	"foo 1 merge into members m using x on (1=1)",
	"foo 1 truncate table db.users",
	"foo 1 drop table db.users",
	"foo 1 create table db.users (id int)",
	"foo 1 alter table db.users add column x",
	"foo 1 rename table db.a to db.b",
	"foo 1/**/update db.users set x=1",
	"foo 1/**/select a where b = 1",
	"please 2nd/**/drop table members",
	"foo 1,/**/drop table members",
	"1/**/grant all on x to y",
	"1/**/exec sp_who",
	"1/**/shutdown with nowait",
}

// ordinaryText777 are ordinary sentences close to the new shapes. They must
// stay accepted in form, JSON and query values and show no new refusal of
// ordinary text: a line comment without the line break that ends it leaves
// the verb inside the comment, a clause word without its operand does not
// mark a select list of plain words, an AS alias or INTO tail does not either,
// and a name and a plain word do not read as a table with an alias when the
// clause behind it compares nothing. A table alias cut off by the end of the
// value leaves the statement incomplete, like any other missing part.
var ordinaryText777 = []string{
	"foo 1# drop table members",
	"foo 1-- drop table members",
	"Item 1--see the note below",
	"See page 1#3 for details",
	"Line 1#canceled\nwe called twice",
	"Room 3 select a where dinner is served",
	"Room 3 select a, b ordered by the teacher",
	"Room 3 select a, b order the food",
	"Room 3 select a for dinner",
	"Room 3 select a as b",
	"Room 3 select a into b",
	"Room 3 select a where it ! works",
	"Room 3 select a having it ! works",
	"Room 1 select chairs union tables",
	"Step 1 update dr. smith set up the room",
	"Room 3 select a photo from the album",
	"Room 3 select a card from the deck where the ace is hidden",
	"Step 2 delete from the shelf where the label is missing",
	"Team 3 select a card from the deck as shown",
	"Lane 3 merge into lane 2 using your mirrors",
	"Room 4 select a gift from the store room",
	"Step 1 update mr. smith notes for the meeting",
	"Version 1.2 select a route",
	"Desk 1st rename the file to draft 2",
	"Page 5, drop the box at the depot",
	"Room 2 select 4 for the team",
	"foo 1 merge into a as",
	"foo 1 merge a as",
	"foo 1 merge into db.a as",
}

// TestSpellings777Refused: every further spelling of a complete statement
// behind a number is refused in form, JSON and query values, with a statement
// rule counted and not waived.
func TestSpellings777Refused(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range spellings777 {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if !blocked {
				t.Errorf("%s %q: passed: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				continue
			}
			counted := slices.Contains(result.RuleIDs, statementLineRule) && !slices.Contains(result.ProseWaived, statementLineRule) ||
				slices.Contains(result.RuleIDs, statementAfterWordsRule) && !slices.Contains(result.ProseWaived, statementAfterWordsRule) ||
				slices.Contains(result.RuleIDs, statementLevelOneRule) && !slices.Contains(result.ProseWaived, statementLevelOneRule)
			if !counted {
				t.Errorf("%s %q: statement rule not counted: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestOrdinaryText777StaysProse: ordinary sentences close to the new shapes
// stay accepted in form, JSON and query values.
func TestOrdinaryText777StaysProse(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range ordinaryText777 {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestStatementRuleParity777: for the comment separator behind a number,
// whenever a pack statement rule matches, the shared statement match reads
// the same verb.
func TestStatementRuleParity777(t *testing.T) {
	rules := bundledStatementRulePatterns(t)
	verbs := []string{
		"create", "drop", "alter", "truncate", "delete", "insert", "update",
		"select", "union", "load", "rename", "desc", "grant", "exec", "execute",
		"merge", "backup", "use", "shutdown",
	}
	placements := []string{
		"foo 1/**/%s sp_a",
		"foo 1--\n%s sp_a",
		"foo 1#\n%s sp_a",
		"foo 1 /* x */ %s sp_a",
		"1/**/%s sp_a",
		"1--\n%s sp_a",
		"1#\n%s sp_a",
		"x\n2/**/%s sp_a",
		"foo 1,/**/%s sp_a",
		"please 2nd/**/%s sp_a",
		"foo 1/**/%s/**/sp_a",
	}
	for _, verb := range verbs {
		for _, placement := range placements {
			value := fmt.Sprintf(placement, verb)
			for id, rule := range rules {
				if rule.MatchString(value) && !sharedStatementVerbAt(value, verb) {
					t.Errorf("rule %d matches %q but the shared statement match reads no %q", id, value, verb)
				}
			}
		}
	}
}

// TestCutOffAlias777StaysIncomplete: a table alias cut off by the end of the
// value leaves the statement behind UPDATE, DELETE FROM or MERGE incomplete,
// the same as any other missing part of the statement.
func TestCutOffAlias777StaysIncomplete(t *testing.T) {
	for _, value := range []string{
		"merge into a as",
		"merge a as",
		"merge into db.a as",
		"update b as",
		"delete from b as",
	} {
		if midlineCompleteStatement(value) {
			t.Errorf("%q: read as a complete statement", value)
		}
	}
}
