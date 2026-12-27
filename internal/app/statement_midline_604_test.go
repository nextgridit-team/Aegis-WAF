package app

import (
	"fmt"
	"slices"
	"testing"
)

// spellings604 are complete statements behind a number in the further
// spellings named by issue #604: an ordinal, exponent or decimal number before
// the verb, a comma directly behind the number, a comment in place of the white
// space between the verb and its first word, EXEC with a parenthesised string,
// an UPDATE whose table has an alias, a select list of plain words followed by
// a UNION clause, and USE or SHUTDOWN WITH NOWAIT behind words on the same line.
var spellings604 = []string{
	"please 2nd drop table members",
	"please 1st drop table members",
	"please 3rd drop table members",
	"please 2e3 drop table members",
	"please 1E10 drop table members",
	"please 1.5 drop table members",
	"please 2.25 truncate table members",
	"please 2, drop table members",
	"foo 1, drop table members",
	"foo 1st exec sp_who",
	"foo 1.5 update members set admin=1",
	"foo 2e3 select secret from members",
	"foo 1 drop/**/table members",
	"foo 1 drop /* x */ table members",
	"foo 1 drop--x\ntable members",
	"foo 1 drop #x\ntable members",
	"foo 1 drop#x\ntable members",
	"foo 1 select/*x*/secret from members",
	"foo 1 update/*x*/members set admin=1",
	"foo 1 grant/*x*/all privileges on *.* to x",
	"foo 1 merge/*x*/into members using x on (1=1)",
	"foo 1 backup/*x*/database m to disk='x'",
	"1 exec/*x*/sp_who",
	"1 exec ('proc')",
	"1 execute ('sp_who')",
	"foo 1 exec ('proc')",
	"foo 1 exec('proc')",
	"foo 1 exec ('proc', 1)",
	"foo 1 exec ('proc');",
	"foo 1 update members m set admin=1",
	"foo 1 update members as m set admin=1",
	"foo 1 update members m set m.admin=1 where id=1",
	"please 2 update users u set role='admin'",
	"foo 1 drop table #temp",
	"foo 1 drop table ##temp",
	"foo 1 delete from #temp where id=1",
	"foo 1 select a from #temp",
	"foo 1 update members set admin=#on",
	"foo 1 truncate table #temp",
	"foo 1 select 1 where x != 1",
	"foo 1 delete from users where a != b",
	"foo 1 select one union select two",
	"foo 1 select a, b union select c, d",
	"foo 1 select chairs union all select tables",
	"foo 1 select name union select title",
	"please 2 use master",
	"x 1 use master",
	"please 2 use master;",
	"1 use/*x*/master",
	"please 2 use/*x*/master",
	"please 2 shutdown with nowait",
	"x 1 shutdown with nowait",
	"foo 1 update @t set x=1",
	"1 update @t set x=1",
	"foo 1 merge @t using x on (1=1)",
	"1 merge @t using x on (1=1)",
}

// ordinaryText604 are ordinary sentences close to the new shapes. They must
// stay accepted in form, JSON and query values and show no new refusal of
// ordinary text. The first seven are the false positives recorded for the
// select list without FROM by issue #604.
var ordinaryText604 = []string{
	"Room 3 select 4 for dinner",
	"Room 3 select 2 with fries",
	"Room 3 select 2 as a backup",
	"Step 2 select 1 into the cart",
	"Room 3 select @volunteers for tours",
	"Step 3 select @options with care",
	"x 1 select *, 1",
	"Room 2nd drop box by the door",
	"Place 1st create table setting",
	"Step 2e3 select a colour",
	"Version 1.5 update the notes",
	"Version 1E3 select a layout",
	"Page 2, drop by the office",
	"Room 5, select your seats",
	"Floor 3rd update meeting notes",
	"Tour 4.5 drop us a postcard",
	"Batch 2, create an album",
	"Clinic 3rd delete old posters",
	"Path 1.2 select a route",
	"Rack 2e2 label the cables",
	"Queue 5, insert your ticket",
	"Course 2nd load the samples",
	"Desk 1st rename the file",
	"Room 4 select 4 for the team",
	"Table 6 select 2 with drinks",
	"Gate 2 select 1 as a total",
	"Box 5 select 3 into the van",
	"Stage 1 select @guests for lunch",
	"Panel 2 select @speakers with slides",
	"Bench 3 select *, 2",
	"Step 1 update/*team*/ the schedule",
	"Step 2 create/*draft*/ an account",
	"Room 4 delete/*old*/ the list",
	"Note 3 select/*all*/ chairs",
	"Item 2 drop/*this*/ box here",
	"Line 5 insert/*new*/ row here",
	"Desk 2 exec backup plan",
	"Team 3 execute weekly meeting",
	"Lesson 4 update cells row set to zero",
	"Rev 3 update docs list as draft",
	"Page 2 update table of contents",
	"Room 1 select chairs union tables",
	"Class 2 select one union representative",
	"Team 3 select lead union rep",
	"Hall 4 select 2 for guests",
	"Site 3 select 5 into the storage room",
	"Room 3 select 4 where dinner is served",
	"Team 2 execute morning briefing",
	"Floor 2 update the paint list",
	"Shop 1 select 2 with a discount",
	"Stage 3 select 4 as an encore",
	"Room 3 select 1 where it ! works",
	"Room 3 select 1 having it ! works",
	"Step 2 delete from accounts where a ! b",
	"Unit 2 shutdown planned for June",
	"Reactor 4 shutdown",
}

// TestSpellings604Refused: every further spelling of a complete statement
// behind a number is refused in form, JSON and query values, with a statement
// rule counted and not waived.
func TestSpellings604Refused(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range spellings604 {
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

// TestOrdinaryText604StaysProse: ordinary sentences close to the new shapes
// stay accepted in form, JSON and query values.
func TestOrdinaryText604StaysProse(t *testing.T) {
	a, runtime, options := packRuntime(t)
	for _, value := range ordinaryText604 {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestStatementRuleParity604: for the new number spellings and the comment
// separator, whenever a pack statement rule matches, the shared statement
// match reads the same verb.
func TestStatementRuleParity604(t *testing.T) {
	rules := bundledStatementRulePatterns(t)
	verbs := []string{
		"create", "drop", "alter", "truncate", "delete", "insert", "update",
		"select", "union", "load", "rename", "desc", "grant", "exec", "execute",
		"merge", "backup", "use", "shutdown",
	}
	placements := []string{
		"please 2nd %s sp_a",
		"please 1st %s a",
		"please 2e3 %s a",
		"please 1.5 %s a",
		"please 2, %s a",
		"foo 1 %s/**/sp_a",
		"1 %s/**/sp_a",
		"x\n2 %s/**/sp_a",
		"foo 1 %s /* x */ sp_a",
		"1 %s /* x */ sp_a",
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
