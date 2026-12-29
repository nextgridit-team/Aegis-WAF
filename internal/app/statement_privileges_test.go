package app

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The privilege words a GRANT statement can name. The vendors the statement
// reader supports — MySQL, PostgreSQL and SQL Server — document their
// privilege lists, and the shared statement check reads every word of them:
// the completeness rule for GRANT counts a statement that names any of these
// privileges as complete, so its weight is kept rather than waived.

// grantPrivilegeStatements are complete GRANT statements in the spellings of
// the privilege lists the supported databases document: single-word
// privileges, multi-word privileges and comma-separated lists.
var grantPrivilegeStatements = []string{
	"grant file on db.* to u",
	"grant super on *.* to u",
	"grant show databases on *.* to u",
	"grant show view on db.t to u",
	"grant create temporary tables on db.* to u",
	"grant lock tables on db.* to u",
	"grant create tablespace on *.* to u",
	"grant replication client on *.* to u",
	"grant replication slave on *.* to u",
	"grant proxy on user_a to user_b",
	"grant flush_privileges on *.* to u",
	"grant optimize_local_table on db.t to u",
	"grant truncate on t to u",
	"grant temp on database db to r",
	"grant temporary on database db to r",
	"grant set on parameter work_mem to r",
	"grant maintain on t to r",
	"grant alter system on parameter x to r",
	"grant take ownership on x to y",
	"grant view definition on x to y",
	"grant view server state to y",
	"grant alter trace to y",
	"grant send on service::q to y",
	"grant unmask to y",
	"grant select, file, super on db.* to u",
	"grant all privileges, truncate on db.* to u",
	"grant view change tracking on table::t to u",
	"grant subscribe on queue::q to u",
	"grant subscribe query notifications to u",
	"grant alter any sensitivity classification to u",
	"grant execute any external script to u",
	"grant alter resources to u",
	"grant alter settings to u",
	"grant connect sql to login1",
	"grant select all user securables to u",
	"grant create table to melanie",
	"grant read only to u",
	"grant alter any dataspace to u",
	"grant create rule to u",
	"grant create default to u",
	"grant alter any application role to u",
	"grant create synonym to u",
	"grant alter any search property list to u",
	"grant alter any external data source on database::db to u",
	"grant alter any external file format on database::db to u",
	"grant take ownership on object::x to y",
	"grant administer bulk operations on server to u",
	"grant backup database on database::db to u",
	"grant backup log on database::db to u",
	"grant view any database to u",
	"grant view database state to u",
	"grant read only admin on *.* to u",
	"grant external access assembly to u",
	"grant unsafe assembly to u",
	"grant kill database connection to u",
	"grant binlog_admin on *.* to u",
	"grant system_variables_admin on *.* to u",
	"grant alter any assembly to u",
	"grant grant option on db.* to u",
	"grant telemetry_log_admin on *.* to u",
	"grant application_password_admin on *.* to u",
	"grant application password admin to u",
}

// grantPrivilegeSentences are ordinary sentences that carry the same words
// behind a semicolon without being a statement. They keep their request.
var grantPrivilegeSentences = []string{
	"The board met; grant temporary badges at the door",
	"The panel decided; grant super status to the winner",
	"After the vote; grant file access to the auditors",
	"Per the policy; grant show tickets to volunteers",
	"They decided; grant set menus to large groups",
	"The owner said; grant take home leftovers to everyone",
	"The clerk counted; grant proxy votes to absent shareholders",
	"The editor agreed; grant truncate rights to co-authors",
	"We agree; grant them a wish",
	"The board met; grant research funds on request to the graduate students",
	"The committee voted; grant travel awards on merit to applicants",
	"The council settled it; grant easements on paper to the owners",
	"The lease ended; grant possession on Monday to the buyer",
	"The admin agreed; grant script approval to directors",
	"The board met; grant performance bonuses to staff",
	"They agreed; grant research funding to the group",
	"We agree; grant system access to interns as of Monday",
	"They agreed; grant library access to students with thanks",
	"The board met; grant data access to analysts as requested by the committee",
	"The state agreed; grant Grant County the road funds",
	"The board met; grant password help to the team",
	"They agreed; grant password tips to the newcomers",
}

// TestGrantPrivilegeStatementsComplete: a GRANT statement that names a
// privilege of the supported databases is read as one complete statement,
// behind a number, behind words on the same line and behind a semicolon.
func TestGrantPrivilegeStatementsComplete(t *testing.T) {
	t.Parallel()
	for _, statement := range grantPrivilegeStatements {
		if !completeStatement(statement) {
			t.Errorf("%q: not read as a complete statement", statement)
		}
		for _, prefix := range []string{"1; ", "The date is wrong; "} {
			if onlySemicolonSentences(prefix + statement) {
				t.Errorf("%q: confirmed as a sentence behind %q", statement, prefix)
			}
		}
		for _, prefix := range []string{"1 ", "please 2 "} {
			value := prefix + statement
			if onlyTaskVerbs(value) || onlyVerbItems(value) {
				t.Errorf("%q: accepted as a task", value)
			}
		}
	}
}

// TestGrantPrivilegeSentencesStaysProse: ordinary sentences that carry the
// same words behind a semicolon keep their request in form, JSON and query
// values.
func TestGrantPrivilegeSentencesStaysProse(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range grantPrivilegeSentences {
		if !onlySemicolonSentences(value) {
			t.Errorf("%q: not confirmed as a sentence", value)
		}
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestGrantPrivilegeStatementsRefused: a complete GRANT statement that names
// a privilege of the supported databases is refused in form, JSON and query
// values, behind a number, behind words on the same line and behind a
// semicolon, with a statement rule counted rather than waived.
func TestGrantPrivilegeStatementsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, statement := range grantPrivilegeStatements {
		for _, prefix := range []string{"1; ", "1 ", "please 2 "} {
			value := prefix + statement
			for _, kind := range []string{"form", "json", "query"} {
				result, blocked := inspectNumberValue(a, runtime, options, kind, value)
				if !blocked {
					t.Errorf("%s %q: passed: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
					continue
				}
				counted := false
				for _, id := range []int{statementLineRule, statementAfterWordsRule, statementLevelOneRule, semicolonStatementRule} {
					if slices.Contains(result.RuleIDs, id) && !slices.Contains(result.ProseWaived, id) {
						counted = true
					}
				}
				if !counted {
					t.Errorf("%s %q: no statement rule counted: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				}
			}
		}
	}
}

// grantPrivilegeNumberText is ordinary prose with a verb behind a number
// that carries the same words. It keeps its request.
var grantPrivilegeNumberText = []string{
	"1. Grant temporary badges to the review team",
	"Please 2 grant the auditors file access",
	"Room 3 grant visitors show tickets",
	"Team 4 grant super status to the winner",
	"Please 2 grant the team access",
	"Step 2 grant research funds to the graduate students",
	"Item 4 grant library rights to the members",
	"1. Grant scholarships to the applicants",
	"Step 2 grant library access to students with pleasure",
	"Item 4 grant data access to analysts as of this morning",
}

// TestGrantPrivilegeNumberTextStaysProse: ordinary prose with a verb behind
// a number that carries the same words keeps its request in form, JSON and
// query values.
func TestGrantPrivilegeNumberTextStaysProse(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range grantPrivilegeNumberText {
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

// grantRuleAlternation reads the privilege word alternation of rule 600151's
// grant branch out of the bundled rule's pattern.
func grantRuleAlternation(t *testing.T) []string {
	t.Helper()
	rules := bundledStatementRulePatterns(t)
	pattern := rules[statementLevelOneRule].String()
	at := strings.Index(pattern, "grant(")
	if at < 0 {
		t.Fatal("rule 600151 reads no grant")
	}
	sep := parenGroup(pattern, at+len("grant"))
	if sep == "" || at+len("grant")+len(sep) >= len(pattern) || pattern[at+len("grant")+len(sep)] != '+' {
		t.Fatal("rule 600151 reads no privilege word behind grant")
	}
	group := parenGroup(pattern, at+len("grant")+len(sep)+1)
	if group == "" {
		t.Fatal("rule 600151 carries no privilege alternation")
	}
	words := []string{}
	for _, member := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(group, "(?:"), ")"), "|") {
		words = append(words, alternationWords(member)...)
	}
	return words
}

// parenGroup returns the balanced parenthesis group that starts at i, or an
// empty string when pattern[i] does not open one.
func parenGroup(pattern string, i int) string {
	if i >= len(pattern) || pattern[i] != '(' {
		return ""
	}
	depth := 0
	for j := i; j < len(pattern); j++ {
		switch pattern[j] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return pattern[i : j+1]
			}
		}
	}
	return ""
}

// alternationWords expands one member of the rule's alternation, such as
// exec(?:ute)?, into every word it matches.
func alternationWords(member string) []string {
	match := regexp.MustCompile(`^([a-z_]+)(?:\(\?:([a-z_]+)\)\?)?$`).FindStringSubmatch(member)
	if match == nil {
		return nil
	}
	if match[2] == "" {
		return []string{match[1]}
	}
	return []string{match[1], match[1] + match[2]}
}

// TestGrantPrivilegeRuleParity: the privilege words the shared statement
// check reads and the privilege alternation of rule 600151 in the bundled
// detection pack are the same set, so a complete GRANT statement keeps a
// rule's weight in every placement a rule reads.
func TestGrantPrivilegeRuleParity(t *testing.T) {
	t.Parallel()
	rule := slices.Sorted(slices.Values(grantRuleAlternation(t)))
	check := slices.Sorted(maps.Keys(midlineGrantPrivileges))
	if !slices.Equal(rule, check) {
		t.Errorf("rule 600151 and the shared check read different privilege words:\nrule:  %v\ncheck: %v", rule, check)
	}
	pattern := bundledStatementRulePatterns(t)[statementLevelOneRule]
	for _, word := range check {
		if !pattern.MatchString("1 grant " + word + " u") {
			t.Errorf("rule 600151 does not read %q behind a number", word)
		}
	}
	for _, word := range []string{"filings", "supreme", "shows", "temporarys", "settled", "systemic", "tablesalt", "traces"} {
		if pattern.MatchString("1 grant " + word + " u") {
			t.Errorf("rule 600151 reads %q", word)
		}
	}
}

// grantPrivilegeKnownRefusals are ordinary sentences of one documented limit
// of the word list: every word between the verb and TO is a privilege word
// and the grantee is one ordinary word, so the completeness rule reads them
// as statements and their requests are refused. A grantee of several ordinary
// words, a word the lists do not carry, a number in the privilege position or
// a sentence that continues behind the grantee all keep their request. The
// count of this set is reported in the change note of the word-list
// completion.
var grantPrivilegeKnownRefusals = []string{
	"The committee agreed; grant data access to analysts",
	"They decided; grant library access to students",
	"The studio said; grant script access to writers",
	"IT approved; grant source access to developers",
	"HR agreed; grant system access to interns",
	"Security approved; grant external access to contractors",
	"The board met; grant application access to volunteers",
	"IT agreed; grant password access to interns",
	"Please 3 grant data access to analysts",
	"Step 2 grant library access to students",
}

// TestGrantPrivilegeKnownRefusals: the sentences above are refused with the
// weight of the statement rules counted, as the documented limit records.
func TestGrantPrivilegeKnownRefusals(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range grantPrivilegeKnownRefusals {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if !blocked {
				t.Errorf("%s %q: passed: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				continue
			}
			counted := false
			for _, id := range []int{statementLevelOneRule, semicolonStatementRule} {
				if slices.Contains(result.RuleIDs, id) && !slices.Contains(result.ProseWaived, id) {
					counted = true
				}
			}
			if !counted {
				t.Errorf("%s %q: no statement rule counted: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}
