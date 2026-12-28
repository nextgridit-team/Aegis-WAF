package app

import (
	"slices"
	"testing"
)

// The grantees a GRANT statement can name behind TO, and the clauses that can
// follow them. A comma-separated grantee list and a quoted host-qualified
// grantee such as 'user'@'host' are statements a database accepts, so the
// completeness rule reads them; a grantee of several ordinary words is not a
// statement and keeps its request.

// granteeStatements are complete GRANT statements in the grantee spellings
// the supported databases accept.
var granteeStatements = []string{
	"grant all on db.* to u, v",
	"grant all on x to 'u'@'h'",
	"grant all on x to u@h",
	"grant all on x to 'u'@h",
	"grant all on x to u, 'v'@'h', w@y",
	"grant role to u1, u2",
	"grant all on x to y as z",
	"grant all on *.* to u identified by 'pw'",
	"grant all on x to y with grant option",
	"grant select, insert on t to u, v",
	"grant all privileges on db.t to x, y",
	"grant all on x to u with admin option",
	"grant all on x to y with grant option as z",
	"grant all on db.* to u with max_queries_per_hour 90",
	"grant all on *.* to u with max_user_connections 5 max_queries_per_hour 90",
	"grant all on db.* to u with grant option max_queries_per_hour 90",
	"grant all on x to u as root with role all",
	"grant all on x to u as root with role default",
	"grant all on x to u as root with role r1, r2",
	"grant all on x to u as root with role all except r1, r2",
	"grant all on x to u as domain\\user",
	"grant all on x to u as [domain\\user]",
	"grant all on db.* to u identified by password 'hash'",
	"grant all on db.* to u identified by 'pw', v",
	"grant all on *.* to u identified via unix_socket",
	"grant all on *.* to u identified via pam using 'pw'",
	"grant all on *.* to u identified with pam by 'pw'",
	"grant all on *.* to u identified via pam using password('pw')",
	"grant all on *.* to u identified via unix_socket or pam",
	"grant all on x to u require ssl",
	"grant all on x to u require none",
	"grant all on x to u require x509 issuer 'cn'",
	"grant all on x to u require cipher 'a' and subject 'b'",
	"grant all on x to u granted by root",
	"grant all on x to u with grant option granted by root",
	"grant role to u with inherit true",
	"grant role to u with set false",
	"grant role to u with admin true",
	"grant role to u with inherit option",
	"grant role to u with admin option, inherit false",
	"grant role to u with admin option, inherit false, set true",
	"grant role to u with set true, admin option",
	"grant role to group u",
	"grant role to group u, v",
	"grant role to u, group v",
	"grant role to group 'u'",
	"grant all on x to u granted by group root",
	"grant role to u granted by group root",
	"grant role to group u with admin option, inherit false",
	"grant role to group u granted by group root",
}

// granteeSentences are ordinary sentences with the same words that keep their
// requests: a grantee of several ordinary words, a word the privilege lists
// do not carry behind the verb, or text that continues behind the grantee.
var granteeSentences = []string{
	"grant awards to the winners",
	"grant research funds to the graduate students",
	"grant badges on arrival to the whole team",
	"grant passes on demand to members, visitors and staff",
	"grant relief funds on application to each family",
	"grant the team access to the calendar",
	"grant set menus to large groups",
	"grant them a wish",
	"grant research funding to the group",
	"grant parking permits to the people who asked",
	"grant system access to interns as of Monday",
	"grant library access to students with thanks",
	"grant script access to writers as needed for the project",
	"grant data access to analysts as requested by the committee",
	"grant source access to developers with pleasure",
	"grant application access to volunteers as of this morning",
	"grant property access to tenants as of the first of the month",
	"grant query access to analysts as approved by the board",
	"grant data access to analysts granted by the committee",
	"grant data access to analysts, require a review first",
	"grant script access to writers with sincere thanks",
	"grant data access to analysts with admin option, more thanks to come",
	"grant library access to the group, with thanks",
}

// TestGranteeStatementsComplete: a GRANT statement with a comma-separated
// grantee list, a quoted host-qualified grantee or a grantor clause is read as
// one complete statement, behind a semicolon and behind a number.
func TestGranteeStatementsComplete(t *testing.T) {
	t.Parallel()
	for _, statement := range granteeStatements {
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

// TestGranteeStatementsRefused: the same statements are refused in form,
// JSON and query values, behind a number, behind words on the same line and
// behind a semicolon, with a statement rule counted rather than waived.
func TestGranteeStatementsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, statement := range granteeStatements {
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

// TestGranteeSentencesStaysProse: ordinary sentences with the same words
// keep their request in form, JSON and query values.
func TestGranteeSentencesStaysProse(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range granteeSentences {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, "We agree; "+value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestGranteeMixedHostSpellings: a host-qualified grantee counts in every
// quoting of its two parts, and a host separator with no host behind it does
// not.
func TestGranteeMixedHostSpellings(t *testing.T) {
	t.Parallel()
	for _, statement := range []string{
		"grant all on x to u@'h'",
		"grant all on x to 'u'@h",
		"grant all on x to 'u'@'h'",
		"grant all on x to u@h",
		"grant all on x to 'u'@%, 'v'@localhost",
	} {
		if !completeStatement(statement) {
			t.Errorf("%q: not read as a complete statement", statement)
		}
	}
	for _, value := range []string{
		"grant all on x to u@",
		"grant all on x to 'u'@",
	} {
		if completeStatement(value) {
			t.Errorf("%q: read as a complete statement", value)
		}
	}
}

// TestGranteeClauseOperands: every clause behind the grantees reads its own
// operand, so a tail that is not one of the documented clause spellings does
// not complete the statement.
func TestGranteeClauseOperands(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"grant all on x to y as z w",
		"grant all on x to y with anything at all here",
		"grant all on x to u with",
		"grant all on x to u with grant",
		"grant all on x to u with grant options",
		"grant all on x to u with max_queries_per_hour",
		"grant all on x to u with max_queries_per_hour many",
		"grant all on x to u identified",
		"grant all on x to u identified by",
		"grant all on x to u identified by password",
		"grant all on x to u identified via",
		"grant all on x to u as",
		"grant all on x to u as root with role",
		"grant all on x to u as [domain\\user",
		"grant role to u with admin option,",
		"grant role to u with admin option, and more",
		"grant role to u with admin option, inherit",
		"grant role to u with admin option, inherit false,",
		"grant role to group u with admin option, inherit",
	} {
		if completeStatement(value) {
			t.Errorf("%q: read as a complete statement", value)
		}
	}
}

// granteeGroupResidues are ordinary sentences whose grantee stands behind
// the GROUP keyword of a role specification as one ordinary word: that word
// reads as the grantee's name, the same documented limit the word list
// records for a grantee of one ordinary word, so their requests are refused.
var granteeGroupResidues = []string{
	"We agree; grant data access to group analysts",
	"The board met; grant library access to group members",
	"They decided; grant role to group leaders",
}

// TestGranteeGroupResidues: the sentences above are refused with the weight
// of the statement rules counted, as the documented limit records.
func TestGranteeGroupResidues(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range granteeGroupResidues {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if !blocked {
				t.Errorf("%s %q: passed: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				continue
			}
			counted := false
			for _, id := range []int{semicolonStatementRule, statementLevelOneRule} {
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

// granteeGrantorResidues are ordinary sentences whose continuation behind
// the grantee is one word behind AS: that one word reads as the grantor's
// name, the same documented limit the word list records for a grantee of one
// ordinary word, so their requests are refused.
var granteeGrantorResidues = []string{
	"We agree; grant script access to writers as needed",
	"The board met; grant data access to analysts as requested",
	"HR approved; grant system access to interns as directed",
}

// TestGranteeGrantorResidues: the sentences above are refused with the
// weight of the statement rules counted, as the documented limit records.
func TestGranteeGrantorResidues(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range granteeGrantorResidues {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if !blocked {
				t.Errorf("%s %q: passed: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				continue
			}
			counted := false
			for _, id := range []int{semicolonStatementRule, statementLevelOneRule} {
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
