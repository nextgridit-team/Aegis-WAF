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
