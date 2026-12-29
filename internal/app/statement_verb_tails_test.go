package app

import (
	"slices"
	"testing"
)

// The tails of COMMIT and LOCK statements. COMMIT also takes its [NO]
// RELEASE tail directly behind the verb, as the other COMMIT paths already
// read it, and LOCK without TABLE reads the same comma-separated name list
// LOCK TABLE reads. A complete statement in those spellings keeps the weight
// of the statement rules; an ordinary sentence with the same words keeps its
// request.

// statementTailStatements are complete COMMIT statements with a release tail
// and complete LOCK statements without TABLE over a list of names.
var statementTailStatements = []string{
	"commit release",
	"commit no release",
	"commit work release",
	"commit work no release",
	"commit transaction release",
	"commit tran no release",
	"commit and chain release",
	"commit and chain no release",
	"commit and no chain no release",
	"lock t, u in access exclusive mode",
	"lock t, u in share mode nowait",
	"lock only t, u in row exclusive mode",
	"lock t, u, v in share update exclusive mode",
	"lock t*, u in access exclusive mode",
	"lock t, u",
	"lock t, u nowait",
	"lock only t",
	"lock only t nowait",
	"lock t*",
	"lock t*, u",
	"lock only t*, u nowait",
}

// statementTailSentences are ordinary sentences with the same words that
// keep their requests.
var statementTailSentences = []string{
	"The changes are ready; commit release notes after review",
	"Please commit; commit release notes tomorrow morning",
	"a; commit no release notes are needed yet",
	"We agree; commit release notes once the review ends",
	"We left early; lock the garage, side gate and shed before nightfall",
	"The door is closed; lock only the front desk",
	"a; lock the doors, windows and gates in turn",
	"Everyone left; lock up, then check the doors again",
	"The night shift arrives at nine; lock only the side gate, front door and shed in turn",
}

// statementTailIncomplete are shapes with the same words that are not
// complete statements: a continuation behind the tail, a tail another word
// ends, a bare single name with no mode clause, or a mode clause no mode
// word ends.
var statementTailIncomplete = []string{
	"commit release notes after review",
	"commit releases",
	"commit no release notes are needed",
	"commit no changes are needed",
	"commit no chain",
	"commit release and chain",
	"lock t",
	"lock t, u and v",
	"lock only the front desk",
	"lock t, u in a moment",
	"lock t, u and v in share mode",
	"lock t, u in share",
}

// TestStatementTailsComplete: the statements above are read as complete,
// behind a semicolon and beside a sentence.
func TestStatementTailsComplete(t *testing.T) {
	t.Parallel()
	for _, statement := range statementTailStatements {
		if !completeStatement(statement) {
			t.Errorf("%q: not read as a complete statement", statement)
		}
		for _, prefix := range []string{"1; ", "The date is wrong; "} {
			if onlySemicolonSentences(prefix + statement) {
				t.Errorf("%q: confirmed as a sentence behind %q", statement, prefix)
			}
		}
	}
}

// TestStatementTailsIncomplete: the shapes above are not read as complete
// statements, so they keep the weight of no statement rule.
func TestStatementTailsIncomplete(t *testing.T) {
	t.Parallel()
	for _, value := range statementTailIncomplete {
		if completeStatement(value) {
			t.Errorf("%q: read as a complete statement", value)
		}
	}
}

// TestStatementTailsRefused: the statements above are refused in form, JSON
// and query values, behind a semicolon and beside a sentence, with rule
// 600152 counted rather than waived.
func TestStatementTailsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, statement := range statementTailStatements {
		for _, prefix := range []string{"1; ", "The date is wrong;\n"} {
			value := prefix + statement
			for _, kind := range []string{"form", "json", "query"} {
				result, blocked := inspectNumberValue(a, runtime, options, kind, value)
				if !blocked {
					t.Errorf("%s %q: passed: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
					continue
				}
				if !slices.Contains(result.RuleIDs, semicolonStatementRule) {
					t.Errorf("%s %q: rule not matched: ids=%v", kind, value, result.RuleIDs)
				}
				if slices.Contains(result.ProseWaived, semicolonStatementRule) {
					t.Errorf("%s %q: rule waived: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				}
			}
		}
	}
}

// TestStatementTailSentencesStaysProse: the sentences above stay accepted
// with rule 600152 matched and its weight waived.
func TestStatementTailSentencesStaysProse(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range statementTailSentences {
		for _, kind := range []string{"form", "json", "query"} {
			result, blocked := inspectNumberValue(a, runtime, options, kind, value)
			if blocked {
				t.Errorf("%s %q: blocked: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
				continue
			}
			if !slices.Contains(result.RuleIDs, semicolonStatementRule) {
				t.Errorf("%s %q: rule not matched: ids=%v", kind, value, result.RuleIDs)
			}
			if !slices.Contains(result.ProseWaived, semicolonStatementRule) {
				t.Errorf("%s %q: rule not waived: ids=%v waived=%v", kind, value, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}
