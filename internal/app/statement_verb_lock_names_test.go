package app

import (
	"slices"
	"testing"
)

// Target names of LOCK statements. A target may be schema-qualified, with
// quoted parts, and a quoted name can start the short form. A complete
// statement in those spellings keeps the weight of the statement rules; an
// ordinary sentence with the same words keeps its request.

// lockTargetStatements are complete LOCK statements whose target names are
// schema-qualified or quoted, in every form of the verb.
var lockTargetStatements = []string{
	"lock schema.t, u in access exclusive mode",
	"lock schema.t in share mode",
	"lock only schema.t, u in row exclusive mode",
	"lock db.schema.t in share update exclusive mode",
	"lock schema.t*, u in share mode",
	"lock table schema.t, u",
	"lock table schema.t in access exclusive mode",
	"lock only schema.t in share mode",
	"lock tables schema.t read",
	"lock tables schema.t read, u write",
	"lock tables schema.t as x read",
	`lock "t", u in share mode`,
	`lock "t" in access exclusive mode`,
	"lock `t` in share mode",
	`lock schema."t" in share mode`,
	`lock "schema".t, u in share mode`,
	`lock "schema"."t" in share mode`,
}

// lockTargetSentences are ordinary sentences with the same words that keep
// their requests.
var lockTargetSentences = []string{
	"We left early; lock the garage, side gate and shed before nightfall",
	"a; lock \"the shed\", gate and fence before dark",
	"a; lock it. In a moment we left",
	"He wrote; lock db.cfg in the drawer before leaving",
}

// lockTargetIncomplete are shapes with the same words that are not complete
// statements: a continuation behind the names, a mode clause no mode word
// ends, a list another word breaks, a name a lone dot trails, or a single
// name with nothing behind it.
var lockTargetIncomplete = []string{
	"lock schema.t, u in a moment",
	"lock schema.t, u in share",
	"lock schema.t and u in share mode",
	`lock "t" in a moment`,
	"lock t., u in share mode",
	"lock schema.t",
}

// TestLockTargetNamesComplete: the statements above are read as complete,
// behind a semicolon and beside a sentence.
func TestLockTargetNamesComplete(t *testing.T) {
	t.Parallel()
	for _, statement := range lockTargetStatements {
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

// TestLockTargetNamesIncomplete: the shapes above are not read as complete
// statements, so they keep the weight of no statement rule.
func TestLockTargetNamesIncomplete(t *testing.T) {
	t.Parallel()
	for _, value := range lockTargetIncomplete {
		if completeStatement(value) {
			t.Errorf("%q: read as a complete statement", value)
		}
	}
}

// TestLockTargetNamesRefused: the statements above are refused in form, JSON
// and query values, behind a semicolon and beside a sentence, with rule
// 600152 counted rather than waived.
func TestLockTargetNamesRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, statement := range lockTargetStatements {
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

// TestLockTargetSentencesStayProse: the sentences above stay accepted with
// rule 600152 matched and its weight waived.
func TestLockTargetSentencesStayProse(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range lockTargetSentences {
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
