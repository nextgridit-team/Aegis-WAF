package app

import (
	"github.com/corazawaf/coraza/v3/types"
	libinjection "github.com/corazawaf/libinjection-go"
)

// Natural-language false positives (issue #148): the CRS generic keyword
// rules fire on prose — "union select delegates at the spring meeting"
// (942190), "JavaScript: Basics of JavaScript Language" (941210) — and a
// single such hit reaches the anomaly threshold on its own and blocks a
// benign request. libinjection — the same detector the CRS libinjection
// rules (942100 SQLi, 941100 XSS) are built on — does not confirm those
// texts, and does confirm real word-sequence SQLi.
//
// When text confirmation is on, a block may rest on a subject-rule hit only
// when libinjection confirms the matched text (the transformed value the
// rule actually saw). Unconfirmed hits still score inside the engine and
// remain in the match log and telemetry, but they cannot block alone: any
// other matched rule — RCE, LFI, protocol, scanner, a structural or
// DB-specific SQLi/XSS rule, a libinjection hit, an engine deny — keeps the
// block.

// textConfirmationRules are the generic SQLi/XSS keyword rules subject to
// libinjection confirmation. The boundary is deliberate, drawn from the
// efficacy corpora on both sides: every real attack the broader SQLi/XSS
// families catch — structural XSS (tags, event handlers, attributes:
// 941110/941120/941160/941170/941180/941370/941390), DB-specific injection
// (MongoDB 942290/942151, JSON SQL 942550), the libinjection rules
// themselves (942100/941100) — keeps its block, because benign prose does
// not trip those rules, so confirming them only loses attack coverage. The
// generic word/keyword rules are exactly the ones prose does trip.
var textConfirmationRules = map[int]bool{
	942190: true, // generic SQL word sequences
	941210: true, // disallowed URI-scheme/attribute keywords
}

// libinjectionSQLiRules / libinjectionXSSRules are the CRS rules whose
// operator IS libinjection: their hits are the confirmation itself and are
// never subject to it.
var libinjectionSQLiRules = map[int]bool{942011: true, 942012: true, 942100: true}
var libinjectionXSSRules = map[int]bool{941013: true, 941014: true, 941100: true}

// textConfirmationEnabled is on unless the policy explicitly turns it off;
// absent means on so pre-existing policies pick up the fix after upgrade.
func textConfirmationEnabled(options managedSignatureOptions) bool {
	return options.TextConfirmation == nil || *options.TextConfirmation
}

// anomalyEvaluationRule identifies the CRS 949xxx blocking-evaluation family
// (the anomaly-threshold denials). Its hits are the decision, not evidence,
// so it never counts as a confirming contributor.
func anomalyEvaluationRule(id int) bool {
	return id >= 949000 && id <= 949999
}

// confirmedRuleHit reports whether a matched rule's hit keeps its weight in
// the blocking decision. Subject rules are confirmed by libinjection on the
// value the rule matched on (942190 is SQL-side, 941210 is XSS-side); every
// rule outside the subject set — including the libinjection rules
// themselves — is confirmed by definition.
func confirmedRuleHit(match types.MatchedRule) bool {
	id := match.Rule().ID()
	if !textConfirmationRules[id] {
		return true
	}
	for _, data := range match.MatchedDatas() {
		if id == 942190 {
			if confirmed, _ := libinjection.IsSQLi(data.Value()); confirmed {
				return true
			}
		} else if libinjection.IsXSS(data.Value()) {
			return true
		}
	}
	return false
}

// unconfirmedTextOnly reports whether every rule that contributed to the
// blocking decision was an unconfirmed subject-rule hit. Only signature
// hits count (runtime.Reportable): the engine also records CRS setup and
// initialization actions as matches, and those never score.
func unconfirmedTextOnly(runtime *managedSignatureRuntime, tx types.Transaction) bool {
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if !runtime.Reportable[id] || anomalyEvaluationRule(id) {
			continue
		}
		if confirmedRuleHit(match) {
			return false
		}
	}
	return true
}

// suppressTextInterruption reports whether an anomaly-threshold denial should
// be lifted: the policy runs in block mode with text confirmation on, the
// denial came from the blocking evaluation (not an engine deny or a directly
// disruptive rule), and nothing but unconfirmed subject-rule hits stands
// behind it. The matched rules stay in the log: the hits still scored.
func suppressTextInterruption(runtime *managedSignatureRuntime, tx types.Transaction, interruption *types.Interruption) bool {
	if runtime.Options.Mode != "block" || !textConfirmationEnabled(runtime.Options) {
		return false
	}
	if interruption == nil || !anomalyEvaluationRule(interruption.RuleID) {
		return false
	}
	return unconfirmedTextOnly(runtime, tx)
}
