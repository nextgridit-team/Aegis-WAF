package app

import (
	"regexp"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Statements behind a number (issue #518), shared by every exception that can
// leave out the weight of one of the SQLi rules of the family.
//
// Rule 942360 reads Create, Select, Update and similar verbs behind a number,
// a list marker or an empty line as the beginning of an SQL statement. The
// sentence exception (isProse, prose_confirmation.go) and the list exception
// (isListText, structured_text.go) also leave out the weight of the other SQLi
// rules on a value of plain words, so a statement made of plain words passed
// them both. Every exception that can leave out the weight of one of these
// rules asks statementWaivable, so they cannot differ again. When in doubt the
// weight counts.
//
// The verbs that 942360 itself matches are judged by onlyVerbItems
// (statement_verbs.go for tasks and list_verb_items.go for short list items):
// the weight is left out only when every such verb is a task such as
// "1. Create an account" or a short list item such as "* Update translations",
// and none can begin a statement. The other SQLi rules also read verbs that
// 942360 does not name, such as GRANT or SHUTDOWN; on them a value that begins
// a statement behind a number is never waived.

// statementStart is a verb that can begin an SQL statement behind a number,
// a list marker or an empty line, on one value or on a later line.
var statementStart = regexp.MustCompile(`(?ism)^(?:json\.)?[^a-z_]+(?:alter|backup|call|create|delete|desc|drop|exec(?:ute)?|grant|insert|load|merge|rename|replace|restore|revoke|select|shutdown|truncate|union|update|use)\b`)

// statementFamilyRule reports whether a rule is one of the SQLi rules of the
// family that the prose and list exceptions leave out.
func statementFamilyRule(id int) bool {
	return id >= 942000 && id < 943000 && proseConfirmable(id)
}

// statementDecisionRule reports whether a rule reads a statement verb at a
// place a number, list marker, line sign or words before a number can put it:
// 942360 and the detection pack rules 600140, 600150 and 600151. They are
// waived only when every verb they read is a task or a short list item.
func statementDecisionRule(id int) bool {
	return id == statementRule || id == statementLineRule || id == statementAfterWordsRule || id == statementLevelOneRule
}

// statementWaivable reports whether an exception may leave out the weight of
// rule id on the matched value: only when no verb at a place the rule matches
// can begin a statement. It is the one decision every exception asks, so none
// can waive this rule differently again. Values of the argument are checked
// as a whole, like the prose and task checks. The semicolon statement rule
// answers through its own decision (semicolon_statements.go).
func (w *waiverContext) statementWaivable(state plugintypes.TransactionState, id int, data types.MatchData) bool {
	if !w.modes.prose || !statementFamilyRule(id) && !statementDecisionRule(id) && id != semicolonStatementRule {
		return true
	}
	if id == semicolonStatementRule {
		return w.semicolonStatementWaivable(state, data)
	}
	name := data.Variable().Name()
	if xmlMatchVariable(name) {
		return statementWaivableValue(id, data.Value())
	}
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return true
	}
	if w.structured == nil {
		w.structured = structuredArguments{}
	}
	if w.structured.all(state, data, "verbs", onlyVerbItems) {
		return true
	}
	return !statementDecisionRule(id) && w.structured.all(state, data, "numbers", noStatementStart)
}

// statementWaivableValue reports whether the weight of rule id may be left out
// for one value: onlyVerbItems for the statement rules, and for the other SQLi
// rules no verb that begins a statement behind a number or at the start of a line.
func statementWaivableValue(id int, value string) bool {
	if onlyVerbItems(value) {
		return true
	}
	return !statementDecisionRule(id) && noStatementStart(value)
}

// noStatementStart reports whether a value holds no verb that can begin an SQL
// statement behind a number or at the start of a line.
func noStatementStart(value string) bool {
	if len(value) > statementMaxBytes || !utf8.ValidString(value) {
		return false
	}
	return !statementStart.MatchString(value)
}
