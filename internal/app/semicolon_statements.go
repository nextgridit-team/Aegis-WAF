package app

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Complete statements behind a semicolon (issue #602), part of structured
// text confirmation.
//
// CRS 942350 reads a verb behind a semicolon only when white space separates
// the words of the statement, and GRANT, EXEC, MERGE, BACKUP, USE, SHUTDOWN
// and WAITFOR DELAY run no level-1 rule behind a semicolon at all. A complete
// statement behind a semicolon therefore passed in some spellings.
//
// Detection pack rule 600152 reads a statement verb behind a semicolon with
// any mix of white space and SQL comments between the words, in any spelling
// the transformation of the rule decodes. The shared statement check of
// statement_midline_shape.go, which already treats a comment as a separator,
// then decides whether the text behind the semicolon is a complete statement
// that a database would accept, and nothing but a further clause of that
// statement, a semicolon, a comment or the end of the value follows. A verb
// with an object word alone is not complete, so an ordinary sentence with a
// semicolon keeps its request. Where the check cannot tell ordinary text
// from a statement the weight does not count; when in doubt the weight
// counts, and so it does for every value the rule read but the check cannot
// see as it was sent, such as text that still carries percent encoding.

// semicolonStatementRule is the detection pack rule for a statement verb
// behind a semicolon, read with any separators between the words.
const semicolonStatementRule = 600152

// semicolonStatementGap is the separators that can stand between a semicolon
// and the verb behind it, and between the words of the statement: white
// space, a line comment (-- or # to the end of its line) and a block comment.
// The pattern of rule 600152 in rules/community/detections/
// semicolon-statements.conf is the same, so the rule matches every place the
// check reads.
var semicolonStatementGap = `(?:[\s\x0b]|--[^\n]*|#[^\n]*|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)*`

var (
	// semicolonStatementVerb finds a statement verb behind a semicolon. The
	// statement reader judges the text behind every semicolon it names.
	semicolonStatementVerb = regexp.MustCompile(`(?i);` + semicolonStatementGap + `(?:alter|backup|create|delete|drop|exec|execute|grant|insert|load|merge|rename|select|shutdown|truncate|union|update|use|waitfor)\b`)
	// semicolonStatementEncoded finds percent encoding, which the rule decodes
	// before it matches and the check reads as it was sent.
	semicolonStatementEncoded = regexp.MustCompile(`(?i)%(?:[0-9a-f]{2}|u)`)
)

// onlySemicolonSentences reports whether a value has a statement verb behind
// a semicolon, and none of them begins a complete statement (issue #602). It
// is the decision statementWaivable and waiveStructured ask for rule 600152:
// the weight of the rule is left out only when every verb behind a semicolon
// begins ordinary text, so an ordinary sentence such as "The date is wrong;
// update it." keeps its request while a complete statement behind a
// semicolon, whatever separates its words, keeps the weight of every rule
// that read it.
func onlySemicolonSentences(value string) bool {
	if len(value) > statementMaxBytes || !utf8.ValidString(value) {
		return false
	}
	value = strings.ReplaceAll(value, "+", " ") // as the rule does
	if semicolonStatementEncoded.MatchString(value) {
		return false // the rule may read text the check cannot see
	}
	verbs := semicolonStatementVerb.FindAllStringSubmatchIndex(value, -1)
	for _, verb := range verbs {
		if completeStatement(value[verb[0]+1:]) {
			return false
		}
	}
	return len(verbs) > 0
}

// semicolonStatementWaivable reports whether another exception may leave out
// the weight of rule 600152 on the matched value: only when no verb behind a
// semicolon begins a complete statement. A complete statement keeps the
// weight of the rule whatever another exception would decide, as for the
// statement rules behind a number (statement_waiver.go).
func (w *waiverContext) semicolonStatementWaivable(state plugintypes.TransactionState, data types.MatchData) bool {
	if xmlMatchVariable(data.Variable().Name()) {
		return onlySemicolonSentences(data.Value())
	}
	if name := data.Variable().Name(); name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return true
	}
	if w.structured == nil {
		w.structured = structuredArguments{}
	}
	return w.structured.all(state, data, "semicolons", onlySemicolonSentences)
}

// semicolonStatementWaived reports whether the weight of rule 600152 is left
// out on the matched value: an argument only when every value under its name
// is a sentence with a verb behind a semicolon and none begins a complete
// statement, and a value of a parsed XML document when the same check
// confirms it, as for the sentence verbs of 942350.
func (w *waiverContext) semicolonStatementWaived(state plugintypes.TransactionState, data types.MatchData) bool {
	if xmlMatchVariable(data.Variable().Name()) {
		return onlySemicolonSentences(data.Value())
	}
	if w.structured == nil {
		w.structured = structuredArguments{}
	}
	return w.structured.all(state, data, "semicolons", onlySemicolonSentences)
}
