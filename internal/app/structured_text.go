package app

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	libinjection "github.com/corazawaf/libinjection-go"
)

// Structured text confirmation (issue #232) extends prose confirmation to two
// shapes of ordinary text that its single-line check does not recognise:
//
//   - Lists and notes: several lines of prose, each optionally behind a list
//     or checkbox marker. Only the regex SQLi and XSS rules are waived, as for
//     prose, and libinjection has to clear every line and the whole value, with
//     and without its markers.
//   - Boolean searches: (cat OR dog) AND food NOT "grain free". libinjection
//     reports the shape itself (942100), so its verdict cannot be the check.
//     The SQLi rules are waived only when the grammar shows that the value
//     cannot be part of a valid SQL statement; see isBooleanSearch.
//
// Tasks and steps such as "2. Create an account (free)" are the third shape
// (issue #429); see statement_verbs.go. Only 942360 and detection pack rule
// 600140 are waived on them.
//
// Short list items such as "* Update translations" are in list_verb_items.go
// (issue #490). Only 942360 and detection pack rule 600140 are waived on
// them. Tasks and short list items answer through the shared statement
// decision of statement_waiver.go (#518).
//
// Words such as confirm in front of a remark in parentheses (issue #459) are in
// script_words.go. Only 941390 is waived on them.
//
// Words such as user in front of a remark in parentheses are in
// function_words.go (issue #452).
//
// Sentences with a verb behind a semicolon beside complete statements behind
// one are in semicolon_verbs.go (issue #445) and semicolon_statements.go
// (issue #602). CRS 942350 and detection pack rule 600152 are waived on them.

const (
	// searchMaxBytes and searchMaxTokens bound a Boolean search.
	searchMaxBytes  = 1024
	searchMaxTokens = 64
	// listMaxLines bounds the lines of a list; proseMaxBytes bounds its size.
	listMaxLines = 200
)

var (
	// listMarker is one list marker: "- ", with an optional checkbox.
	listMarker = regexp.MustCompile(`^ {0,8}- (?:\[[ xX]\] )?`)
	// listWords is a line of words and sentence punctuation.
	listWords = regexp.MustCompile(`^[\p{L}\p{N}]+(?:[ ,.!?:]+[\p{L}\p{N}]+)*[ ,.!?:]*$`)
	// searchToken is one token of a Boolean search with the blanks after it: a
	// parenthesis, a quoted phrase of two or more words, or a word. Words are
	// ASCII, so no character can turn into a keyword when a database converts
	// the value to another character set.
	searchToken = regexp.MustCompile(`^(?:[()]|"[A-Za-z][A-Za-z0-9]+(?: [A-Za-z][A-Za-z0-9]+)+"|[A-Za-z][A-Za-z0-9]+) *`)
)

// searchReserved lists the words that a Boolean search must not use as a
// term: SQL operators and the keywords that can stand directly before or
// after NOT, or between two string literals, in a valid statement.
var searchReserved = wordSet(`
	all alter analyze and any array as asc assert at begin between binary by
	call case cast check collate commit convert create cross cube current
	cursor database declare default deferrable delete desc describe distinct
	distinctrow div do drop else elseif elsif end escape except exec execute
	exists explain false fetch filter for from full glob grant group grouping
	having if ignore ilike in index indexed inner insert intersect interval
	into is isnull join key lateral left like limit limited lock match member
	merge minus mod natural new not notnull null nulls of offset old on only
	operator or order outer over overlaps partition perform print prior
	procedure raise recursive regexp rename replace return returning returns
	revoke right rlike rollback rollup row rows select separator set similar
	some sounds start straight table then to top trigger true truncate uescape
	union unique unknown until update using uuid value values when where while
	window with within without xor`)

// wordSet builds a lookup set from words separated by white space.
func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(words) {
		set[word] = true
	}
	return set
}

// isListText reports whether a value is prose spread over several lines, with
// or without list markers, that libinjection does not classify as SQLi or XSS.
// A marker is subtraction in SQL and can hide an injection from libinjection,
// so the text has to be clear without its markers too. The check therefore
// accepts no word sequence that isProse would refuse on a single line.
func isListText(value string) bool {
	if len(value) > proseMaxBytes || !strings.Contains(value, "\n") {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	if len(lines) > listMaxLines {
		return false
	}
	for i, line := range lines {
		lines[i] = line[len(listMarker.FindString(line)):]
		if strings.TrimSpace(lines[i]) != "" && !isListLine(lines[i]) {
			return false
		}
	}
	return !injectionConfirmed(value) && !injectionConfirmed(strings.Join(lines, " "))
}

// isListLine reports whether one line, without its marker, is plain words that
// libinjection clears.
func isListLine(line string) bool {
	return listWords.MatchString(line) && !injectionConfirmed(line)
}

// injectionConfirmed reports whether libinjection classifies a value as SQLi
// or XSS.
func injectionConfirmed(value string) bool {
	if sqli, _ := libinjection.IsSQLi(value); sqli {
		return true
	}
	return libinjection.IsXSS(value)
}

// booleanSearch is the state of the Boolean search grammar.
type booleanSearch struct {
	depth     int
	operand   bool // the previous token ended an operand
	exclusion bool // an operand was directly followed by NOT
	afterNot  bool // the previous token was NOT
}

// next consumes one token and reports whether the grammar allows it.
func (s *booleanSearch) next(token string) bool {
	afterNot := s.afterNot
	s.afterNot = false
	switch token {
	case "(":
		s.depth++
		return !s.operand
	case ")":
		s.depth--
		return s.operand && s.depth >= 0
	case "AND", "OR":
		allowed := s.operand
		s.operand = false
		return allowed
	case "NOT":
		s.exclusion = s.exclusion || s.operand
		s.operand, s.afterNot = false, true
		return !afterNot
	}
	allowed := !s.operand
	s.operand = true
	return allowed && !reservedTerm(token)
}

// reservedTerm reports whether a word, or any word of a quoted phrase, is in
// searchReserved.
func reservedTerm(token string) bool {
	for _, word := range strings.Fields(strings.Trim(token, `"`)) {
		if searchReserved[strings.ToLower(word)] {
			return true
		}
	}
	return false
}

// isBooleanSearch reports whether a value is a Boolean search that cannot be
// part of a valid SQL statement, wherever an application places it:
//
//   - Outside quotes, or inside single quotes that another value has broken:
//     at least one operand is directly followed by NOT and another operand.
//     SQL allows NOT after an operand only before keywords such as LIKE or
//     NULL, and those are in searchReserved.
//   - Inside double quotes: the phrases become code and the rest becomes
//     strings. Two or more plain words between two strings are not valid.
//   - Inside intact single quotes: the grammar has no single quote.
//
// It also has no comment, semicolon, backslash or arithmetic operator, so the
// value cannot hide the part that is invalid. A search without an exclusion,
// such as (id OR id) AND id, is valid SQL and is not accepted.
func isBooleanSearch(value string) bool {
	value = strings.Trim(value, " ")
	if value == "" || len(value) > searchMaxBytes {
		return false
	}
	state := booleanSearch{}
	for count := 0; value != ""; count++ {
		token := searchToken.FindString(value)
		if token == "" || count == searchMaxTokens || !state.next(strings.TrimRight(token, " ")) {
			return false
		}
		if value = value[len(token):]; !searchBoundary(token, value) {
			return false
		}
	}
	return state.depth == 0 && state.operand && state.exclusion
}

// searchBoundary reports whether a token is separated from the text after it:
// by a blank, a parenthesis or the end of the value.
func searchBoundary(token, rest string) bool {
	return rest == "" || strings.HasSuffix(token, " ") || token == "(" || rest[0] == ')'
}

// structuredArguments remembers, per matched argument, whether all its raw
// values pass a check, so that a repeated parameter is parsed only once.
type structuredArguments map[string]bool

// all reports whether the matched variable is a request argument and accept
// holds for every raw value it has. kind names the check in the memo.
func (m structuredArguments) all(state plugintypes.TransactionState, data types.MatchData, kind string, accept func(string) bool) bool {
	name := data.Variable().Name()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return false
	}
	key := kind + " " + name + ":" + data.Key()
	if known, ok := m[key]; ok {
		return known
	}
	keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
	if !ok {
		return false
	}
	values := literalArgumentValues(keyed, data.Key())
	accepted := len(values) > 0
	for _, value := range values {
		accepted = accepted && accept(value)
	}
	m[key] = accepted
	return accepted
}

// searchConfirmable reports whether a rule's weight can be waived on a
// confirmed Boolean search: libinjection's SQLi rule and the SQLi regex rules.
func searchConfirmable(id int) bool {
	return id == 942100 || id > 942000 && id < 943000 && proseConfirmable(id)
}

// waiveStructured removes the weight of one matched value when it is a list or
// a Boolean search.
func (w *waiverContext) waiveStructured(state plugintypes.TransactionState, id int, data types.MatchData, weight int) {
	if !w.modes.structured {
		return
	}
	switch {
	case functionWordRule(id) && w.structured.all(state, data, strconv.Itoa(id), onlyFunctionWords(w.modes.files, id)):
		w.removed += weight
		w.prose.add(id)
	case proseConfirmable(id) && w.structured.all(state, data, "list", isListText):
		w.removed += weight
		w.prose.add(id)
	case statementDecisionRule(id) && w.structured.all(state, data, "verbs", onlyVerbItems):
		w.removed += weight
		w.prose.add(id)
	case id == stackedRule && w.structured.all(state, data, "clauses", onlySentenceVerbs):
		w.removed += weight
		w.prose.add(id)
	case id == semicolonStatementRule && w.semicolonStatementWaived(state, data):
		w.removed += weight
		w.prose.add(id)
	case searchConfirmable(id) && w.structured.all(state, data, "search", isBooleanSearch):
		w.removed += weight
		w.search.add(id)
	case id == scriptCallRule && w.structured.all(state, data, "script", onlyScriptWords(w.modes.files)):
		w.removed += weight
		w.prose.add(id)
	}
}

// normalizeStructuredText defaults the option to on and rejects values other
// than on and off.
func normalizeStructuredText(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, refused("prose confirmation of structured text must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.prose_confirmation_structured", Received: value, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
}

// structuredText reports whether structured text confirmation is active: it
// needs prose confirmation.
func (o managedSignatureOptions) structuredText() bool {
	return o.ProseConfirmation == "on" && o.ProseStructured == "on"
}
