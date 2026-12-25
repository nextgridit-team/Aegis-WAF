package app

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Function calls in automation expressions (issue #484), part of prose
// confirmation. Automation rules call ordinary text functions, such as
// trim(message), lower(email) or concat(name, ' <', email, '>'). libinjection
// (942100) reads every call as SQL, and CRS 942151 reads the names of the
// functions that are also SQL functions as SQL calls, so a test of a rule is
// refused at the default threshold.
//
// The weight of those two rules on a request argument is not counted when
// every value of the argument is one function-call expression:
//
//   - Only functions from a fixed list of ordinary text functions are called.
//     They compute a value from their arguments and do not read or change the
//     session or the server. Unknown names and functions with an effect, such
//     as sleep, benchmark or load_file, stay counted.
//   - Every argument is a plain identifier, a safe single-quoted text, a
//     number or a nested call of the same kind. A text holds no quote,
//     backslash, escape, comment sign, semicolon, parenthesis or SQL keyword.
//     An identifier that stands for a credential or names a system table or
//     column (expression_sensitive_names.go, issue #542) stays counted.
//   - A comparison is accepted only between a call and a number, such as
//     length(message) > 20. Comparisons of a call with a field or a text, two
//     fields, two numbers and any boolean operator stay counted.
//   - The whole value is that one call or comparison: nothing may stand in
//     front of or behind it, so a subquery, a quoted SQL fragment, a comment,
//     a second statement or an escaped quote cannot hide there.
//
// The check is bounded: at most 4 KiB per argument, 16 nested calls, 64 calls,
// 256 operands and 512 bytes in one text. Such a value is a single expression
// of pure text functions; it holds no statement, no separator and no quote
// that could end a string, so it cannot change what SQL a database runs.

const (
	// expressionMaxBytes bounds all values of an argument.
	expressionMaxBytes = 4 << 10
	// expressionMaxDepth bounds nested calls.
	expressionMaxDepth = 16
	// expressionMaxCalls bounds calls in one value.
	expressionMaxCalls = 64
	// expressionMaxTokens bounds operands in one value.
	expressionMaxTokens = 256
	// expressionMaxArgs bounds arguments of one call.
	expressionMaxArgs = 32
	// expressionMaxLiteralBytes bounds one single-quoted text.
	expressionMaxLiteralBytes = 512
	// expressionUnsafeChars are characters that begin an escape, a comment or
	// a string in SQL and never belong to a confirmed expression outside its
	// safe text literals: double quote, backtick, semicolon, backslash, hash
	// and percent sign.
	expressionUnsafeChars = "\"`;\\#%"
	// expressionTextChars are the punctuation characters accepted in a text
	// literal, beside letters, digits, spaces and tabs.
	expressionTextChars = " \t.,:!?<>-_/&@*€£°–—"
)

var (
	// expressionName matches an identifier or a function name.
	expressionName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*`)
	// expressionNumber matches a plain decimal number.
	expressionNumber = regexp.MustCompile(`^[0-9]{1,15}(?:\.[0-9]{1,15})?`)
	// expressionWords finds the words of a text literal.
	expressionWords = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	// expressionOperators are the comparison signs accepted at the top level,
	// longest first so that ">=" is read before ">".
	expressionOperators = []string{">=", "<=", "!=", "<>", "==", "=", ">", "<"}
)

// expressionFunctions lists the ordinary text functions an automation
// expression may call. Each computes a value from its arguments; none reads or
// changes the session, the server, the file system or the clock. Names that
// are SQL functions with an effect, and unknown names, are left out.
var expressionFunctions = wordSet(`
	char_length character_length charindex coalesce concat concat_ws ends_with
	ifnull initcap instr lcase left len length locate lower ltrim mid nullif
	position replace reverse right split_part starts_with substring trim upper
	ucase`)

// expressionKind distinguishes the operands the parser reads.
type expressionKind int

const (
	expressionInvalid expressionKind = iota
	expressionCall
	expressionNumeric
	expressionString
	expressionIdentifier
)

// expressionArguments remembers, per request, whether all raw values of a
// matched argument are function-call expressions, so a repeated parameter is
// checked once.
type expressionArguments map[proseVerdict]bool

// expressionArgument reports whether all values of the matched argument are
// function-call expressions, for the two rules they trip. The verdict on an
// argument is remembered.
func (w *waiverContext) expressionArgument(state plugintypes.TransactionState, id int, data types.MatchData) bool {
	if id != sqlDetectorRule && id != sqlFunctionRule {
		return false
	}
	if state == nil {
		return false
	}
	if w.expressions == nil {
		w.expressions = expressionArguments{}
	}
	argument := proseVerdict{name: data.Variable().Name(), key: data.Key()}
	verdict, known := w.expressions[argument]
	if !known {
		verdict = onlyFunctionCallExpressions(argumentValues(state, data))
		w.expressions[argument] = verdict
	}
	return verdict
}

// onlyFunctionCallExpressions reports whether there is a value and every value
// is one function-call expression.
func onlyFunctionCallExpressions(values []string) bool {
	total := 0
	for _, value := range values {
		if total += len(value); total > expressionMaxBytes || !isFunctionCallExpression(value) {
			return false
		}
	}
	return len(values) > 0
}

// isFunctionCallExpression reports whether a value is one function call, or one
// comparison between a call and a number, and nothing else.
func isFunctionCallExpression(value string) bool {
	if !expressionValueOK(value) {
		return false
	}
	parser := expressionParser{rest: strings.Trim(value, " 	")}
	if parser.rest == "" {
		return false
	}
	first, ok := parser.operand()
	if !ok {
		return false
	}
	parser.skipBlank()
	if parser.rest == "" {
		return first == expressionCall
	}
	if !parser.comparison() {
		return false
	}
	parser.skipBlank()
	second, ok := parser.operand()
	parser.skipBlank()
	if !ok || parser.rest != "" {
		return false
	}
	return expressionComparison(first, second)
}

// expressionValueOK reports whether a value is text of bounded size.
func expressionValueOK(value string) bool {
	return len(value) > 0 && len(value) <= expressionMaxBytes && utf8.ValidString(value) && !expressionUnsafe(value)
}

// expressionComparison reports whether two operands form an accepted
// comparison: one function call against one number.
func expressionComparison(first, second expressionKind) bool {
	return first == expressionCall && second == expressionNumeric ||
		first == expressionNumeric && second == expressionCall
}

// expressionUnsafe reports whether a value holds a character or sequence that
// begins a quote, a comment or an escape in SQL.
func expressionUnsafe(value string) bool {
	if strings.ContainsAny(value, expressionUnsafeChars) || strings.Contains(value, "--") ||
		strings.Contains(value, "/*") || strings.Contains(value, "*/") {
		return true
	}
	for _, r := range value {
		if unicode.IsControl(r) && r != '\t' {
			return true
		}
	}
	return false
}

// expressionParser reads one expression from left to right.
type expressionParser struct {
	rest                 string
	depth, calls, tokens int
}

// skipBlank drops spaces and tabs in front of the next token.
func (p *expressionParser) skipBlank() {
	p.rest = strings.TrimLeft(p.rest, " \t")
}

// operand reads one call, identifier, number or single-quoted text.
func (p *expressionParser) operand() (expressionKind, bool) {
	p.skipBlank()
	if p.rest == "" || p.tokens >= expressionMaxTokens {
		return expressionInvalid, false
	}
	p.tokens++
	switch p.rest[0] {
	case '\'':
		return expressionString, p.literal()
	case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return expressionNumeric, p.number()
	}
	if p.rest[0] != '_' && !isASCIILetter(p.rest[0]) {
		return expressionInvalid, false
	}
	return p.name()
}

// isASCIILetter reports whether a byte is an ASCII letter.
func isASCIILetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// name reads a function call or a plain identifier.
func (p *expressionParser) name() (expressionKind, bool) {
	name := expressionName.FindString(p.rest)
	if name == "" {
		return expressionInvalid, false
	}
	p.rest = p.rest[len(name):]
	if strings.HasPrefix(p.rest, "(") {
		return expressionCall, p.call(name)
	}
	if searchReserved[strings.ToLower(name)] || expressionSensitiveName(name) {
		return expressionInvalid, false
	}
	return expressionIdentifier, true
}

// call reads the arguments of a function whose name was checked.
func (p *expressionParser) call(name string) bool {
	if !expressionFunctions[strings.ToLower(name)] || p.calls >= expressionMaxCalls || p.depth >= expressionMaxDepth {
		return false
	}
	p.calls++
	p.depth++
	p.rest = p.rest[1:]
	if !p.arguments() {
		return false
	}
	p.depth--
	return true
}

// arguments reads one or more operands separated by commas up to the closing
// parenthesis of a call.
func (p *expressionParser) arguments() bool {
	if p.rest == "" {
		return false
	}
	for count := 0; ; count++ {
		kind, ok := p.operand()
		if !ok || kind == expressionInvalid || count >= expressionMaxArgs {
			return false
		}
		p.skipBlank()
		if p.rest == "" {
			return false
		}
		switch p.rest[0] {
		case ',':
			p.rest = p.rest[1:]
		case ')':
			p.rest = p.rest[1:]
			return true
		default:
			return false
		}
	}
}

// literal reads a single-quoted text and checks that it is ordinary text.
func (p *expressionParser) literal() bool {
	end := strings.IndexByte(p.rest[1:], '\'')
	if end < 0 || !safeExpressionText(p.rest[1:1+end]) {
		return false
	}
	p.rest = p.rest[2+end:]
	return true
}

// safeExpressionText reports whether a text holds only bounded letters,
// digits, spaces and plain punctuation, with no SQL keyword or comment.
func safeExpressionText(text string) bool {
	if len(text) > expressionMaxLiteralBytes {
		return false
	}
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(expressionTextChars, r) {
			continue
		}
		return false
	}
	for _, word := range expressionWords.FindAllString(text, -1) {
		if searchReserved[strings.ToLower(word)] {
			return false
		}
	}
	return true
}

// number reads a plain decimal number.
func (p *expressionParser) number() bool {
	number := expressionNumber.FindString(p.rest)
	if number == "" {
		return false
	}
	p.rest = p.rest[len(number):]
	return true
}

// comparison reads one top-level comparison sign.
func (p *expressionParser) comparison() bool {
	for _, operator := range expressionOperators {
		if strings.HasPrefix(p.rest, operator) {
			p.rest = p.rest[len(operator):]
			return true
		}
	}
	return false
}
