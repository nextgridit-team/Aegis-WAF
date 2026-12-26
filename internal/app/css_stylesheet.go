package app

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Theme custom CSS stylesheets with @import (issue #569), part of prose
// confirmation. CRS 941170 reads the @import rule of a font or theme
// stylesheet as an attribute injection, so a theme editor save whose whole
// field is a plain stylesheet was refused.
//
// The weight of 941170 on a request argument is not counted when every value
// is a plain CSS stylesheet with a harmless font or theme import:
//
//   - the value is valid UTF-8 without control characters other than CSS
//     whitespace (space, tab, line feed, carriage return and form feed), is
//     at most cssStylesheetMaxBytes long, and holds no backslash, so no CSS
//     escape can spell a keyword;
//   - every comment is closed, every string is closed on its line, every
//     brace, parenthesis and bracket balances, and nesting never exceeds
//     cssStylesheetMaxDepth; a comment never joins two parts of one word;
//   - every at-keyword starts an identifier of letters, digits and hyphens,
//     and at least one at-keyword is import;
//   - no form of the value holds an HTML tag, a javascript:, vbscript: or
//     data: URL, or the legacy active-CSS forms expression(, behavior: or
//     -moz-binding, checked on the value as written and on the value CRS
//     decodes it to, each with comments and blanks removed.
//
// A stylesheet of this shape has no HTML context, can load no script URL or
// inline data, and uses no legacy active-CSS form. Anything outside the
// grammar, an unbalanced or unterminated part, a second value that is not a
// stylesheet, or a hit on another rule keeps its weight.

const (
	// cssImportRule is CRS's rule for attribute injection forms such as
	// @import.
	cssImportRule = 941170
	// cssStylesheetMaxBytes bounds the values considered, over all values of
	// one argument.
	cssStylesheetMaxBytes = 64 << 10
	// cssStylesheetMaxDepth bounds nested braces, parentheses and brackets.
	cssStylesheetMaxDepth = 32
)

// cssForbidden are the forms that make a stylesheet active or give it an HTML
// context. They are matched case-insensitively on the text as written and on
// the text with comments and blanks removed.
var cssForbidden = [...]string{"<", "\\", "javascript:", "vbscript:", "data:", "expression(", "behavior:", "-moz-binding"}

// stylesheetArguments remembers, per request, whether all raw values of an
// argument are plain stylesheets, so a repeated parameter is parsed once.
type stylesheetArguments map[proseVerdict]bool

// cssStylesheetClaimed reports whether all values of the matched argument are
// plain CSS stylesheets and rule 941170 may leave its weight out on data.
// The memo covers the raw values only; the value the rule matched is checked
// on every match because a repeated parameter has a different value each time.
func (w *waiverContext) cssStylesheetClaimed(state plugintypes.TransactionState, data types.MatchData) bool {
	argument := proseVerdict{rule: cssImportRule, name: data.Variable().Name(), key: data.Key()}
	verdict, known := w.stylesheets[argument]
	if !known {
		verdict = onlyStylesheets(argumentValues(state, data))
		w.stylesheets[argument] = verdict
	}
	return verdict && isStylesheet(data.Value())
}

// onlyStylesheets reports whether there is at least one value and every value
// is a plain CSS stylesheet.
func onlyStylesheets(values []string) bool {
	total := 0
	for _, value := range values {
		total += len(value)
		if total > cssStylesheetMaxBytes || !isStylesheet(value) {
			return false
		}
	}
	return len(values) > 0
}

// isStylesheet reports whether a value is a plain CSS stylesheet whose only
// active-looking part could be a font or theme @import.
func isStylesheet(value string) bool {
	if len(value) == 0 || len(value) > cssStylesheetMaxBytes || !utf8.ValidString(value) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] == 0x7f || value[i] < 0x20 && !cssSpaceByte(value[i]) {
			return false
		}
	}
	if cssHasForbidden(asciiLower(value)) {
		return false
	}
	compact, ok := scanStylesheet(value)
	if !ok {
		return false
	}
	return !cssHasForbidden(compact)
}

// cssHasForbidden reports whether a lower-case text holds one of the forms
// that make a stylesheet active or give it an HTML context.
func cssHasForbidden(value string) bool {
	for _, form := range cssForbidden {
		if strings.Contains(value, form) {
			return true
		}
	}
	return false
}

func cssSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func cssWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c >= 0x80
}

func cssPlainByte(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return true
	}
	switch c {
	case ':', ';', ',', '.', '>', '+', '~', '*', '#', '%', '&', '!', '|', '^', '$', '=', '?', '/', '_', '-', '(', ')', '[', ']', '{', '}':
		return true
	}
	return false
}

func cssCommentStart(c, next byte) bool {
	return c == '/' && next == '*'
}

func cssQuote(c byte) bool {
	return c == '\'' || c == '"'
}

func cssOpenDelim(c byte) bool {
	return c == '{' || c == '(' || c == '['
}

func cssCloseDelim(c byte) bool {
	return c == '}' || c == ')' || c == ']'
}

func cssPair(open, close byte) bool {
	return open == '(' && close == ')' || open == '[' && close == ']' || open == '{' && close == '}'
}

func cssAtStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-' || c >= 0x80
}

func asciiLowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// stylesheetScan walks one value: it keeps the delimiter stack, the at-keyword
// import flag and the compact text used for the forbidden-form check.
type stylesheetScan struct {
	value     string
	stack     []byte
	compact   strings.Builder
	hasImport bool
}

// scanStylesheet checks the CSS shapes and returns the lower-case text with
// comments and blanks removed, for the forbidden-form check.
func scanStylesheet(value string) (string, bool) {
	s := stylesheetScan{value: value}
	for i := 0; i < len(value); {
		next, ok := s.step(i)
		if !ok {
			return "", false
		}
		i = next
	}
	if len(s.stack) != 0 || !s.hasImport {
		return "", false
	}
	return s.compact.String(), true
}

func (s *stylesheetScan) step(i int) (int, bool) {
	c := s.value[i]
	switch {
	case i+1 < len(s.value) && cssCommentStart(c, s.value[i+1]):
		return s.comment(i)
	case cssQuote(c):
		return s.quoted(i, c)
	case c == '@':
		return s.atKeyword(i)
	case cssOpenDelim(c):
		return s.open(i, c)
	case cssCloseDelim(c):
		return s.close(i, c)
	default:
		return s.plain(i)
	}
}

func (s *stylesheetScan) comment(i int) (int, bool) {
	end := strings.Index(s.value[i+2:], "*/")
	if end < 0 {
		return 0, false
	}
	after := i + 2 + end + 2
	if i > 0 && after < len(s.value) && cssWordByte(s.value[i-1]) && cssWordByte(s.value[after]) {
		return 0, false
	}
	return after, true
}

func (s *stylesheetScan) quoted(i int, quote byte) (int, bool) {
	j := i + 1
	for ; j < len(s.value) && s.value[j] != quote; j++ {
		if s.value[j] < 0x20 || s.value[j] == 0x7f {
			return 0, false
		}
	}
	if j >= len(s.value) {
		return 0, false
	}
	for k := i; k <= j; k++ {
		if !cssSpaceByte(s.value[k]) {
			s.compact.WriteByte(asciiLowerByte(s.value[k]))
		}
	}
	return j + 1, true
}

func (s *stylesheetScan) atKeyword(i int) (int, bool) {
	j := i + 1
	for j < len(s.value) && cssWordByte(s.value[j]) {
		j++
	}
	if j == i+1 || !cssAtStart(s.value[i+1]) {
		return 0, false
	}
	name := asciiLower(s.value[i+1 : j])
	if name == "import" {
		s.hasImport = true
	}
	s.compact.WriteByte('@')
	s.compact.WriteString(name)
	return j, true
}

func (s *stylesheetScan) open(i int, c byte) (int, bool) {
	if len(s.stack) >= cssStylesheetMaxDepth {
		return 0, false
	}
	s.stack = append(s.stack, c)
	s.compact.WriteByte(c)
	return i + 1, true
}

func (s *stylesheetScan) close(i int, c byte) (int, bool) {
	if len(s.stack) == 0 || !cssPair(s.stack[len(s.stack)-1], c) {
		return 0, false
	}
	s.stack = s.stack[:len(s.stack)-1]
	s.compact.WriteByte(c)
	return i + 1, true
}

func (s *stylesheetScan) plain(i int) (int, bool) {
	c := s.value[i]
	if cssSpaceByte(c) {
		return i + 1, true
	}
	if c < 0x80 {
		if !cssPlainByte(c) {
			return 0, false
		}
		s.compact.WriteByte(asciiLowerByte(c))
		return i + 1, true
	}
	r, size := utf8.DecodeRuneInString(s.value[i:])
	if r == utf8.RuneError || unicode.IsControl(r) {
		return 0, false
	}
	s.compact.WriteString(asciiLower(s.value[i : i+size]))
	return i + size, true
}
