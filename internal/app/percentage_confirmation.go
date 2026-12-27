package app

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"golang.org/x/text/unicode/norm"
)

// Percentages in front of a bracket (issue #483), part of prose confirmation.
// libinjection (942100) reads a number, a percent sign and a bracket as a
// remainder expression, so a report or a slide with "Revenue +12% (vs. Q1
// 2025)" or "VAT 19% (Germany)" was refused.
//
// The weight of 942100 on a request argument is not counted when every value
// is ordinary text with a percentage:
//
//   - Every bracket stands behind a number and a percent sign, and holds a
//     remark of at least two ASCII words, numbers and sentence punctuation only.
//     Two words directly behind each other are a syntax error in SQL, while one
//     word could be a column name: in SQL the percent sign is also the modulo
//     operator, so "5%(balance)" is a valid expression.
//   - The value holds only letters, digits, spaces and simple punctuation: no
//     quote, comparison, comment, escape, semicolon, backslash, variable sign,
//     comma, nested bracket or operator sign (no &, /, :, ? or !) that SQL can
//     use. A plus or minus sign is accepted only in front of a percentage.
//   - A remark holds no operator, no dotted name such as "a.b" and no clause
//     word, and a percent sign in a remark is accepted only behind the number it
//     belongs to at the very end, where SQL expects another operand. The words
//     of a remark may be written in any script of ordinary text, read as
//     below.
//   - Every percent sign belongs to a number, and a word of two or more
//     letters stands in front of the first bracketed percentage, so the value
//     is text and not an expression of its own.
//   - Every word of the value is written in letters the check can read: a
//     word of Latin letters, a word written entirely in one other script of
//     ordinary text, or a word whose folded image — the image an application
//     which folds characters reads — is one of those. A word that mixes
//     scripts, or whose letters belong to no script of ordinary text and
//     fold to none, keeps the rule's weight. A word of one script that
//     spells one of the SQL words in letters that look like Latin ones
//     keeps it as well.
//   - No word can begin a statement, change data, call a function with an
//     effect or form an operator or clause in SQL, neither in the value as it
//     stands, nor in the folded image of it that an application which folds
//     characters reads.
//
// Such a value has no quote to end a string, no comparison, no comment, no
// nested bracket, no operator beside a percentage and no clause to continue a
// statement, and no remark is a valid SQL expression. The percent sign is a
// unit and the bracket a remark of the language the text is written in. A
// remark that cannot be told apart from an expression keeps its weight, even
// when some ordinary texts then stay refused.

const (
	// percentageMaxBytes bounds all values of an argument.
	percentageMaxBytes = 4 << 10
	// percentageRemarkBytes bounds the remark in one pair of brackets.
	percentageRemarkBytes = 200
	// percentageGroups bounds the bracketed remarks in one value.
	percentageGroups = 16
	// percentageTailBytes bounds the number before a percent sign: at most nine
	// digits, a decimal separator and nine more digits, and a space or tab, at
	// most 20 bytes. Matching percentageTail inside this window keeps the scan
	// of a value linear in its length.
	percentageTailBytes = 24
)

var (
	// percentageChars are the characters of a value: letters, digits, spaces,
	// brackets, a percent sign and the punctuation of ordinary text. Signs that
	// SQL uses as operators on their own (&, /, :, ?, !) are left out.
	percentageChars = regexp.MustCompile(`^[\p{L}\p{N} \t.,()%+€£°–—\-]+$`)
	// percentageRemark are the characters of a remark: letters and digits of
	// any ordinary script, spaces, a period and a percent sign. Signs that
	// SQL can use are left out, and every word must be one the check can
	// read (word_scripts.go).
	percentageRemark = regexp.MustCompile(`^[\p{L}\p{N} 	.%]+$`)
	// percentageLead is a number, an optional space and a percent sign at the
	// end of a text; percentageTail is the number before a percent sign.
	percentageLead = regexp.MustCompile(`[0-9]{1,9}(?:[.,][0-9]{1,9})?[ \t]?%[ \t]*$`)
	percentageTail = regexp.MustCompile(`[0-9]{1,9}(?:[.,][0-9]{1,9})?[ \t]?$`)
	// percentageSigned is a number and a percent sign behind a plus or minus.
	percentageSigned = regexp.MustCompile(`^[0-9]{1,9}(?:[.,][0-9]{1,9})?[ \t]?%`)
	// percentageName is one identifier or number, possibly qualified by dots,
	// which SQL reads as a single expression.
	percentageName = regexp.MustCompile(`^[ 	]*[\p{L}\p{N}]+(?:[ 	]*\.[ 	]*[\p{L}\p{N}]+)*[ 	]*$`)
	// percentageEscape finds an escape such as %22 or %u0022.
	percentageEscape = regexp.MustCompile(`(?i)%[0-9a-f]{2}|%u`)
	// percentageWords splits a text into words and numbers; percentageWord is
	// a run of two or more letters.
	percentageWords = regexp.MustCompile(`[\p{L}\p{N}]+`)
	percentageWord  = regexp.MustCompile(`\p{L}{2,}`)
)

// percentageReserved lists the SQL words that can begin a statement, read or
// change data, call a function with an effect, act as an operator or continue
// a statement as a clause. The common English words of, only, from and on are
// left out: they cannot form an operator or clause beside a percentage here
// (select and join are refused, and a remark is never an expression).
var percentageReserved = wordSet(`
	all alter analyze and any array as asc ascii assert at begin benchmark
	between binary by call case cast char check collate column commit concat
	convert create cross cube current current_user cursor database declare
	default deferrable delay delete desc describe distinct distinctrow div do
	drop dumpfile else elseif elsif end escape except exec execute exists
	explain extractvalue false fetch filter floor for full glob grant group
	group_concat grouping having hex if ignore ilike in index indexed inner
	insert intersect interval into is isnull join key kill lateral left like
	limit limited load_file lock match md5 member merge minus mod natural new
	not notnull null nulls offset old operator or order outfile outer over
	overlaps partition perform pg_sleep print prior procedure raise rand
	recursive regexp rename replace return returning returns revoke right
	rlike rollback rollup row rows savepoint schema select separator set sha
	sha1 shutdown signal similar sleep some sounds start straight substr
	substring system_user table then to top trigger true truncate uescape
	unhex union unique unknown until update updatexml using uuid value values
	version waitfor when where while window with within without xor`)

// percentageArguments remembers, per request, the raw values of an argument
// and whether they are all percentage texts, so a repeated parameter is
// parsed once. The matched text is checked on every match, because the
// engine can match one argument on several forms of its value.
type percentageArguments map[proseVerdict]*percentageMemo

// percentageMemo is the remembered verdict on one request argument.
type percentageMemo struct {
	// values are the argument's raw values, as the collection holds them.
	values []string
	// only reports whether every value is a text with a percentage in front
	// of a bracket.
	only bool
}

// confirmed reports whether every raw value of the matched argument and the
// text the rule matched are percentage texts. The memo covers the raw values
// only; the matched text is checked on every match, because the engine can
// match one argument on several values, each in the form of that match.
func (m percentageArguments) confirmed(state plugintypes.TransactionState, data types.MatchData) bool {
	if m == nil || state == nil {
		return false
	}
	argument := proseVerdict{name: data.Variable().Name(), key: data.Key()}
	remembered, known := m[argument]
	if !known {
		values := argumentValues(state, data)
		remembered = &percentageMemo{values: values, only: onlyPercentages(values)}
		m[argument] = remembered
	}
	return remembered.only && percentageMatchedText(remembered.values, data.Value())
}

// percentageMatchedText reports whether the text a rule matched is a
// percentage text, either as it stands or as the engine's escaped image of
// one of the argument's values. The engine escapes every character outside
// ASCII into %u form before it decodes those escapes again, and a value the
// raw check accepted holds no such escape, so a stage value that carries the
// escapes is accepted only as the image of one of the argument's values,
// which the raw check already read. A form that is neither percentage text
// as it stands nor such an image keeps the rule's weight.
func percentageMatchedText(values []string, value string) bool {
	if isPercentageText(value) {
		return true
	}
	if !strings.Contains(value, "%u") {
		return false
	}
	for _, raw := range values {
		if value == percentageEscaped(raw) {
			return true
		}
	}
	return false
}

// percentageEscaped writes a value as the engine's unicode escaping writes
// it: every character outside ASCII as %u followed by the character's code
// point in lowercase hexadecimal, padded to four digits.
func percentageEscaped(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r < utf8.RuneSelf {
			b.WriteRune(r)
			continue
		}
		digits := strconv.FormatUint(uint64(r), 16)
		b.WriteString("%u")
		for i := len(digits); i < 4; i++ {
			b.WriteByte('0')
		}
		b.WriteString(digits)
	}
	return b.String()
}

// onlyPercentages reports whether there is a value and every value is a text
// with a percentage in front of a bracket.
func onlyPercentages(values []string) bool {
	total := 0
	for _, value := range values {
		if total += len(value); total > percentageMaxBytes || !isPercentageText(value) {
			return false
		}
	}
	return len(values) > 0
}

// isPercentageText reports whether a value is ordinary text with a percentage
// in front of a bracket and no SQL operator or clause beside or inside it,
// with every word written in a script the check can read (word_scripts.go),
// and no SQL word in the value as it stands, in the folded image of it that
// an application which folds characters reads, or in the image of a whole
// word of one script that an application which folds confusable characters
// reads.
func isPercentageText(value string) bool {
	if len(value) > percentageMaxBytes || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\x0b\x0c\r\n") {
		return false
	}
	if !percentageChars.MatchString(value) || strings.Contains(value, "--") {
		return false
	}
	if !percentageNumbers(value) || !percentageSigns(value) || !percentageBracketsOK(value) {
		return false
	}
	return readableWords(value, percentageReserved) && !percentageSQLWord(value) && !percentageFoldedSQLWord(value)
}

// percentageFoldedSQLWord reports whether folding the value, as applications
// that fold characters do, reveals a word that can begin a statement, change
// data, call a function with an effect or form an operator or clause in SQL.
// A value whose characters are already such words is caught by
// percentageSQLWord; folding only matters where it changes the text.
func percentageFoldedSQLWord(value string) bool {
	folded := norm.NFKC.String(value)
	return folded != value && percentageSQLWord(folded)
}

// percentageNumbers reports whether every percent sign of a value belongs to
// a number and none begins an escape.
func percentageNumbers(value string) bool {
	if percentageEscape.MatchString(value) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] != '%' {
			continue
		}
		if !percentageTail.MatchString(value[max(0, i-percentageTailBytes):i]) {
			return false
		}
	}
	return true
}

// percentageSigns reports whether every plus or minus sign of a value is the
// sign of a percentage, such as "+12%" or "-3.5 %". Anywhere else a sign would
// be arithmetic an expression can use.
func percentageSigns(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] != '+' && value[i] != '-' {
			continue
		}
		if i+1 >= len(value) || !percentageSigned.MatchString(value[i+1:]) {
			return false
		}
	}
	return true
}

// percentageBracketsOK reports whether a value has at least one bracket and
// every bracket stands behind a number and a percent sign and holds a remark
// of plain words, behind a word of the text.
func percentageBracketsOK(value string) bool {
	groups, first := 0, -1
	for i := 0; i < len(value); i++ {
		if value[i] == ')' {
			return false
		}
		if value[i] != '(' {
			continue
		}
		size, start, ok := percentageRemarkAt(value, i)
		if !ok || groups == percentageGroups {
			return false
		}
		if first < 0 {
			first = start
		}
		groups++
		i += size
	}
	return groups > 0 && first >= 0 && percentageWord.MatchString(value[:first])
}

// percentageRemarkAt reads the bracketed remark that starts at the bracket of
// index at: the distance to its closing bracket, the start of the number in
// front of it and whether the remark is a plain one.
func percentageRemarkAt(value string, at int) (size, start int, ok bool) {
	lead := percentageLead.FindStringIndex(value[:at])
	if lead == nil {
		return 0, -1, false
	}
	end := strings.IndexByte(value[at+1:], ')')
	if end < 0 {
		return 0, -1, false
	}
	remark := value[at+1 : at+1+end]
	if !percentageRemarkOK(remark) {
		return 0, -1, false
	}
	return end + 1, lead[0], true
}

// percentageRemarkOK reports whether a remark is bounded, holds only words
// of scripts the check can read, numbers, sentence punctuation and no SQL
// word, and cannot be read as a single SQL expression.
func percentageRemarkOK(remark string) bool {
	if len(remark) == 0 || len(remark) > percentageRemarkBytes || !percentageRemark.MatchString(remark) {
		return false
	}
	if percentageSQLWord(remark) || !percentageRemarkPercentOK(remark) {
		return false
	}
	if percentageRemarkWords(remark) < 2 {
		return false
	}
	return !percentageName.MatchString(remark)
}

// percentageRemarkPercentOK reports whether a remark holds at most one percent
// sign and that sign stands at its end, behind the number it belongs to. There
// SQL has no right operand and the sign cannot be modulo.
func percentageRemarkPercentOK(remark string) bool {
	seen := false
	for i := 0; i < len(remark); i++ {
		if remark[i] != '%' {
			continue
		}
		if seen || strings.Trim(remark[i+1:], " \t.") != "" {
			return false
		}
		seen = true
	}
	return true
}

// percentageRemarkWords counts the words of a remark that have a letter. A
// remark needs two of them: one word could be a column name, since "5%(id)" is
// a remainder expression in SQL, while two words directly behind each other
// are a syntax error. A language that separates its words with spaces is
// read the same way in every script; a language that does not still needs
// the two words separated by a space, because one run of its letters can be
// a single name. "Revenue +12% (id)" would be a column and a remainder;
// "Revenue +12% (vs. Q1 2025)" is a unit and a remark.
func percentageRemarkWords(remark string) int {
	words := 0
	for _, token := range percentageWords.FindAllString(remark, -1) {
		if strings.IndexFunc(token, unicode.IsLetter) >= 0 {
			words++
		}
	}
	return words
}

// percentageSQLWord reports whether a text holds a word that can begin a
// statement, change data, call a function with an effect or form an operator
// or clause in SQL.
func percentageSQLWord(value string) bool {
	for _, word := range percentageWords.FindAllString(value, -1) {
		if percentageReserved[strings.ToLower(word)] {
			return true
		}
	}
	return false
}
