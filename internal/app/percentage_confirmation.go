package app

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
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
//     remark of words, numbers and sentence punctuation only.
//   - The value holds only letters, digits, spaces and simple punctuation: no
//     quote, comparison, comment, escape, semicolon, backslash, variable sign,
//     comma or nested bracket.
//   - Every percent sign belongs to a number, and a word of two or more
//     letters stands in front of the first one, so the value is text and not
//     an expression of its own.
//   - No word can begin a statement, change data or call a function with an
//     effect in SQL.
//   - A signed number such as "+12%" needs a remark of two words or more, so
//     that "Revenue +12% (id)" is not read as a column and a remainder.
//
// Such a value has no quote to end a string, no comparison, no comment and no
// nested bracket, and names no SQL function with an effect. The percent sign
// is a unit and the bracket a remark of the language the text is written in.

const (
	// percentageMaxBytes bounds all values of an argument.
	percentageMaxBytes = 4 << 10
	// percentageRemarkBytes bounds the remark in one pair of brackets.
	percentageRemarkBytes = 200
	// percentageGroups bounds the bracketed remarks in one value.
	percentageGroups = 16
)

var (
	// percentageChars are the characters of a value: letters, digits, spaces,
	// brackets, a percent sign and the punctuation of ordinary text.
	percentageChars = regexp.MustCompile(`^[\p{L}\p{N} \t.,:!?()%+\-/&€£°–—]+$`)
	// percentageRemark are the characters of a remark: no bracket, comma or
	// arithmetic sign.
	percentageRemark = regexp.MustCompile(`^[\p{L}\p{N} \t.:!?%€£°]+$`)
	// percentageLead is a number, an optional space and a percent sign at the
	// end of a text; percentageTail is the number before a percent sign.
	percentageLead = regexp.MustCompile(`[0-9]{1,9}(?:[.,][0-9]{1,9})?[ \t]?%[ \t]*$`)
	percentageTail = regexp.MustCompile(`[0-9]{1,9}(?:[.,][0-9]{1,9})?[ \t]?$`)
	// percentageEscape finds an escape such as %22 or %u0022.
	percentageEscape = regexp.MustCompile(`(?i)%[0-9a-f]{2}|%u`)
	// percentageWords splits a text into words and numbers; percentageWord is
	// a run of two or more letters.
	percentageWords = regexp.MustCompile(`[\p{L}\p{N}]+`)
	percentageWord  = regexp.MustCompile(`\p{L}{2,}`)
)

// percentageReserved lists the SQL words that can begin a statement, read or
// change data, or call a function with an effect. Words that are also common
// English in a remark (a, all, any, as, at, by, end-of-sentence punctuation,
// for, from, in, is, like, limit, of, on, the, to) cannot form a statement
// here and are left out.
var percentageReserved = wordSet(`
	alter and ascii begin benchmark call case cast char check collate column
	commit concat convert create current_user database declare delay delete
	desc describe distinct div drop dumpfile else end exec execute exists
	explain extractvalue floor grant group_concat having hex insert into join
	kill load_file md5 mod not null or outfile pg_sleep procedure rand regexp
	replace revoke rlike rollback savepoint schema select set sha sha1
	shutdown sleep substr substring system_user table then truncate union
	unhex update updatexml user values version waitfor when where xor`)

// percentageArguments remembers, per request, whether all raw values of an
// argument are percentage texts, so a repeated parameter is parsed once.
type percentageArguments map[proseVerdict]bool

// confirmed reports whether every raw value of the matched argument and the
// transformed text the rule matched are percentage texts.
func (m percentageArguments) confirmed(state plugintypes.TransactionState, data types.MatchData) bool {
	if m == nil || state == nil {
		return false
	}
	argument := proseVerdict{name: data.Variable().Name(), key: data.Key()}
	verdict, known := m[argument]
	if !known {
		verdict = onlyPercentages(argumentValues(state, data)) && isPercentageText(data.Value())
		m[argument] = verdict
	}
	return verdict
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
// in front of a bracket.
func isPercentageText(value string) bool {
	if len(value) > percentageMaxBytes || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\x0b\x0c\r\n") {
		return false
	}
	if !percentageChars.MatchString(value) || strings.Contains(value, "--") || strings.Contains(value, "/*") {
		return false
	}
	return percentageNumbers(value) && percentageBracketsOK(value) && !percentageSQLWord(value)
}

// percentageNumbers reports whether every percent sign of a value belongs to
// a number and none begins an escape.
func percentageNumbers(value string) bool {
	if percentageEscape.MatchString(value) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] == '%' && !percentageTail.MatchString(value[:i]) {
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
	if !percentageRemarkOK(remark) || !percentageRemarkWords(value[:lead[0]], remark) {
		return 0, -1, false
	}
	return end + 1, lead[0], true
}

// percentageRemarkOK reports whether a remark is bounded and holds only plain
// words, numbers, sentence punctuation and no SQL word.
func percentageRemarkOK(remark string) bool {
	return len(remark) > 0 && len(remark) <= percentageRemarkBytes && percentageRemark.MatchString(remark) && !percentageSQLWord(remark)
}

// percentageRemarkWords reports whether a remark behind a signed number has
// two words with a letter or more. "Revenue +12% (id)" would be a column and
// a remainder in SQL; "Revenue +12% (vs. Q1 2025)" is a unit and a remark.
func percentageRemarkWords(before, remark string) bool {
	signed := strings.TrimRight(before, " \t")
	if signed == "" || signed[len(signed)-1] != '+' && signed[len(signed)-1] != '-' {
		return true
	}
	words := 0
	for _, token := range percentageWords.FindAllString(remark, -1) {
		if strings.IndexFunc(token, unicode.IsLetter) >= 0 {
			words++
			if words >= 2 {
				return true
			}
		}
	}
	return false
}

// percentageSQLWord reports whether a text holds a word that can begin a
// statement, change data or call a function with an effect in SQL.
func percentageSQLWord(value string) bool {
	for _, word := range percentageWords.FindAllString(value, -1) {
		if percentageReserved[strings.ToLower(word)] {
			return true
		}
	}
	return false
}
