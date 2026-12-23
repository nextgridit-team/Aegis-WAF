package app

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Counts in regular expressions (issue #397), part of prose confirmation. CRS
// 932280 looks for shell brace expansion such as {cat,file}, and matches every
// pair of braces with a comma between letters, digits and hyphens. A count such
// as {6,20} has the same form, so validation rules, redirect rules and JSON
// Schema documents were refused.
//
// A shell expands {6,20} to numbers only, which name no command, option or
// path. Attached to a word they could still complete the name of a program, an
// address or a file. The rule's weight on an argument is therefore not counted
// only when every count follows an element of a regular expression, nothing is
// attached behind it, and no other brace expansion is left in the values.

const (
	// braceRule is CRS's rule for brace expansion.
	braceRule = 932280
	// countMaxBytes bounds the values considered; longer ones always count.
	countMaxBytes = 16 << 10
)

var (
	// regexCount is a count behind a character class, a group, a class such as
	// \d or an escaped sign, or a dot that does not belong to a word or address.
	regexCount = regexp.MustCompile(`(\]|\)|\\[dDsSwWbBhHvVRX.,:;/+*?|()\[\]^$#@!%&=~_'"-]|\\[pP]\{\^?[A-Za-z_]{1,30}\}|(?:^|[^0-9A-Za-z.\\])\.)\{[0-9]{1,5},[0-9]{0,5}\}`)
	// braceList is any brace expansion that a shell could see in the rest. It
	// also covers signs that the rule does not, such as paths and variables.
	braceList = regexp.MustCompile(`\{[^{}\s]*(?:,|\.\.)[^{}\s]*\}`)
	// attachedWord is a letter or digit directly behind a count, marked by NUL.
	attachedWord = regexp.MustCompile(`\x00[\p{L}\p{N}_]`)
)

// onlyRegexCounts reports whether every brace expansion in the values is a
// count of a regular expression, and at least one is there.
func onlyRegexCounts(values []string) bool {
	total, found := 0, false
	for _, value := range values {
		if total += len(value); total > countMaxBytes || !utf8.ValidString(value) || strings.Contains(value, "\x00") {
			return false
		}
		rest := regexCount.ReplaceAllString(value, "${1}\x00")
		// Again for a dot directly behind a count, as in .{1,2}.{3,4}: the first
		// pass has already used the character in front of it.
		rest = regexCount.ReplaceAllString(rest, "${1}\x00")
		if attachedWord.MatchString(rest) || braceList.MatchString(rest) {
			return false
		}
		found = found || rest != value
	}
	return found
}
