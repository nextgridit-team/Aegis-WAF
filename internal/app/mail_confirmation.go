package app

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Mail confirmation (issue #355), part of prose confirmation. Detection pack
// rule 600020 looks for a line break followed by a mail header or by an SMTP
// or IMAP command. A reply that quotes the headers of the earlier mail holds
// such lines, so it was refused.
//
// A mail header section ends at its first empty line. When a value has text and
// then an empty line, header lines below it are part of a mail's body, even if
// the application puts the value into a header. The names of those headers are
// therefore replaced by a neutral word, and the rule's own pattern is run again
// on the result. Header lines above the empty line and the commands of a mail
// server, which work in any place, are still found.

const (
	// mailHeaderRule is the detection pack's rule for mail header injection.
	mailHeaderRule = 600020
	// mailMaxBytes bounds the values considered; longer ones always count.
	mailMaxBytes = 64 << 10
)

var (
	// mailHeaderSource finds the pattern of the rule in the detection pack.
	mailHeaderSource = regexp.MustCompile(`"@rx ((?:[^"\\]|\\.)+)"\s*\\\s*"id:600020,`)
	// quotedHeader is a header line as mail clients quote it. BCC and the MIME
	// headers are not part of such a quote and always count. The line start
	// before the name is read in every spelling the family's line-start
	// vocabulary allows: any of its separators, followed by optional
	// horizontal white space.
	quotedHeader = regexp.MustCompile(`[\r\n\x0b\x0c\x{85}][ 	]*(?:To|CC|From|Subject|Reply-To):`)
	mailTag      = regexp.MustCompile(`<[^>]*>`)
)

// mailHeaderPattern returns the pattern of 600020 in a detection pack, compiled
// as the engine compiles it, or nil when it is not found exactly once or cannot
// be read. Without a pattern nothing is confirmed.
func mailHeaderPattern(pack detectionPack) *regexp.Regexp {
	var found [][][]byte
	for _, content := range pack.Files {
		found = append(found, mailHeaderSource.FindAllSubmatch(content, 2)...)
	}
	if len(found) != 1 {
		return nil
	}
	pattern, e := regexp.Compile("(?s)" + strings.ReplaceAll(string(found[0][1]), `\"`, `"`))
	if e != nil {
		return nil
	}
	return pattern
}

func isLetterOrDigit(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// mailLineSeparator is one kind of line separator in the mail-command
// family's line-start vocabulary: the separator itself and the spelling of an
// empty line in that kind.
type mailLineSeparator struct {
	separator string
	emptyLine string
}

// mailLineSeparators lists the line separators of the mail-command family's
// line-start vocabulary: every line separator the sibling detection families
// accept, plus next line (U+0085), in the same set in every anchor and
// separator of the family's rules. The confirmation reads pure spellings
// from this table and fails closed on every mix; the coverage walk builds
// its line-start spellings from it.
var mailLineSeparators = []mailLineSeparator{
	{"\r\n", "\r\n\r\n"},
	{"\r", "\r\r"},
	{"\n", "\n\n"},
	{"\x0b", "\x0b\x0b"},
	{"\x0c", "\x0c\x0c"},
	{"\u0085", "\u0085\u0085"},
}

// mailSeparatorKinds returns every kind of line separator a value carries,
// in the table's order. A carriage return directly before a line feed is one
// CRLF separator, not two kinds.
func mailSeparatorKinds(value string) []mailLineSeparator {
	var kinds []mailLineSeparator
	for i := 0; i < len(value); {
		found := -1
		for j, kind := range mailLineSeparators {
			if strings.HasPrefix(value[i:], kind.separator) {
				found = j
				break
			}
		}
		if found < 0 {
			i++
			continue
		}
		kind := mailLineSeparators[found]
		if !slices.ContainsFunc(kinds, func(k mailLineSeparator) bool { return k == kind }) {
			kinds = append(kinds, kind)
		}
		i += len(kind.separator)
	}
	return kinds
}

// emptyLine returns the position of the first empty line below some text, or
// -1. All line breaks must be of one kind, in every spelling the family's
// line-start vocabulary reads, because programs disagree on what an empty
// line is when a value mixes them.
func emptyLine(value string) int {
	kinds := mailSeparatorKinds(value)
	if len(kinds) != 1 {
		return -1
	}
	position := strings.Index(value, kinds[0].emptyLine)
	// An application may trim the value or remove tags from it, which can bring
	// the header lines to its start. Only text above the empty line prevents it.
	if position < 0 || !strings.ContainsFunc(mailTag.ReplaceAllString(value[:position], ""), isLetterOrDigit) {
		return -1
	}
	return position
}

// onlyQuotesMail reports whether the pattern finds nothing in the values once
// the header lines below an empty line are replaced. The values are decoded as
// the rule decodes them, so an encoded line break or name still counts.
func onlyQuotesMail(pattern *regexp.Regexp, values []string) bool {
	total := 0
	for _, value := range values {
		total += len(value)
		if total > mailMaxBytes {
			return false
		}
		if position := emptyLine(value); position >= 0 {
			value = value[:position] + quotedHeader.ReplaceAllString(value[position:], "\n"+sentenceWord+":")
		}
		decoded, ok := decodePercent(value)
		if !ok || pattern.MatchString(strings.ReplaceAll(decoded, "+", " ")) {
			return false
		}
	}
	return len(values) > 0
}
