package app

import (
	"regexp"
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
	// headers are not part of such a quote and always count. The line break
	// before the name is read in every spelling a value can spell it.
	quotedHeader = regexp.MustCompile(`[\r\n](?:To|CC|From|Subject|Reply-To):`)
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

// emptyLine returns the position of the first empty line below some text, or
// -1. All line breaks must be of one kind — LF, CRLF or a lone CR, the same
// three spellings the mail rules read — because programs disagree on what an
// empty line is when a value mixes them.
func emptyLine(value string) int {
	end := "\n\n"
	if strings.Contains(value, "\r") {
		remainder := strings.ReplaceAll(value, "\r\n", "")
		switch {
		case strings.Contains(remainder, "\r") && strings.Contains(remainder, "\n"):
			return -1
		case strings.Contains(remainder, "\r"):
			// A value whose breaks mix lone carriage returns with CRLF pairs
			// is a mix like every other: the empty line is read as pure
			// carriage returns only when no CRLF pair is present at all.
			if strings.Contains(value, "\r\n") {
				return -1
			}
			end = "\r\r"
		case strings.Contains(remainder, "\n"):
			return -1
		default:
			end = "\r\n\r\n"
		}
	}
	position := strings.Index(value, end)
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
