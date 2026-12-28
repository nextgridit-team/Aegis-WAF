package app

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Escaped literals in values the document reader refuses (issue #874). The
// document parser serves two purposes and only one of them is allowed to
// refuse a value: confirming a document is safe to score leniently, because
// the raw text keeps its weight, but a value written with an escape is
// decoded nowhere else, so inspection must not depend on the value being a
// valid or small document. When the parser refuses such a value, the
// literals it holds are read here with the lexer alone — one linear pass
// with no grammar, no depth and no token bound — so an invalid or oversized
// value is never left unread. Only the literals written with an escape are
// returned, decoded; a literal without one stands in the value as it is and
// the main pass reads it there. Their count is bounded by the literal
// envelope like every other literal the passes inspect.

// escapeScan counts the bytes the braced-escape read examines during one
// lenient scan, so the work bound of that read can be asserted as a number
// of steps rather than as a clock reading, which a busy computer cannot
// inflate. Production passes nil, which counts nothing.
type escapeScan struct{ bracedBytes int }

// step records one byte examined by the braced-escape read. A nil scan
// counts nothing.
func (s *escapeScan) step() {
	if s != nil {
		s.bracedBytes++
	}
}

// escapedLiterals reads the string literals of a value the document parser
// refused, skipping the same trivia the parser skips: comments, commas and
// white space. An unterminated literal ends the pass only at its own
// position — every literal before it has been read — and a value the parser
// refuses for its bytes alone is read the same way. A nil scan counts no
// steps.
func escapedLiterals(value string, scan *escapeScan) []string {
	var literals []string
	pos := 0
	for pos < len(value) {
		switch value[pos] {
		case '"':
			literals, pos = readLenientToken(value, pos, literals, scan)
		default:
			pos = skipLenientTrivia(value, pos)
		}
	}
	return literals
}

// skipLenientTrivia returns the position after the trivia that starts at
// value[pos]: white space, a comma or a comment. A byte that is none of
// those is skipped.
func skipLenientTrivia(value string, pos int) int {
	switch value[pos] {
	case ' ', '	', '\n', '\r', ',':
		return pos + 1
	case '#':
		for pos < len(value) && value[pos] != '\n' && value[pos] != '\r' {
			pos++
		}
		return pos
	}
	return pos + 1
}

// readLenientToken reads the literal at value[pos], appends it to literals
// when it was written with an escape, and returns the position after it.
func readLenientToken(value string, pos int, literals []string, scan *escapeScan) ([]string, int) {
	literal, escaped, end := readLenientLiteral(value, pos, scan)
	if escaped && strings.TrimSpace(literal) != "" {
		literals = append(literals, literal)
	}
	return literals, end
}

// readLenientLiteral reads the string or block-string literal that starts
// at value[pos] and returns its decoded text, whether it was written with
// an escape, and the position after it. It is lenient by design, for values
// the document parser refused; none of its leniency stops the literals
// before the one it reads from being read.
func readLenientLiteral(value string, pos int, scan *escapeScan) (text string, escaped bool, end int) {
	if strings.HasPrefix(value[pos:], `"""`) {
		return readLenientBlockString(value, pos)
	}
	return readLenientString(value, pos, scan)
}

// readLenientBlockString reads a block-string literal: raw content, with
// only the escaped triple quote standing for a triple quote. An
// unterminated block string ends at the end of the value.
func readLenientBlockString(value string, pos int) (text string, escaped bool, end int) {
	var out strings.Builder
	p := pos + 3
	for p < len(value) {
		switch {
		case strings.HasPrefix(value[p:], `\"""`):
			out.WriteString(`"""`)
			escaped = true
			p += 4
		case strings.HasPrefix(value[p:], `"""`):
			return out.String(), escaped || strings.Contains(value[pos:p], `\`), p + 3
		default:
			out.WriteByte(value[p])
			p++
		}
	}
	return out.String(), true, len(value)
}

// readLenientString reads a quoted string literal, decoding its escapes. A
// line break inside it is ordinary content and an unterminated string ends
// at the end of the value; neither stops the literals before it.
func readLenientString(value string, pos int, scan *escapeScan) (text string, escaped bool, end int) {
	var out strings.Builder
	p := pos + 1
	for p < len(value) {
		c := value[p]
		if c == '"' {
			return out.String(), escaped, p + 1
		}
		if c != '\\' {
			out.WriteByte(c)
			p++
			continue
		}
		escaped = true
		p = appendLenientEscape(value, p, &out, scan)
	}
	return out.String(), escaped, len(value)
}

// appendLenientEscape decodes the escape that starts at value[at] (the
// backslash) into out and returns the position after it. An escape the
// grammar does not know is kept as it stands, and a backslash at the end of
// the value ends the literal there.
func appendLenientEscape(value string, at int, out *strings.Builder, scan *escapeScan) int {
	p := at + 1 // past the backslash
	if p >= len(value) {
		return p
	}
	if b, ok := lenientSimpleEscapes[value[p]]; ok {
		out.WriteByte(b)
		return p + 1
	}
	if value[p] == 'u' {
		if r, next, ok := lenientUnicodeEscape(value, p+1, scan); ok {
			out.WriteRune(r)
			return next
		}
		out.WriteString(`\u`)
		return p + 1
	}
	out.WriteByte('\\')
	out.WriteByte(value[p])
	return p + 1
}

// lenientSimpleEscapes maps the single-character escapes to their bytes.
var lenientSimpleEscapes = map[byte]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '	'}

// lenientUnicodeEscape reads the hexadecimal body of a \u escape with the
// same shapes the document parser reads, and returns the rune it decodes to
// and the position after the escape; a high surrogate takes its pair when
// the next escape holds one. ok is false for any other shape, and the
// caller keeps the escape as it stands.
func lenientUnicodeEscape(value string, pos int, scan *escapeScan) (r rune, next int, ok bool) {
	r, next, ok = lenientHexEscape(value, pos, scan)
	if !ok {
		return 0, 0, false
	}
	if r < 0xD800 || r >= 0xDC00 || next+1 >= len(value) || value[next] != '\\' || value[next+1] != 'u' {
		return r, next, ok
	}
	low, after, pair := lenientHexEscape(value, next+2, scan)
	if pair && low >= 0xDC00 && low < 0xE000 {
		return (r-0xD800)<<10 + (low - 0xDC00) + 0x10000, after, true
	}
	return r, next, ok
}

// lenientHexEscape reads one hexadecimal escape body: four digits, or any
// number of digits in braces, within the rune range.
func lenientHexEscape(value string, at int, scan *escapeScan) (r rune, next int, ok bool) {
	if at < len(value) && value[at] == '{' {
		return bracedHexEscape(value, at, scan)
	}
	if at+4 > len(value) {
		return 0, 0, false
	}
	v, e := strconv.ParseUint(value[at:at+4], 16, 32)
	if e != nil || v > utf8.MaxRune {
		return 0, 0, false
	}
	return rune(v), at + 4, true
}

// bracedHexEscape reads {X...} at value[at]. The grammar sets no number of
// digits, so leading zeros count for nothing; only the value is limited. The
// read stops at the first byte that is no digit, which keeps it linear.
func bracedHexEscape(value string, at int, scan *escapeScan) (r rune, next int, ok bool) {
	p := at + 1
	for ; p < len(value); p++ {
		scan.step()
		digit, e := strconv.ParseUint(value[p:p+1], 16, 8)
		if e != nil {
			break
		}
		if r = r<<4 | rune(digit); r > utf8.MaxRune {
			return 0, 0, false
		}
	}
	if p == at+1 || p >= len(value) || value[p] != '}' {
		return 0, 0, false
	}
	return r, p + 1, true
}
