package app

import "strings"

// Plain-text documents that open with a bracket (issue #665). A text/plain
// body that opens with "<", "[", "{" or a quote is refused by rule 200100 as
// looking like JSON or markup (#286). Two everyday data formats open with a
// bracket and are nothing else: an INI or TOML document starts with a
// bracketed section header, and an N-Triples or Turtle document starts with
// an IRI reference. Both are handed to the plain-text processor here, the
// inspection every other text body receives: no rule's weight is waived, the
// whole text is exposed as text_document and as form fields, and a payload in
// it is matched and blocked as in any text body. Every other body that opens
// with one of those characters is still refused.
//
// A section header is "[", a name of 1 to 64 letters, digits, ".", "-" or
// "_", and "]" that ends the first line (after white space before it). An IRI
// reference is "<", a scheme (a letter, then letters, digits, "+", "-" or
// ".", at most 32 bytes in all, then ":"), the characters an IRI reference
// admits, and ">", at most 2048 bytes; in a body of this shape every "<" must
// begin one. Because the scheme and its colon stand before any "/", space or
// ">", no "<" of such a body can begin an HTML element or an attribute of
// one: an element or attribute name never holds a colon, and an attribute
// needs white space that no IRI reference contains.
//
// A backslash is refused in this class: TOML, JSON and YAML decode "\u", "\x"
// and "\U" escapes, which would hide characters from the detectors. plainText
// already refuses "\u", "\x" and "&#"; "\U" is refused here.
//
// What the shapes cannot be: a JSON document or JSON lines (a valid container
// never reaches this check), markup (no element name can start a bracketed
// token), or multipart ("--"). An INI section name with a quoted subsection
// such as [remote "origin"] stays refused, as does a TOML table with a quoted
// name and any other body outside the two shapes: fail closed.

const (
	sectionNameLimit  = 64
	iriSchemeLimit    = 32
	iriReferenceLimit = 2048
)

// textDocument reports whether a text/plain body that plainText refuses only
// for its opening character is a plain-text document of one of the shapes
// above, to be inspected as text. Anything plainText refuses for another
// reason is refused here too.
func textDocument(text string) bool {
	if !plainTextText(text) || strings.Contains(text, `\U`) {
		return false
	}
	start := strings.TrimSpace(text)
	if start == "" {
		return false
	}
	switch start[0] {
	case '[':
		return sectionText(text)
	case '<':
		return iriReferenceText(text)
	}
	return false
}

// sectionText reports whether the first line of an INI or TOML document is a
// bracketed section header and nothing else.
func sectionText(text string) bool {
	line := strings.TrimSpace(text)
	if end := strings.IndexAny(line, "\r\n"); end >= 0 {
		line = line[:end]
	}
	if len(line) < 3 || line[0] != '[' || line[len(line)-1] != ']' {
		return false
	}
	name := line[1 : len(line)-1]
	if len(name) > sectionNameLimit {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !sectionNameByte(name[i]) {
			return false
		}
	}
	return true
}

// sectionNameByte reports whether c may stand in a section name: ASCII
// letters, digits, "." (TOML dotted tables), "-" and "_".
func sectionNameByte(c byte) bool {
	return asciiLetter(c) || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
}

// iriReferenceText reports whether every "<" of the text begins an IRI
// reference of the shape above, and the text holds at least one.
func iriReferenceText(text string) bool {
	references := 0
	for i := 0; i < len(text); {
		next := strings.IndexByte(text[i:], '<')
		if next < 0 {
			break
		}
		i += next
		size, ok := iriReferenceAt(text[i:])
		if !ok {
			return false
		}
		i += size
		references++
	}
	return references > 0
}

// iriReferenceAt measures the IRI reference that starts s and reports whether
// it is one: "<", a scheme and a colon, the characters an IRI reference
// admits, then ">".
func iriReferenceAt(s string) (int, bool) {
	limit := min(len(s), iriReferenceLimit)
	colon, ok := iriSchemeEnd(s, limit)
	if !ok {
		return 0, false
	}
	for i := colon + 1; i < limit; i++ {
		if s[i] == '>' {
			return i + 1, true
		}
		if !iriReferenceByte(s[i]) {
			return 0, false
		}
	}
	return 0, false
}

// iriSchemeEnd finds the colon that ends the scheme of the IRI reference at s:
// "<", a letter, then at most iriSchemeLimit more letters, digits, "+", "-"
// or ".", then ":".
func iriSchemeEnd(s string, limit int) (int, bool) {
	if limit < 4 || s[0] != '<' || !asciiLetter(s[1]) {
		return 0, false
	}
	for i := 2; i < limit; i++ {
		if s[i] == ':' {
			return i, true
		}
		if i > iriSchemeLimit || !schemeByte(s[i]) {
			return 0, false
		}
	}
	return 0, false
}

func schemeByte(c byte) bool {
	return asciiLetter(c) || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'
}

// iriReferenceByte reports whether c may stand inside an IRI reference: any
// visible character but the delimiters and characters an IRI reference
// excludes (RFC 3987, as N-Triples writes it).
func iriReferenceByte(c byte) bool {
	if c <= ' ' || c == 0x7f {
		return false
	}
	switch c {
	case '<', '>', '"', '{', '}', '|', '^', '`', '\\':
		return false
	}
	return true
}
