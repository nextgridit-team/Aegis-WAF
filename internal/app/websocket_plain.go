package app

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// The plain-text share of the WebSocket first check. The check is inverted
// from a suspicion list: a message skips the full engine only when it is
// positively plain, and every other message is sent on. A message is judged
// per JSON leaf, member names included; a message that only looks like JSON
// is judged as the raw text it is, and its syntax characters refuse it.
//
// The text is first brought into the form the engine compares: Unicode
// compatibility folding, which maps fullwidth and compatibility forms onto
// ASCII, ASCII case, and the confusable homoglyph mapping the host check
// reads. A character that folds to an ASCII character is judged as that
// character. Letters, digits, spaces and punctuation of scripts that fold
// to nothing in ASCII are plain, so ordinary Japanese, Chinese or Arabic
// chat stays cheap.
//
// Plain text is letters, digits, spaces and ordinary sentence punctuation:
// no URL scheme or '//', no host or address with a port or path, no path,
// no control or mark character, no symbol, and no word from the rule data
// (command names, versioned names, the listed words). An ordinary public
// link costs a full check like any other message; the check builds no
// second address parser to decide otherwise.

// websocketMessagePlain reports whether a client text message is positively
// plain and skips the full engine. It never decides that a message is safe
// to act on; a plain answer only skips the full pass, and the full-check
// budget, close decisions and signals are unchanged.
func websocketMessagePlain(payload []byte) bool {
	if len(payload) == 0 {
		return true
	}
	if websocketLooksJSON(payload) {
		if value, ok := parseWebsocketJSON(payload); ok {
			return websocketPlainJSONValue(value)
		}
	}
	return websocketPlainText(string(payload))
}

// websocketPlainJSONValue reports whether every leaf of a parsed JSON
// document is plain: each member name and each scalar string value is
// judged as text, and numbers, booleans and null are plain as they stand.
func websocketPlainJSONValue(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			if !websocketPlainText(key) || !websocketPlainJSONValue(item) {
				return false
			}
		}
	case []any:
		for _, item := range typed {
			if !websocketPlainJSONValue(item) {
				return false
			}
		}
	case string:
		return websocketPlainText(typed)
	}
	return true
}

// websocketPlainText reports whether one text — a whole non-JSON message, a
// JSON leaf value or a JSON member name — is positively plain: every
// character is plain in its folded image, the image names no address shape,
// and no listed word, sequence, path segment or rule-data command name
// occurs in it.
func websocketPlainText(text string) bool {
	image, plain := websocketFoldedImage(text)
	if !plain {
		return false
	}
	if websocketImageNamesAddress(image) {
		return false
	}
	if websocketScanWords(image) || websocketScanSequences(image) || websocketScanOSSegments(image) {
		return false
	}
	return !websocketScanCommandWords(image)
}

// websocketFoldedImage returns the ASCII image the engine compares for a
// text, and whether every character of the text is plain. The text is
// compatibility-folded first, which maps fullwidth and compatibility forms
// onto ASCII. A run of ASCII letters and digits is read as itself, folded to
// lower case. A run of letters outside ASCII is read through the host
// check's homoglyph mapping when every letter of it maps to ASCII — the way
// the engine separates such letters, run boundaries always separate the
// words beside them — and is not read at all when one does not: it
// contributes a separator, so a fragment of it cannot spell a rule-data
// word and ordinary text of a script that folds to nothing in ASCII stays
// plain. Other characters are judged one by one: an allowed ASCII character
// as itself, a space for a character of another script, and any other
// character refuses the text.
func websocketFoldedImage(text string) ([]byte, bool) {
	if strings.ContainsFunc(text, func(r rune) bool { return r >= utf8.RuneSelf }) {
		text = norm.NFKC.String(text)
	}
	image := make([]byte, 0, len(text))
	for index := 0; index < len(text); {
		r, size := utf8.DecodeRuneInString(text[index:])
		switch {
		case r < utf8.RuneSelf && websocketASCIILetterOrDigit(text[index]):
			index = websocketAppendASCIIRun(&image, text, index)
		case r >= utf8.RuneSelf && websocketRuneLetterOrDigit(r):
			index = websocketAppendNonASCIIRun(&image, text, index)
		default:
			b, ok := websocketFoldedSeparator(r, text[index])
			if !ok {
				return nil, false
			}
			image = append(image, b)
			index += size
		}
	}
	return image, true
}

// websocketAppendASCIIRun appends the folded image of the maximal run of
// ASCII letters and digits that starts at index, and returns the run's end.
func websocketAppendASCIIRun(image *[]byte, text string, index int) int {
	next := index + 1
	for next < len(text) && websocketASCIILetterOrDigit(text[next]) {
		next++
	}
	for position := index; position < next; position++ {
		*image = append(*image, websocketLowerASCII(text[position]))
	}
	return next
}

// websocketAppendNonASCIIRun appends the image of the maximal run of
// non-ASCII letters and digits that starts at index, and returns the run's
// end.
func websocketAppendNonASCIIRun(image *[]byte, text string, index int) int {
	next := websocketNonASCIIRunEnd(text, index)
	websocketAppendHomoglyphRun(image, text[index:next])
	return next
}

// websocketASCIILetterOrDigit reports whether b is an ASCII letter or digit.
func websocketASCIILetterOrDigit(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// websocketRuneLetterOrDigit reports whether r is a letter or digit.
func websocketRuneLetterOrDigit(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// websocketNonASCIIRunEnd returns the end of the maximal run of non-ASCII
// letters and digits that starts at index.
func websocketNonASCIIRunEnd(text string, index int) int {
	for index < len(text) {
		r, size := utf8.DecodeRuneInString(text[index:])
		if r < utf8.RuneSelf || !websocketRuneLetterOrDigit(r) {
			return index
		}
		index += size
	}
	return index
}

// websocketAppendHomoglyphRun appends the image of one run of non-ASCII
// letters and digits: the run's homoglyph image when every letter of it
// maps to ASCII, and a separator when one does not. A separator also stands
// before and after the image, the way the engine separates such letters
// from the words beside them.
func websocketAppendHomoglyphRun(image *[]byte, run string) {
	if len(*image) > 0 && websocketASCIILetterOrDigit((*image)[len(*image)-1]) {
		*image = append(*image, ' ')
	}
	mapped := make([]byte, 0, len(run))
	for _, r := range run {
		letters, ok := confusableASCII[r]
		if !ok {
			*image = append(*image, ' ')
			return
		}
		for index := 0; index < len(letters); index++ {
			mapped = append(mapped, websocketLowerASCII(letters[index]))
		}
	}
	*image = append(*image, mapped...)
	*image = append(*image, ' ')
}

// websocketFoldedSeparator judges one character that is not part of a
// letter or digit run and returns its image byte: an allowed ASCII
// character, with whitespace folded to a space, or a space for a character
// of another script that folds to nothing in ASCII. Any other character —
// a mark, a symbol, a control byte, a path or comment character — refuses
// the text.
func websocketFoldedSeparator(r rune, b byte) (byte, bool) {
	if r < utf8.RuneSelf {
		if !websocketPlainASCII(b) {
			return 0, false
		}
		return websocketPlainWhitespaceByte(b), true
	}
	if !websocketPlainFoldedRune(r) {
		return 0, false
	}
	return ' ', true
}

// websocketPlainWhitespaceByte returns the image of one allowed ASCII
// character that is not part of a letter or digit run: itself, folded to
// lower case, with whitespace folded to a space.
func websocketPlainWhitespaceByte(b byte) byte {
	if b == '\t' || b == '\n' || b == '\r' {
		return ' '
	}
	return websocketLowerASCII(b)
}

// websocketPlainASCII reports whether b may occur in plain ASCII text: a
// letter, a digit, whitespace, or ordinary sentence punctuation. Every
// other ASCII byte — a mark, a path or comment character, a control byte —
// refuses the text.
func websocketPlainASCII(b byte) bool {
	return websocketASCIILetterOrDigit(b) || strings.IndexByte(" \t\n\r.,!?:-_", b) >= 0
}

// websocketPlainFoldedRune reports whether a character that folds to nothing
// in ASCII is plain: a letter, digit, space or punctuation of its script.
// A symbol (an emoji, a currency sign), a combining mark and a format
// character are not plain.
func websocketPlainFoldedRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) || unicode.IsPunct(r)
}

// websocketImageNamesAddress reports whether the folded image carries a URL
// scheme or a host with a port: a doubled colon, the shape of an IPv6
// address, or a colon that carries a scheme or a port itself. A time of day
// such as 12:30 carries none of these shapes and stays plain.
func websocketImageNamesAddress(image []byte) bool {
	if bytes.Contains(image, []byte("::")) {
		return true
	}
	for index := 0; index < len(image); index++ {
		if image[index] == ':' && websocketColonNamesAddress(image, index) {
			return true
		}
	}
	return false
}

// websocketColonNamesAddress reports whether the colon at image[index]
// carries a URL scheme or a host with a port: a run of name bytes that
// starts with a letter, at least two bytes long, in front of it, or a
// dotted run, the shape of a numeric host.
func websocketColonNamesAddress(image []byte, index int) bool {
	if colonFollowsSpace(image, index) {
		return false
	}
	start := index
	for start > 0 && websocketCommandNameByte(image[start-1]) {
		start--
	}
	if index-start >= 2 && image[start] >= 'a' && image[start] <= 'z' {
		return true
	}
	return start < index && bytes.IndexByte(image[start:index], '.') >= 0
}

// colonFollowsSpace reports whether the colon at image[index] is followed
// by a space or ends the image, the shape of ordinary prose.
func colonFollowsSpace(image []byte, index int) bool {
	return index+1 >= len(image) || image[index+1] == ' '
}
