package app

import (
	"net/http"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// JSON object keys (issue #854). The engine's JSON body processor flattens a
// document into arguments named for the whole path (json.account.role), so
// an object key reaches the argument-name rules only as the tail of a
// longer name. The application receives the key itself, so each key is
// added to the main signature transaction as an argument named
// json_key.<n> (n = the key's position among the body's object keys), like
// a path segment or an application-defined header value
// (path_inspection.go, header_inspection.go): the same detectors,
// threshold, confirmations and exclusions apply, at no extra transaction.
// Ordinary identifier-shaped keys are skipped (syntaxFree,
// header_inspection.go), so routine documents add no arguments at all.
//
// The key reader is a lexer-only pass over the inspected body prefix, not a
// parser: a key is a string followed, after whitespace, by a colon, which in
// a document any decoder accepts is exactly an object member name. A
// document a strict parser refuses still has its keys read — a body that
// fails closed keeps the raw text's weight — and escapes are decoded the way
// the application receives them, so a key written with \u escapes is scored
// as its decoded text. Unknown escapes stay as written; an unterminated
// string ends at its own position, so keys before it survive. A document
// with more than jsonKeyInspectMaxValues keys that carry syntax, or one
// longer than jsonKeyInspectMaxKeyBytes, is recorded as inspection
// "json_key_limit" and, in Block mode, rejected — the same bound the header
// and path channels keep.
const (
	jsonKeyArgumentPrefix     = "json_key."
	jsonKeyInspectMaxValues   = 64
	jsonKeyInspectMaxKeyBytes = 4 << 10
)

// jsonKeyArgument is one JSON object key added to the transaction.
type jsonKeyArgument struct {
	name  string // argument name: json_key.<n>
	value string // the decoded key text
}

// jsonKeyArguments returns the JSON object keys of a body to inspect, in
// order of appearance. limit is true when more than
// jsonKeyInspectMaxValues keys need inspection or one exceeds
// jsonKeyInspectMaxKeyBytes; the caller fails closed.
func jsonKeyArguments(body []byte) (out []jsonKeyArgument, limit bool) {
	seen := 0
	for i := 0; i < len(body); {
		if body[i] != '"' {
			i++
			continue
		}
		next := jsonStringEnd(body, i)
		if !jsonObjectKeyAt(body, next) {
			// A value is never a key: no need to decode its text.
			i = next
			continue
		}
		key, _ := jsonBodyString(body, i)
		i = next
		// A string a colon follows is an object key; the count names every
		// key, skipped ones included, so json_key.<n> keeps its position.
		seen++
		if strings.TrimSpace(key) == "" || syntaxFree(key) {
			continue
		}
		if len(out) >= jsonKeyInspectMaxValues || len(key) > jsonKeyInspectMaxKeyBytes {
			return out, true
		}
		out = append(out, jsonKeyArgument{name: jsonKeyArgumentPrefix + strconv.Itoa(seen-1), value: key})
	}
	return out, false
}

// jsonObjectKeyAt reports whether a colon follows position i in body, after
// JSON's whitespace: the string that just ended is an object member name.
func jsonObjectKeyAt(body []byte, i int) bool {
	for j := i; j < len(body); j++ {
		if !jsonSpace(body[j]) {
			return body[j] == ':'
		}
	}
	return false
}

// jsonSpace reports whether c is JSON's whitespace.
func jsonSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// jsonBodyString reads the string literal opening at body[start] (its
// opening quote) and returns its decoded text with the index after its
// closing quote. Escapes decode the way the application receives them; an
// unknown escape stays as written; an unterminated literal ends at its own
// position, at the end of the body.
func jsonBodyString(body []byte, start int) (string, int) {
	for i := start + 1; i < len(body); i++ {
		switch body[i] {
		case '"':
			return string(body[start+1 : i]), i + 1
		case '\\':
			return jsonBodyStringEscaped(body, start)
		}
	}
	return jsonBodyStringEscaped(body, start)
}

// jsonBodyStringEscaped reads a string literal that holds an escape, or one
// that is unterminated: the escape-aware decoder behind jsonBodyString.
func jsonBodyStringEscaped(body []byte, start int) (string, int) {
	var out strings.Builder
	i := start + 1
	for i < len(body) {
		switch c := body[i]; {
		case c == '"':
			return out.String(), i + 1
		case c != '\\':
			out.WriteByte(c)
			i++
		case i+1 >= len(body):
			// A trailing backslash ends the literal; the key text before it
			// survives, and the scan continues after the body.
			return out.String(), len(body)
		default:
			text, width := jsonStringEscape(body, i)
			out.WriteString(text)
			i += width
		}
	}
	return out.String(), len(body)
}

// jsonStringEnd returns the index after the closing quote of the string
// literal opening at body[start], or len(body) when the literal is
// unterminated, without decoding the text. It advances over escapes with
// jsonBodyString's escape widths.
func jsonStringEnd(body []byte, start int) int {
	for i := start + 1; i < len(body); {
		switch body[i] {
		case '"':
			return i + 1
		case '\\':
			i += jsonEscapeWidth(body, i)
		default:
			i++
		}
	}
	return len(body)
}

// jsonEscapeWidth reports how many bytes the escape at body[i] spans, the
// same width jsonStringEscape consumes.
func jsonEscapeWidth(body []byte, i int) int {
	if i+1 >= len(body) {
		return len(body) - i
	}
	if _, ok := jsonStringEscapes[body[i+1]]; ok || body[i+1] != 'u' {
		return 2
	}
	if _, width, ok := jsonUnicodeEscape(body, i+2); ok {
		return width + 2
	}
	return 2
}

// jsonStringEscapes are the escapes with a one-character replacement.
var jsonStringEscapes = map[byte]string{
	'"':  `"`,
	'\\': `\`,
	'/':  `/`,
	'b':  "\b",
	'f':  "\f",
	'n':  "\n",
	'r':  "\r",
	't':  "\t",
}

// jsonStringEscape decodes the escape at body[i] (a backslash). It returns
// the decoded text and the bytes the escape spans, backslash included; a \u
// escape with fewer than four hexadecimal digits stays as written.
func jsonStringEscape(body []byte, i int) (string, int) {
	if replacement, ok := jsonStringEscapes[body[i+1]]; ok {
		return replacement, 2
	}
	if body[i+1] != 'u' {
		return string(body[i : i+2]), 2
	}
	r, width, ok := jsonUnicodeEscape(body, i+2)
	if !ok {
		return `\u`, 2
	}
	return string(r), width + 2
}

// jsonUnicodeEscape reads the four hexadecimal digits at i (after the
// backslash and u of a \u escape), with a second \u escape when the first
// names a high surrogate. It returns the rune it names, the digits consumed
// and whether the escape was complete; an unpaired surrogate names the
// replacement character, the text a decoder hands the application.
func jsonUnicodeEscape(body []byte, i int) (rune, int, bool) {
	first, ok := jsonHex4(body, i)
	if !ok {
		return 0, 0, false
	}
	high, low := first >= 0xd800 && first <= 0xdbff, first >= 0xdc00 && first <= 0xdfff
	if second, width, paired := jsonSurrogateLow(body, i+4); high && paired {
		return utf16.DecodeRune(first, second), 4 + width, true
	}
	if high || low {
		return utf8.RuneError, 4, true
	}
	return first, 4, true
}

// jsonSurrogateLow reads the low half of a surrogate pair at i (the \u
// escape that follows a high half's four digits). It returns the half, the
// digits consumed and whether the pair is complete.
func jsonSurrogateLow(body []byte, i int) (rune, int, bool) {
	if i+6 > len(body) || body[i] != '\\' || body[i+1] != 'u' {
		return 0, 0, false
	}
	second, ok := jsonHex4(body, i+2)
	if !ok || second < 0xdc00 || second > 0xdfff {
		return 0, 0, false
	}
	return second, 6, true
}

// jsonHex4 reads four hexadecimal digits at the start of raw, reporting
// false when four digits are not there.
func jsonHex4(raw []byte, i int) (rune, bool) {
	if i+4 > len(raw) {
		return 0, false
	}
	value := rune(0)
	for _, c := range raw[i : i+4] {
		digit := jsonHexDigit(c)
		if digit < 0 {
			return 0, false
		}
		value = value<<4 | digit
	}
	return value, true
}

// jsonHexDigit maps one hexadecimal digit, reporting -1 for anything else.
func jsonHexDigit(c byte) rune {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0')
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return rune(c-'A') + 10
	}
	return -1
}

// feedJSONKeyArguments adds the JSON object keys of the inspected body as
// arguments when the transaction reads the body with the JSON processor:
// every content type the engine decodes as JSON (application/json and +json
// media types, JSON lines sent as text/plain, CSP reports) feeds its keys,
// and no other body does. The keys within the bound are added even when a
// later one exceeds it, so Observe mode inspects them.
func (d *managedInspection) feedJSONKeyArguments(tx types.Transaction, inspected []byte) (bool, int) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return false, 0
	}
	if state.Variables().RequestBodyProcessor().Get() != jsonProcessor {
		return false, 0
	}
	arguments, limit := jsonKeyArguments(inspected)
	for _, argument := range arguments {
		tx.AddGetRequestArgument(argument.name, argument.value)
	}
	if limit {
		d.result.Inspection = "json_key_limit"
		if d.options.Mode == "block" {
			return true, http.StatusForbidden
		}
	}
	return false, 0
}
