package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// heldOutJSONObject is a JSON object that keeps the key order the recorded
// case lists in cases.json. tests/efficacy.py decodes a case's body_json
// with json.loads (insertion-ordered dicts) and sends json.dumps of it, so
// the walker must keep the recorded order to send the same body bytes.
type heldOutJSONObject struct {
	keys   []string
	values map[string]any
}

// set records key's value, keeping the position of the key's first
// occurrence, the way a Python dict keeps it when a file repeats a key.
func (o *heldOutJSONObject) set(key string, value any) {
	if _, seen := o.values[key]; !seen {
		o.keys = append(o.keys, key)
	}
	o.values[key] = value
}

// decodeHeldOutCases decodes a recorded cases.json, routing each case's
// body_json through decodeHeldOutJSON so its objects keep the recorded
// key order the harness's rendering needs; every other field decodes as
// before.
func decodeHeldOutCases(raw []byte) ([]map[string]any, error) {
	var document struct {
		Cases []map[string]json.RawMessage `json:"cases"`
	}
	if e := json.Unmarshal(raw, &document); e != nil {
		return nil, e
	}
	cases := make([]map[string]any, len(document.Cases))
	for index, recorded := range document.Cases {
		caseMap := make(map[string]any, len(recorded))
		for key, rawValue := range recorded {
			if key == "body_json" {
				value, e := decodeHeldOutJSON(rawValue)
				if e != nil {
					return nil, fmt.Errorf("case %d: %w", index, e)
				}
				caseMap[key] = value
				continue
			}
			var value any
			if e := json.Unmarshal(rawValue, &value); e != nil {
				return nil, fmt.Errorf("case %d field %q: %w", index, key, e)
			}
			caseMap[key] = value
		}
		cases[index] = caseMap
	}
	return cases, nil
}

// decodeHeldOutJSON decodes raw JSON the way tests/efficacy.py decodes a
// case's body_json with json.loads: numbers keep their literal text and
// objects keep their recorded key order, so marshalHeldOutJSON can render
// the value with the same bytes json.dumps produces.
func decodeHeldOutJSON(raw []byte) (any, error) {
	if e := checkHeldOutJSONRawBytes(raw); e != nil {
		return nil, e
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, e := decodeHeldOutJSONValue(decoder)
	if e != nil {
		return nil, e
	}
	if _, e := decoder.Token(); !errors.Is(e, io.EOF) {
		return nil, fmt.Errorf("body_json: trailing data after the value")
	}
	return value, nil
}

// errHeldOutUnpairedEscape reports a surrogate escape that does not form
// a pair.
var errHeldOutUnpairedEscape = errors.New("body_json: a surrogate escape is not paired with its low half")

// checkHeldOutJSONRawBytes rejects raw JSON whose decoded form would not
// reproduce the recorded bytes: an escape that is only half of a pair,
// and bytes that are not UTF-8. Escapes are followed one by one inside
// strings, and only a \u escape is read as one, so an escaped backslash
// cannot hide or fake one.
func checkHeldOutJSONRawBytes(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("body_json: bytes are not valid UTF-8")
	}
	inString := false
	expectLow := false
	for i := 0; i < len(raw); {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			i++
			continue
		}
		if c != '\\' {
			if expectLow {
				return errHeldOutUnpairedEscape
			}
			if c == '"' {
				inString = false
			}
			i++
			continue
		}
		// Inside a string, at the backslash of an escape. Only a \u escape
		// carries surrogate digits; every other escape is two bytes.
		code, hasDigits := -1, false
		if i+5 < len(raw) && raw[i+1] == 'u' {
			code, hasDigits = heldOutHex4(raw[i+2:])
		}
		if hasDigits && code >= 0xdc00 && code <= 0xdfff && expectLow {
			expectLow = false
			i += 6
			continue
		}
		if expectLow {
			return errHeldOutUnpairedEscape
		}
		if !hasDigits {
			i += 2 // any other escape; a malformed one is the decoder's error
			continue
		}
		if code >= 0xd800 && code <= 0xdbff {
			expectLow = true
		} else if code >= 0xdc00 && code <= 0xdfff {
			return errHeldOutUnpairedEscape
		}
		i += 6
	}
	if expectLow {
		return errHeldOutUnpairedEscape
	}
	return nil
}

// heldOutHex4 reads the four hex digits of a \uXXXX escape at the start
// of raw, reporting false when four digits are not there.
func heldOutHex4(raw []byte) (int, bool) {
	if len(raw) < 4 {
		return 0, false
	}
	value := 0
	for _, c := range raw[:4] {
		digit := heldOutHexDigit(c)
		if digit < 0 {
			return 0, false
		}
		value = value<<4 | digit
	}
	return value, true
}

// heldOutHexDigit maps one hex digit, reporting -1 for anything else.
func heldOutHexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// decodeHeldOutJSONValue decodes one JSON value from decoder's token
// stream, building objects as heldOutJSONObject to keep key order.
func decodeHeldOutJSONValue(decoder *json.Decoder) (any, error) {
	token, e := decoder.Token()
	if e != nil {
		return nil, e
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return token, nil // string, number, bool or null
	}
	switch delim {
	case '{':
		return decodeHeldOutJSONObject(decoder)
	case '[':
		return decodeHeldOutJSONArray(decoder)
	default:
		return nil, fmt.Errorf("body_json: unexpected delimiter %q", delim)
	}
}

// decodeHeldOutJSONObject decodes an object already opened on decoder.
func decodeHeldOutJSONObject(decoder *json.Decoder) (any, error) {
	object := &heldOutJSONObject{values: map[string]any{}}
	for decoder.More() {
		keyToken, e := decoder.Token()
		if e != nil {
			return nil, e
		}
		key, isText := keyToken.(string)
		if !isText {
			return nil, fmt.Errorf("body_json: object key is not a string")
		}
		value, e := decodeHeldOutJSONValue(decoder)
		if e != nil {
			return nil, e
		}
		object.set(key, value)
	}
	if _, e := decoder.Token(); e != nil { // closing brace
		return nil, e
	}
	return object, nil
}

// decodeHeldOutJSONArray decodes an array already opened on decoder.
func decodeHeldOutJSONArray(decoder *json.Decoder) (any, error) {
	array := []any{}
	for decoder.More() {
		value, e := decodeHeldOutJSONValue(decoder)
		if e != nil {
			return nil, e
		}
		array = append(array, value)
	}
	if _, e := decoder.Token(); e != nil { // closing bracket
		return nil, e
	}
	return array, nil
}

// marshalHeldOutJSON renders a decoded body_json value the way
// tests/efficacy.py's json.dumps renders it for the wire: ", " and ": "
// separators, ASCII \uXXXX escapes for every code point outside printable
// ASCII, the recorded key order, and numbers as Python writes them. A
// value the rendering cannot reproduce is an error, never a silent
// approximation: the walker must inspect the bytes the harness sends.
func marshalHeldOutJSON(value any) (string, error) {
	var out strings.Builder
	if e := writeHeldOutJSON(&out, value); e != nil {
		return "", e
	}
	return out.String(), nil
}

// writeHeldOutJSON writes one decoded body_json value as json.dumps does.
func writeHeldOutJSON(out *strings.Builder, value any) error {
	switch typed := value.(type) {
	case string:
		writeHeldOutJSONString(out, typed)
	case *heldOutJSONObject:
		return writeHeldOutJSONObject(out, typed)
	case map[string]any:
		// A case written by hand in a Go test has no recorded order;
		// sorted keys keep the walker's request deterministic.
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		sorted := &heldOutJSONObject{values: make(map[string]any, len(keys))}
		for _, key := range keys {
			sorted.set(key, typed[key])
		}
		return writeHeldOutJSONObject(out, sorted)
	case []any:
		out.WriteByte('[')
		for index, item := range typed {
			if index > 0 {
				out.WriteString(", ")
			}
			if e := writeHeldOutJSON(out, item); e != nil {
				return fmt.Errorf("item %d: %w", index, e)
			}
		}
		out.WriteByte(']')
	case json.Number:
		text, e := heldOutNumberText(typed)
		if e != nil {
			return e
		}
		out.WriteString(text)
	case int:
		out.WriteString(strconv.Itoa(typed))
	case float64:
		text, e := heldOutFloatText(typed)
		if e != nil {
			return e
		}
		out.WriteString(text)
	case bool:
		out.WriteString(strconv.FormatBool(typed))
	case nil:
		out.WriteString("null")
	default:
		return fmt.Errorf("body_json value of type %T has no harness rendering", value)
	}
	return nil
}

// writeHeldOutJSONObject writes an object with json.dumps's separators.
func writeHeldOutJSONObject(out *strings.Builder, object *heldOutJSONObject) error {
	out.WriteByte('{')
	for index, key := range object.keys {
		if index > 0 {
			out.WriteString(", ")
		}
		writeHeldOutJSONString(out, key)
		out.WriteString(": ")
		if e := writeHeldOutJSON(out, object.values[key]); e != nil {
			return fmt.Errorf("field %q: %w", key, e)
		}
	}
	out.WriteByte('}')
	return nil
}

// heldOutHexDigits is the lowercase hex alphabet json.dumps uses in its
// \uXXXX escapes.
const heldOutHexDigits = "0123456789abcdef"

// writeHeldOutJSONString writes s quoted the way json.dumps quotes it with
// its ASCII defaults: printable ASCII except the quote and the backslash
// stands as it is, and every other code point becomes a \uXXXX escape (a
// surrogate pair above the BMP).
func writeHeldOutJSONString(out *strings.Builder, s string) {
	out.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\f':
			out.WriteString(`\f`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case r >= 0x20 && r < 0x7f:
			out.WriteRune(r)
		case r <= 0xffff:
			writeHeldOutUnicodeEscape(out, r)
		default:
			upper, lower := utf16.EncodeRune(r)
			writeHeldOutUnicodeEscape(out, upper)
			writeHeldOutUnicodeEscape(out, lower)
		}
	}
	out.WriteByte('"')
}

// writeHeldOutUnicodeEscape writes one \uXXXX escape.
func writeHeldOutUnicodeEscape(out *strings.Builder, r rune) {
	out.WriteString(`\u`)
	out.WriteByte(heldOutHexDigits[(r>>12)&0xf])
	out.WriteByte(heldOutHexDigits[(r>>8)&0xf])
	out.WriteByte(heldOutHexDigits[(r>>4)&0xf])
	out.WriteByte(heldOutHexDigits[r&0xf])
}

// heldOutNumberText renders a recorded number the way json.dumps renders
// what json.loads produced: an integer literal keeps its digits (Python's
// int), and anything else is a float in Python's repr form.
func heldOutNumberText(number json.Number) (string, error) {
	text := string(number)
	if !strings.ContainsAny(text, ".eE") {
		if text == "-0" {
			return "0", nil // json.loads("-0") is the integer zero
		}
		return text, nil
	}
	value, e := strconv.ParseFloat(text, 64)
	if e != nil {
		return "", fmt.Errorf("body_json number %s: %w", text, e)
	}
	return heldOutFloatText(value)
}

// heldOutFloatText renders f the way Python's repr does, which is what
// json.dumps writes for a float: shortest digits that round-trip, fixed
// notation while the decimal exponent stays between -4 and 15, at least
// one fraction digit, and at least two exponent digits in scientific
// notation.
func heldOutFloatText(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("body_json float %v has no harness rendering", f)
	}
	sign := ""
	if math.Signbit(f) {
		sign = "-"
		f = -f
	}
	// "d.dddde±XX" (the point is omitted when the fraction is empty):
	// shortest digits plus the first digit's exponent.
	scientific := strconv.FormatFloat(f, 'e', -1, 64)
	marker := strings.IndexByte(scientific, 'e')
	mantissa := scientific[:marker]
	dot := strings.IndexByte(mantissa, '.')
	digits := mantissa
	if dot >= 0 {
		digits = mantissa[:dot] + mantissa[dot+1:]
	}
	exponent, e := strconv.Atoi(scientific[marker+1:])
	if e != nil {
		return "", fmt.Errorf("body_json float %v: %w", f, e)
	}
	if exponent < -4 || exponent > 15 {
		return sign + heldOutScientificFloat(digits, exponent), nil
	}
	return sign + heldOutFixedFloat(digits, exponent), nil
}

// heldOutFixedFloat places the decimal point inside digits for a value
// whose decimal exponent is between -4 and 15.
func heldOutFixedFloat(digits string, exponent int) string {
	var out strings.Builder
	switch {
	case exponent >= 0:
		if len(digits) > exponent+1 {
			out.WriteString(digits[:exponent+1])
			out.WriteByte('.')
			out.WriteString(digits[exponent+1:])
		} else {
			out.WriteString(digits)
			out.WriteString(strings.Repeat("0", exponent+1-len(digits)))
			out.WriteString(".0")
		}
	default:
		out.WriteString("0.")
		out.WriteString(strings.Repeat("0", -exponent-1))
		out.WriteString(digits)
	}
	return out.String()
}

// heldOutScientificFloat writes digits in json.dumps's exponent form.
func heldOutScientificFloat(digits string, exponent int) string {
	var out strings.Builder
	out.WriteByte(digits[0])
	if len(digits) > 1 {
		out.WriteByte('.')
		out.WriteString(digits[1:])
	}
	out.WriteByte('e')
	if exponent >= 0 {
		out.WriteByte('+')
	} else {
		out.WriteByte('-')
		exponent = -exponent
	}
	if exponent < 10 {
		out.WriteByte('0')
	}
	out.WriteString(strconv.Itoa(exponent))
	return out.String()
}

// TestMarshalHeldOutJSON pins the body bytes against Python's json.dumps,
// the rendering tests/efficacy.py sends, for the shapes the recorded sets
// carry: recorded key order, multi-key objects, non-ASCII text, markup
// characters, control characters, numbers, booleans, null and nesting.
// The wanted strings are json.dumps output, written out here so the pin
// never passes through this file's own code.
func TestMarshalHeldOutJSON(t *testing.T) {
	for _, c := range []struct {
		name  string
		value any
		want  string
	}{
		{"header-injection value", mustDecodeHeldOutJSON(t, `{"text": "\u560dContent-Type: text/html"}`), `{"text": "\u560dContent-Type: text/html"}`},
		{"line separator", mustDecodeHeldOutJSON(t, `{"text": "\u2028Set-Cookie: ***"}`), `{"text": "\u2028Set-Cookie: ***"}`},
		{"recorded order with markup and an int", mustDecodeHeldOutJSON(t, `{"name": "logo<svg>.png", "size": 44, "note": "\u560d caf\u00e9 \ud83d\ude80"}`), `{"name": "logo<svg>.png", "size": 44, "note": "\u560d caf\u00e9 \ud83d\ude80"}`},
		{"numbers, booleans, null and nesting", mustDecodeHeldOutJSON(t, `{"duration": 31.2, "count": 3, "ok": true, "none": null, "arr": [1, "two", {"deep": false}]}`), `{"duration": 31.2, "count": 3, "ok": true, "none": null, "arr": [1, "two", {"deep": false}]}`},
		{"key order is the recorded one", mustDecodeHeldOutJSON(t, `{"z": 1, "a": 2, "m": 3}`), `{"z": 1, "a": 2, "m": 3}`},
		{"delete and control characters", mustDecodeHeldOutJSON(t, `{"a\u007fb": "ctrl\u0001\u001f"}`), `{"a\u007fb": "ctrl\u0001\u001f"}`},
		{"float forms", mustDecodeHeldOutJSON(t, `{"f": 99.5, "g": 0.05, "h": 1e16, "i": 1e-5, "j": 30.0}`), `{"f": 99.5, "g": 0.05, "h": 1e+16, "i": 1e-05, "j": 30.0}`},
		{"hand-built map sorts its keys", map[string]any{"b": 1, "a": 2}, `{"a": 2, "b": 1}`},
		{"hand-built numbers", map[string]any{"f": 99.5, "i": 3}, `{"f": 99.5, "i": 3}`},
	} {
		got, e := marshalHeldOutJSON(c.value)
		if e != nil || got != c.want {
			t.Errorf("%s: marshalHeldOutJSON = %q, %v; want %q", c.name, got, e, c.want)
		}
	}
}

// mustDecodeHeldOutJSON decodes one JSON document for the tests below.
func mustDecodeHeldOutJSON(t *testing.T, raw string) any {
	t.Helper()
	value, e := decodeHeldOutJSON([]byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	return value
}

// TestDecodeHeldOutJSON pins the decoder's failure paths: trailing data
// after the value, a number Python could not produce from the file, a
// recorded value whose decoded form the rendering could not reproduce,
// and bytes that are not UTF-8. An escaped backslash must not be read as
// the start of an escape, and a paired surrogate escape must survive.
func TestDecodeHeldOutJSON(t *testing.T) {
	if _, e := decodeHeldOutJSON([]byte(`{"a": 1} x`)); e == nil {
		t.Error("trailing data after the value must be an error")
	}
	if _, e := decodeHeldOutJSON([]byte(`{"a": nope}`)); e == nil {
		t.Error("malformed JSON must be an error")
	}
	if _, e := marshalHeldOutJSON(mustDecodeHeldOutJSON(t, `{"big": 1e999}`)); e == nil {
		t.Error("a number out of float range must be an error")
	}
	for name, raw := range map[string]string{
		"high surrogate alone":       `{"a": "\ud800"}`,
		"low surrogate alone":        `{"a": "\udc00"}`,
		"high surrogate then text":   `{"a": "\ud800x"}`,
		"high then low with a break": `{"a": "\ud800\n\udc00"}`,
		"two high surrogates":        `{"a": "\ud800\ud800"}`,
		"uppercase digits":           `{"a": "\uD800"}`,
		"surrogate in a key":         `{"\ud800": 1}`,
		"high surrogate at the end":  `{"a": "\ud800`,
		"lone low after plain text":  `{"a": "\nd800\udc00"}`,
	} {
		if _, e := decodeHeldOutJSON([]byte(raw)); e == nil {
			t.Errorf("%s: a surrogate escape without its pair must be an error", name)
		}
	}
	if _, e := decodeHeldOutJSON([]byte("{\"a\": \"\xc3\"}")); e == nil {
		t.Error("bytes that are not UTF-8 must be an error")
	}
	// A recorded escape an escaped backslash produces is ordinary text and
	// must keep its rendering.
	value := mustDecodeHeldOutJSON(t, `{"a": "\\ud800"}`)
	if got, e := marshalHeldOutJSON(value); e != nil || got != `{"a": "\\ud800"}` {
		t.Errorf("escaped backslash: marshalHeldOutJSON = %q, %v; want the recorded text back", got, e)
	}
	// A two-byte escape is not a \u escape: the characters after it stay
	// ordinary text, whatever digits they spell.
	for _, raw := range []string{`{"a": "\\dc00"}`, `{"a": "\nd800"}`} {
		roundTripped := mustDecodeHeldOutJSON(t, raw)
		if got, e := marshalHeldOutJSON(roundTripped); e != nil || got != raw {
			t.Errorf("two-byte escape %q: marshalHeldOutJSON = %q, %v; want the recorded text back", raw, got, e)
		}
	}
}
