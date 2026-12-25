package app

import (
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Well-known-text geometry literals (issue #485), part of prose confirmation.
// Applications that import maps send geometry text such as
// POLYGON((9.98 53.55, 10.02 53.55, ...)), which rule 942151 reads as an SQL
// function call, because POINT, POLYGON, LINESTRING and the other geometry
// types are also names of SQL functions.
//
// The weight of the rule on a request argument is left out when every value is
// one well-known-text geometry literal: one of the seven geometry types, an
// optional dimension marker, EMPTY, or coordinate numbers, commas and
// parentheses in the shape the type requires. The whole value has to be the
// literal, so a geometry name anywhere else, a word or operator inside the
// parentheses, a quote, a comment, an escape, a semicolon or a second value
// keeps its weight. Only a geometry collection may hold further geometry
// literals, up to a depth bound.
//
// A point holds 2 to 4 decimal numbers separated by blanks, and no letter can
// stand among the numbers. A confirmed value therefore holds no SQL keyword,
// operator or string delimiter that could change the statement around it.

const (
	// geometryMaxBytes bounds all values of an argument.
	geometryMaxBytes = 16 << 10
	// geometryMaxTokens bounds the tokens read from one value.
	geometryMaxTokens = geometryMaxBytes
	// geometryMaxDepth bounds nested geometry collections.
	geometryMaxDepth = 8
	// geometryMinOrdinates and geometryMaxOrdinates bound the numbers of one
	// point.
	geometryMinOrdinates = 2
	geometryMaxOrdinates = 4
)

// wktKind identifies one well-known-text geometry type.
type wktKind int

const (
	wktUnknown wktKind = iota
	wktPoint
	wktLineString
	wktPolygon
	wktMultiPoint
	wktMultiLineString
	wktMultiPolygon
	wktCollection
)

// geometryKinds are the names of the geometry types of well-known text.
var geometryKinds = map[string]wktKind{
	"point": wktPoint, "linestring": wktLineString, "polygon": wktPolygon,
	"multipoint": wktMultiPoint, "multilinestring": wktMultiLineString,
	"multipolygon": wktMultiPolygon, "geometrycollection": wktCollection,
}

// geometryDimensions are the optional dimension markers behind a geometry type.
var geometryDimensions = wordSet(`z m zm`)

// wktTokenKind is one token of a geometry literal.
type wktTokenKind int

const (
	wktEnd wktTokenKind = iota
	wktInvalid
	wktWord
	wktNumber
	wktOpen
	wktClose
	wktComma
)

// wktPunctuation maps the punctuation characters of a geometry literal.
var wktPunctuation = map[byte]wktTokenKind{'(': wktOpen, ')': wktClose, ',': wktComma}

// wktToken is one token and whether a blank stood in front of it.
type wktToken struct {
	kind   wktTokenKind
	text   string
	spaced bool
}

// wktScanner reads the tokens of one geometry value.
type wktScanner struct {
	text  string
	at    int
	count int
	ahead bool
	next  wktToken
}

// peek returns the next token without consuming it.
func (s *wktScanner) peek() wktToken {
	if !s.ahead {
		s.next, s.ahead = s.read(), true
	}
	return s.next
}

// take returns the next token.
func (s *wktScanner) take() wktToken {
	if s.ahead {
		s.ahead = false
		return s.next
	}
	return s.read()
}

// read scans one token.
func (s *wktScanner) read() wktToken {
	s.count++
	if s.count > geometryMaxTokens {
		return wktToken{kind: wktInvalid}
	}
	spaced := s.skipSpace()
	if s.at == len(s.text) {
		return wktToken{kind: wktEnd, spaced: spaced}
	}
	return s.readToken(spaced)
}

// skipSpace skips blanks and reports whether there was one.
func (s *wktScanner) skipSpace() bool {
	spaced := false
	for s.at < len(s.text) && wktSpace(s.text[s.at]) {
		s.at, spaced = s.at+1, true
	}
	return spaced
}

// readToken scans the token at the current position.
func (s *wktScanner) readToken(spaced bool) wktToken {
	ch := s.text[s.at]
	if kind, ok := wktPunctuation[ch]; ok {
		s.at++
		return wktToken{kind: kind, text: string(ch), spaced: spaced}
	}
	if wktLetter(ch) {
		return s.readWord(spaced)
	}
	if ch == '+' || ch == '-' || wktDigit(ch) {
		return s.readNumber(spaced)
	}
	return wktToken{kind: wktInvalid}
}

// readWord scans a run of ASCII letters.
func (s *wktScanner) readWord(spaced bool) wktToken {
	start := s.at
	for s.at < len(s.text) && wktLetter(s.text[s.at]) {
		s.at++
	}
	return wktToken{kind: wktWord, text: s.text[start:s.at], spaced: spaced}
}

// readNumber scans a decimal coordinate with an optional sign, and returns an
// invalid token when a letter, a sign or a further dot touches it.
func (s *wktScanner) readNumber(spaced bool) wktToken {
	start := s.at
	s.readSign()
	if !s.readDigits() {
		return wktToken{kind: wktInvalid}
	}
	if s.at < len(s.text) && s.text[s.at] == '.' {
		s.at++
		if !s.readDigits() {
			return wktToken{kind: wktInvalid}
		}
	}
	if s.at < len(s.text) && !wktSeparator(s.text[s.at]) {
		return wktToken{kind: wktInvalid}
	}
	return wktToken{kind: wktNumber, text: s.text[start:s.at], spaced: spaced}
}

// readSign skips a plus or minus sign in front of a number.
func (s *wktScanner) readSign() {
	if s.at < len(s.text) && (s.text[s.at] == '+' || s.text[s.at] == '-') {
		s.at++
	}
}

// readDigits scans one or more digits and reports whether there was one.
func (s *wktScanner) readDigits() bool {
	start := s.at
	for s.at < len(s.text) && wktDigit(s.text[s.at]) {
		s.at++
	}
	return s.at > start
}

func wktSpace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'
}

func wktLetter(ch byte) bool {
	return ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z'
}

func wktDigit(ch byte) bool {
	return ch >= '0' && ch <= '9'
}

// wktSeparator reports whether a character may follow a coordinate number.
func wktSeparator(ch byte) bool {
	return wktSpace(ch) || ch == ',' || ch == '(' || ch == ')'
}

// wktParser reads one geometry literal.
type wktParser struct {
	s wktScanner
}

// geometry parses one geometry literal at the nested depth.
func (p *wktParser) geometry(depth int) bool {
	if depth > geometryMaxDepth {
		return false
	}
	kind, ok := p.header()
	if !ok {
		return false
	}
	next := p.s.take()
	if next.kind == wktWord && strings.EqualFold(next.text, "empty") {
		return true
	}
	if next.kind != wktOpen {
		return false
	}
	return p.body(kind, depth)
}

// header reads the geometry type and an optional dimension marker.
func (p *wktParser) header() (wktKind, bool) {
	token := p.s.take()
	if token.kind != wktWord {
		return wktUnknown, false
	}
	kind, ok := geometryKinds[strings.ToLower(token.text)]
	if !ok {
		return wktUnknown, false
	}
	if dim := p.s.peek(); dim.kind == wktWord && geometryDimensions[strings.ToLower(dim.text)] {
		p.s.take()
	}
	return kind, true
}

// body parses what follows the opening parenthesis of a geometry.
func (p *wktParser) body(kind wktKind, depth int) bool {
	switch kind {
	case wktPoint, wktLineString:
		return p.items(p.point)
	case wktPolygon, wktMultiLineString:
		return p.items(p.ring)
	case wktMultiPoint:
		return p.items(p.multipoint)
	case wktMultiPolygon:
		return p.items(p.polygon)
	case wktCollection:
		return p.items(func() bool { return p.geometry(depth + 1) })
	case wktUnknown:
		return false
	}
	return false
}

// items parses one or more items separated by commas up to the closing
// parenthesis.
func (p *wktParser) items(item func() bool) bool {
	if !item() {
		return false
	}
	for {
		token := p.s.take()
		if token.kind == wktClose {
			return true
		}
		if token.kind != wktComma || !item() {
			return false
		}
	}
}

// group parses an opening parenthesis, a list of items and the closing
// parenthesis.
func (p *wktParser) group(item func() bool) bool {
	if p.s.take().kind != wktOpen {
		return false
	}
	return p.items(item)
}

// point parses 2 to 4 coordinate numbers separated by blanks.
func (p *wktParser) point() bool {
	if p.s.take().kind != wktNumber {
		return false
	}
	ordinates := 1
	for ordinates < geometryMaxOrdinates {
		ahead := p.s.peek()
		if ahead.kind != wktNumber || !ahead.spaced {
			break
		}
		p.s.take()
		ordinates++
	}
	return ordinates >= geometryMinOrdinates
}

// ring parses the parenthesized list of points of a ring or a line.
func (p *wktParser) ring() bool {
	return p.group(p.point)
}

// polygon parses one polygon of a multipolygon.
func (p *wktParser) polygon() bool {
	return p.group(p.ring)
}

// multipoint parses one point of a multipoint, with or without parentheses.
func (p *wktParser) multipoint() bool {
	if p.s.peek().kind == wktOpen {
		return p.group(p.point)
	}
	return p.point()
}

// isGeometryText reports whether a value is one complete well-known-text
// geometry literal.
func isGeometryText(value string) bool {
	if len(value) > geometryMaxBytes || !utf8.ValidString(value) {
		return false
	}
	text := strings.Trim(value, " \t\r\n")
	if text == "" {
		return false
	}
	parser := wktParser{s: wktScanner{text: text}}
	return parser.geometry(0) && parser.s.take().kind == wktEnd
}

// onlyGeometries reports whether there is a value and every value is one
// geometry literal.
func onlyGeometries(values []string) bool {
	total := 0
	for _, value := range values {
		if total += len(value); total > geometryMaxBytes || !isGeometryText(value) {
			return false
		}
	}
	return len(values) > 0
}

// geometryArgument reports whether the rule reads a geometry literal as an SQL
// function call and every raw value of the matched argument is one geometry
// literal. The verdict on an argument is remembered.
func (w *waiverContext) geometryArgument(state plugintypes.TransactionState, id int, data types.MatchData) bool {
	if id != sqlFunctionRule {
		return false
	}
	argument := proseVerdict{rule: sqlFunctionRule, name: data.Variable().Name(), key: data.Key()}
	verdict, known := w.proseVerdicts[argument]
	if !known {
		verdict = onlyGeometries(argumentValues(state, data))
		w.proseVerdicts[argument] = verdict
	}
	return verdict
}
