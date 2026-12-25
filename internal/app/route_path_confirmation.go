package app

import (
	"strings"
	"unicode/utf8"
)

// Route path patterns in configuration fields (issue #499), part of prose
// confirmation. An API gateway, proxy or redirect setting holds a route path
// as a regular expression, such as "^/v[12]/orders(/.*)?$". CRS rule 932130
// reads the character class behind a slash as a shell expression and
// detection pack rule 600010 reads the bracketed group as an LDAP filter.
//
// The weight of those two rules on a request argument is not counted when
// every value of the argument is a route path pattern, or holds none of the
// signs either rule looks for, and at least one is a pattern:
//
//   - The pattern is one regular expression for a path: it begins with "/"
//     or "^/", holds at least one more path separator, and ends there or
//     with "$".
//   - It holds path characters (ASCII letters, digits, and / - _ ~ : @ .),
//     character classes such as [0-9] or [^/], groups such as (/.*)? with
//     non-empty alternatives, and quantifiers *, +, ? and {m,n}, including
//     their lazy forms. Groups nest at most eight deep.
//   - "^" stands only at the start and "$" only at the end. A quote,
//     semicolon, backslash, percent sign, comment marker (#, /*, //, --),
//     control character or other text is not part of a pattern.
//
// Anything past the size and depth bounds, and every sign a shell or LDAP
// filter reads, keeps its weight.

const (
	// routePatternMaxBytes bounds all values of an argument.
	routePatternMaxBytes = 4 << 10
	// routePatternMaxDepth bounds group nesting in one value.
	routePatternMaxDepth = 8
	// routePatternMaxCount bounds the digits of a quantifier count.
	routePatternMaxCount = 4
	// routeRuleSigns are the characters that rule 600010 or 932130 reads:
	// filter structure, shell substitutions, classes, encoded signs, quotes
	// and comment markers.
	routeRuleSigns = "*()[]$<>|&\\%#;'\"`"
)

// onlyRoutePathPatterns reports whether there is at least one route path
// pattern and every value either is one or holds none of the signs of the
// two rules. It fails closed over the size bound.
func onlyRoutePathPatterns(values []string) bool {
	total, found := 0, false
	for _, value := range values {
		total += len(value)
		if total > routePatternMaxBytes || len(value) > routePatternMaxBytes || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return false
		}
		if isRoutePathPattern(value) {
			found = true
			continue
		}
		if strings.ContainsAny(value, routeRuleSigns) {
			return false
		}
	}
	return found
}

// isRoutePathPattern reports whether the whole value has the shape of a
// route path regular expression.
func isRoutePathPattern(value string) bool {
	if len(value) < 4 || len(value) > routePatternMaxBytes || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return false
	}
	if strings.Contains(value, "/*") || strings.Contains(value, "//") || strings.Contains(value, "--") {
		return false
	}
	scanner := pathPatternScanner{value: value}
	return scanner.pattern()
}

// pathPatternScanner walks one route path regular expression in a single
// pass; every element consumes at least one byte and nesting is bounded.
type pathPatternScanner struct {
	value      string
	at         int
	separators int
}

// peek returns the byte at the scanner position, or 0 at the end.
func (s *pathPatternScanner) peek() byte {
	if s.at >= len(s.value) {
		return 0
	}
	return s.value[s.at]
}

// pattern scans an optional leading caret, the path and an optional trailing
// dollar sign. The path must begin with a slash and hold another separator.
func (s *pathPatternScanner) pattern() bool {
	if s.peek() == '^' {
		s.at++
	}
	if s.peek() != '/' || !s.sequence(0) {
		return false
	}
	if s.peek() == '$' {
		s.at++
	}
	return s.at == len(s.value) && s.separators >= 2
}

// sequence scans one or more elements.
func (s *pathPatternScanner) sequence(depth int) bool {
	start := s.at
	for s.at < len(s.value) && s.element(depth) {
	}
	return s.at > start
}

// element scans one literal path character, dot, character class or group,
// with an optional quantifier.
func (s *pathPatternScanner) element(depth int) bool {
	c := s.peek()
	switch {
	case c == '(':
		if !s.group(depth) {
			return false
		}
	case c == '[':
		if !s.class() {
			return false
		}
	case c == '.' || isRoutePathChar(c):
		s.at++
		if c == '/' {
			s.separators++
		}
	default:
		return false
	}
	return s.quantifier()
}

// group scans a parenthesised group with an optional non-capturing prefix
// and one or more non-empty alternatives, bounded in nesting depth.
func (s *pathPatternScanner) group(depth int) bool {
	start := s.at
	if depth >= routePatternMaxDepth {
		return false
	}
	s.at++
	if s.peek() == '?' {
		if s.at+1 >= len(s.value) || s.value[s.at+1] != ':' {
			s.at = start
			return false
		}
		s.at += 2
	}
	if !s.alternation(depth+1) || s.peek() != ')' {
		s.at = start
		return false
	}
	s.at++
	return true
}

// alternation scans one or more non-empty sequences separated by bars.
func (s *pathPatternScanner) alternation(depth int) bool {
	if !s.sequence(depth) {
		return false
	}
	for s.peek() == '|' {
		s.at++
		if !s.sequence(depth) {
			return false
		}
	}
	return true
}

// class scans a character class such as [0-9] or [^/]. An empty class and
// any character a shell or filter reads are refused.
func (s *pathPatternScanner) class() bool {
	start := s.at
	s.at++
	if s.peek() == '^' {
		s.at++
	}
	body := s.at
	for s.at < len(s.value) && s.value[s.at] != ']' {
		if !isRouteClassChar(s.value[s.at]) {
			s.at = start
			return false
		}
		s.at++
	}
	if s.at == body || s.peek() != ']' {
		s.at = start
		return false
	}
	s.at++
	return true
}

// quantifier scans an optional quantifier behind an element, including its
// lazy form. A malformed count fails and restores the scanner position.
func (s *pathPatternScanner) quantifier() bool {
	switch s.peek() {
	case '*', '+', '?':
		s.at++
	case '{':
		start := s.at
		if !s.count() {
			s.at = start
			return false
		}
	default:
		return true
	}
	if s.peek() == '?' {
		s.at++
	}
	return true
}

// count scans a quantifier such as {2} or {1,64}. The digits are bounded,
// and a malformed count restores the scanner position.
func (s *pathPatternScanner) count() bool {
	start := s.at
	s.at++
	if !s.digits() {
		s.at = start
		return false
	}
	if s.peek() == ',' {
		s.at++
		s.digits()
	}
	if s.peek() != '}' {
		s.at = start
		return false
	}
	s.at++
	return true
}

// digits consumes one to routePatternMaxCount ASCII digits.
func (s *pathPatternScanner) digits() bool {
	start := s.at
	for s.at < len(s.value) && s.at-start < routePatternMaxCount && isDigit(s.value[s.at]) {
		s.at++
	}
	return s.at > start
}

// isRoutePathChar reports whether c may stand as a literal in a path
// pattern. The signs a shell or filter reads are left out.
func isRoutePathChar(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		strings.IndexByte("/-._~:@", c) >= 0
}

// isRouteClassChar reports whether c may stand in a character class.
func isRouteClassChar(c byte) bool {
	return isRoutePathChar(c) || c == '^'
}

// isDigit reports whether c is an ASCII digit.
func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}
