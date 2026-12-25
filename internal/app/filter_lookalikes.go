package app

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Texts that look like LDAP filters (issue #415), part of prose confirmation.
// The detection pack's 600010 matches "*)", ")(", "(|" and "(&" anywhere, so
// footnotes, emphasis, formulas, HTML entities and regular expressions were
// refused.
//
// An injected filter closes the parenthesis around the value, or brings an
// item such as (uid=*) or a branch such as (&) of its own. The rule's weight
// on an argument is therefore not counted only when all parentheses balance,
// no item is there, and every sign the rule looks for belongs to one of the
// forms below.
//
// The rule also stops code that calls the result of an expression, such as
// (name)(1). Two groups in a row are accepted only when the first one cannot
// be called: it is a formula, or it begins or ends as only a group of a regular
// expression can.

const (
	// filterRule is the detection pack's rule for the structure of a filter.
	filterRule = 600010
	// filterMaxBytes bounds the values considered; longer ones always count.
	filterMaxBytes = 16 << 10
	// groupMaxBytes bounds a group in front of another one.
	groupMaxBytes = 256

	// regexElement is a dot, a character class or a class such as \d.
	regexElement = "(?:\\.|\\[\\^?[^\\[\\]\\r\\n\"'`]+\\]|\\\\[dDwWsS])"
	// formulaTerm is a number, one or two variables, or both, with a power.
	// A power typed after a space, such as "x 2", keeps a plain variable from
	// being read as a call target (#491).
	formulaTerm = `(?:(?:[0-9]+(?:[.,][0-9]+)?[A-Za-z]{0,2}|[A-Za-z]{1,2})(?:[²³]|\^[0-9])?|[A-Za-z]{1,2} [0-9])`
)

var (
	// filterSign is what the rule looks for.
	filterSign = regexp.MustCompile(`\*\)|\)\(|\(\||\(&|\\2[89aA]`)
	// filterItem is an item of a filter, also behind a branch or negation.
	filterItem = regexp.MustCompile(`\(\s*[&|!]?\s*[\w.;:-]*\s*[~<>:]?=|\(\s*[&|!]\s*\(`)
	// encodedSign is a value that the rule decodes before it matches.
	encodedSign = regexp.MustCompile(`%[0-9A-Fa-f]{2}|%[uU]|\x00`)
	// filterListMarker is the close of a lettered or numbered list item at the
	// start of a line, such as "a) " or "2) " on an exercise sheet (#491). It
	// needs the space after it: a close directly before "(" is the sign of a
	// filter, not a list marker.
	filterListMarker = regexp.MustCompile(`(?m)^([A-Za-z]|[0-9]{1,3})\) `)

	// filterLookalikes are the accepted forms, with what replaces them: a group
	// that still ends in an operator, so nothing can call it.
	filterLookalikes = []struct {
		form        *regexp.Regexp
		replacement string
	}{
		// A footnote, not attached to a word, as it would be in COUNT(*).
		{regexp.MustCompile(`(^|[\s.,:;!?€%])\(\*{1,3}\)`), `${1}(+)`},
		// The stars of a hotel.
		{regexp.MustCompile(`\([1-7]\*\)`), `(+)`},
		// Emphasis in Markdown: only words between the stars.
		{regexp.MustCompile(`\((?:(?:[Ss]ee|e\.g\.|cf\.) )?\*{1,3} ?[\p{L}\p{N}][\p{L}\p{N} ,.:!?’–-]*\*{1,3}\)`), `(+)`},
		// A group of a regular expression, such as (.*) or ([^/]*).
		{regexp.MustCompile(`\((?:\?[:=!])?(?:/|\\[./?-])?(?:` + regexElement + `[*+?]?)+\*\)`), `(+)`},
		// An HTML entity, not attached to a word.
		{regexp.MustCompile(`(^|[\s>])\(&(?:amp|copy|euro|gt|laquo|ldquo|lsquo|lt|mdash|nbsp|ndash|pound|quot|reg);`), `${1}(x`},
	}

	// regexGroup is a group such as (?=…), or one that ends in an operator.
	regexGroup = regexp.MustCompile(`^\?|[+*?]$`)
	// attachedName is the last byte of a name or of another value that could be
	// called; every byte of a letter outside ASCII counts.
	attachedName = regexp.MustCompile(`[^\s(),:;!=<>+*^&|-]`)
	// formula is a sum, difference or product, or a term that begins with a digit.
	formula = regexp.MustCompile(`^(?:[0-9]+(?:[.,][0-9]+)?[A-Za-z]{0,2}|[+−-]?` + formulaTerm + `(?: ?[+−–·×*-] ?` + formulaTerm + `)+)$`)
	// countedElement is a group such as (\d{4}) or ([0-9]{2}).
	countedElement = regexp.MustCompile(`^(?:\.|\[(?:[0-9A-Za-z]-[0-9A-Za-z])+\]|\\[dDwWsS])\{[0-9]{1,4}(?:,[0-9]{0,4})?\}$`)
)

// onlyFilterLookalikes reports whether every sign of a filter in the values
// belongs to an ordinary text, and at least one is there.
func onlyFilterLookalikes(values []string) bool {
	total, found := 0, false
	for _, value := range values {
		if total += len(value); total > filterMaxBytes || !utf8.ValidString(value) || encodedSign.MatchString(value) || filterItem.MatchString(value) {
			return false
		}
		if !filterSign.MatchString(value) {
			continue
		}
		if !ordinaryGroups(value) {
			return false
		}
		found = true
	}
	return found
}

// ordinaryGroups reports whether the parentheses balance and nothing but the
// accepted forms holds a sign of a filter.
func ordinaryGroups(value string) bool {
	value = filterListMarker.ReplaceAllString(value, "$1 ")
	for _, lookalike := range filterLookalikes {
		value = lookalike.form.ReplaceAllString(value, lookalike.replacement)
	}
	var open []int
	for i := range len(value) {
		switch value[i] {
		case '(':
			open = append(open, i+1)
		case ')':
			if len(open) == 0 {
				return false
			}
			start := open[len(open)-1]
			open = open[:len(open)-1]
			if strings.HasPrefix(value[i+1:], "(") && !uncallable(value[:start-1], value[start:i]) {
				return false
			}
		}
	}
	// Two groups in a row are judged above, so only the other signs are left.
	return len(open) == 0 && !filterSign.MatchString(strings.ReplaceAll(value, ")(", ") ("))
}

// uncallable reports whether no language can call what stands in the group
// behind the text before. A quote, slash, number sign or line break could end a
// string or comment inside of it, so that the group begins elsewhere for the
// language than here. A formula attached to a name is the argument of a call,
// whose result could be called.
func uncallable(before, group string) bool {
	if len(group) > groupMaxBytes || strings.ContainsAny(group, "\"'`/#\r\n") {
		return false
	}
	return regexGroup.MatchString(group) || countedElement.MatchString(group) ||
		formula.MatchString(group) && !attachedName.MatchString(before[max(0, len(before)-1):])
}
