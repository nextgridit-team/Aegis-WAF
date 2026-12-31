package app

import (
	"strconv"
	"strings"
	"testing"
)

// The anchored-rule list is a maintained enumeration, and the 941170 find
// during its own re-enumeration proved it can drift: a rule-set upgrade can
// add a rule that anchors at a value start and reads an XML body, and a
// stale list would drop its coverage silently. This test walks the active
// bundled and detection-pack rule sets and fails when such a rule is missing
// from the list.
func TestAnchoredTextRulesCoverTheActiveSets(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	merged, e := mergedDetectionSet(set, pack)
	if e != nil {
		t.Fatal(e)
	}
	for name, content := range merged.Files {
		if !strings.Contains(name, "REQUEST-") && !strings.HasPrefix(name, detectionPackMount) {
			continue
		}
		for _, id := range unlistedAnchoredTextRules(content) {
			t.Errorf("%s: rule %d anchors at a value start and reads an XML body but is missing from anchoredTextRules", name, id)
		}
	}
}

// unlistedAnchoredTextRules returns the ids of the @rx rules in one rule file
// that read an XML body — element content or attribute values — can require
// the start of a value to match, and are not in the anchored-rule list.
func unlistedAnchoredTextRules(content []byte) []int {
	var ids []int
	for _, block := range seclangRuleBlocks(string(content)) {
		rule, targets, operator, ok := seclangRuleParts(block)
		if !ok || !strings.Contains(targets, "XML:/*") && !strings.Contains(targets, "XML://@*") {
			continue
		}
		pattern, ok := strings.CutPrefix(operator, "@rx ")
		if !ok {
			continue
		}
		if !anchorsAtValueStart(pattern) {
			continue
		}
		if id := seclangRuleID(rule); id != 0 && !anchoredTextRule(id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// seclangRuleBlocks splits one rule file into its SecRule directives: a
// directive spans the lines joined by trailing backslashes, including the
// indented chain links of a rule above.
func seclangRuleBlocks(content string) []string {
	var blocks []string
	var block []string
	for line := range strings.SplitSeq(content, "\n") {
		if strings.HasSuffix(line, "\\") {
			block = append(block, strings.TrimSuffix(line, "\\"))
			continue
		}
		block = append(block, line)
		joined := strings.Join(block, "")
		if strings.HasPrefix(strings.TrimSpace(joined), "SecRule") {
			blocks = append(blocks, joined)
		}
		block = block[:0]
	}
	return blocks
}

// seclangRuleParts splits one SecRule directive into its id-bearing rule
// text, its variable list and its operator. It reports whether the directive
// carries an operator to read.
func seclangRuleParts(block string) (rule, targets, operator string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(block), "SecRule ")
	if !found {
		return "", "", "", false
	}
	open := strings.IndexByte(rest, '"')
	if open < 0 {
		return "", "", "", false
	}
	targets = strings.TrimSpace(rest[:open])
	for i := open + 1; i < len(rest); i++ {
		if rest[i] == '\\' {
			i++
			continue
		}
		if rest[i] == '"' {
			return block, targets, rest[open+1 : i], true
		}
	}
	return "", "", "", false
}

// seclangRuleID reads a directive's id action, zero when it carries none.
func seclangRuleID(block string) int {
	at := strings.Index(block, "id:")
	if at < 0 {
		return 0
	}
	digits := block[at+3:]
	end := strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' })
	if end > 0 {
		digits = digits[:end]
	}
	id, e := strconv.Atoi(digits)
	if e != nil {
		return 0
	}
	return id
}

// anchorsAtValueStart reports whether an @rx pattern can require the start
// of a value to match: it begins with a value-start anchor, or it begins
// with a group whose alternatives include one. Character classes and later
// alternatives do not count: a rule with either still matches in the middle
// of the joined text. The pattern is read as it is spelled in the rule
// file, where a regex backslash escapes as a double backslash, so the
// anchor appears there as ^ or \\A.
func anchorsAtValueStart(pattern string) bool {
	p := pattern
	for level := 0; level < 4; level++ {
		p = stripPatternFlags(p)
		if patternIsAnchorPrefix(p) {
			return true
		}
		var body string
		switch {
		case strings.HasPrefix(p, "(?:"):
			body = p[3:]
		case strings.HasPrefix(p, "("):
			body = p[1:]
		default:
			return false
		}
		inner, ok := patternGroupBody(body)
		if !ok {
			return false
		}
		parts := splitPatternAlternatives(inner)
		for _, part := range parts {
			if patternIsAnchor(part) {
				return true
			}
		}
		// A group with one alternative only groups text: look inside it,
		// because the anchor can sit in the group that text begins with.
		if len(parts) != 1 {
			return false
		}
		p = parts[0]
	}
	return false
}

// patternAnchorA and patternAnchorARaw are the value-start anchor \A as a
// rule file spells it (a seclang string escapes the backslash) and as a
// plain pattern spells it.
const (
	patternAnchorA    = `\A`
	patternAnchorARaw = `\\A`
)

// patternIsAnchorPrefix reports whether a pattern begins with a value-start
// anchor.
func patternIsAnchorPrefix(p string) bool {
	return strings.HasPrefix(p, "^") || strings.HasPrefix(p, patternAnchorA) || strings.HasPrefix(p, patternAnchorARaw)
}

// patternIsAnchor reports whether one alternative of a group is exactly the
// value-start anchor.
func patternIsAnchor(part string) bool {
	return part == "^" || part == patternAnchorA || part == patternAnchorARaw
}

// stripPatternFlags removes the leading inline flag groups such as (?i).
func stripPatternFlags(p string) string {
	for strings.HasPrefix(p, "(?") && !strings.HasPrefix(p, "(?:") {
		end := strings.IndexByte(p, ')')
		if end < 0 || !isPatternFlagBody(p[2:end]) {
			return p
		}
		p = p[end+1:]
	}
	return p
}

// isPatternFlagBody reports whether s is an inline flag body such as i or mi.
func isPatternFlagBody(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// patternGroupBody reads the body of a group whose opening parenthesis is
// behind the start of body, honoring the escapes and character classes a
// rule file spells. It reports whether the group closes.
func patternGroupBody(body string) (string, bool) {
	depth, class := 1, false
	var inner strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '\\' {
			if i+1 >= len(body) {
				return "", false
			}
			inner.WriteByte(c)
			inner.WriteByte(body[i+1])
			i++
			continue
		}
		switch {
		case class:
			if c == ']' {
				class = false
			}
		case c == '[':
			class = true
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return inner.String(), true
			}
		}
		inner.WriteByte(c)
	}
	return "", false
}

// splitPatternAlternatives splits a group body on its top-level
// alternatives, honoring the escapes and character classes a rule file
// spells.
func splitPatternAlternatives(inner string) []string {
	var parts []string
	depth, class := 0, false
	var part strings.Builder
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\\' {
			if i+1 < len(inner) {
				part.WriteByte(c)
				part.WriteByte(inner[i+1])
				i++
			}
			continue
		}
		switch {
		case class:
			if c == ']' {
				class = false
			}
		case c == '[':
			class = true
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth == 0:
			parts = append(parts, part.String())
			part.Reset()
			continue
		}
		part.WriteByte(c)
	}
	return append(parts, part.String())
}
