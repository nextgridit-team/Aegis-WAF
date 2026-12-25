package app

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Menu allergen legends (issue #145), part of sentence confirmation
// (sentence_confirmation.go). CRS 932235 reads the ordinary word behind an
// equals sign as a Unix command: a restaurant menu that ends with a legend
// such as "A = gluten, C = egg, D = fish, G = milk" was refused.
//
// In a shell a bare "=" is neither a command separator nor an assignment by
// itself. A word behind the equals sign is therefore never in command position:
// either name=word is one assignment word, or the equals sign and the word are
// arguments of the token in front of it. The one form that does run the word is
// an assignment attached to its name with a blank after "=", as in "name=
// fish", and a menu legend never has that form.
//
// The whole field value is checked as a menu: blank lines, a weekday footnote,
// capitalised menu item lines that carry an allergen code, and legend lines of
// upper-case letter keys and plain words. A dish line without an allergen code,
// including one with only a price, is not a menu line and stays refused: a
// capitalised word with numeric arguments is also a program call. No shell
// separator, redirection,
// quote, substitution, path or lower-case line start is accepted, so a command
// line cannot hide beside the legend. Every value of the matched argument must
// be such a menu; when one is not, nothing is replaced and the rule keeps its
// weight. Only ordinary words that are also command names are replaced, by the
// neutral word; whatever else the pattern finds still counts.

var (
	// menuEqualsWord is an equals sign with optional blanks and a listed word.
	menuEqualsWord = regexp.MustCompile(`(=+[ \t]*)(?i:` + sentenceNames + `)\b`)
	// menuLabel is the optional legend label in front of the pairs.
	menuLabel = regexp.MustCompile(`(?i)(?:Legend|Allergens|Allergen[ \t]+key)[ \t]*:[ \t]*`)
	// menuPair is one "A = gluten" pair of a legend line.
	menuPair = regexp.MustCompile(`^([A-Z][a-z]?)([ \t]*)=([ \t]*)([A-Za-z]+)$`)
	// menuBullet is a weekday footnote such as "* Fridays only".
	menuBullet = regexp.MustCompile(`^\*[ 	]+(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)s?[ 	]+only$`)
	// menuItem is a menu line: it begins with a word of at least three letters
	// and holds only letters, digits, blanks and ordinary menu punctuation.
	menuItem = regexp.MustCompile(`^[A-Z][A-Za-z]{2,}[A-Za-z0-9 	.,()*+%€£-]*$`)
	// menuAllergen is a group of capital letters such as (A, G) or (D).
	menuAllergen = regexp.MustCompile(`\([A-Z](?:,[ 	]*[A-Z])*\)`)
)

// neutralMenus returns every value neutralised as a menu document, when all
// values are menu documents, and false otherwise.
func neutralMenus(values []string) ([]string, bool) {
	hasEquals := false
	for _, value := range values {
		hasEquals = hasEquals || strings.ContainsRune(value, '=')
	}
	if !hasEquals {
		return nil, false
	}
	out := make([]string, len(values))
	for i, value := range values {
		neutral, ok := menuDocument(value)
		if !ok {
			return nil, false
		}
		out[i] = neutral
	}
	return out, true
}

// menuDocument parses one field value as a menu and returns it with the command
// words of its legend lines replaced.
func menuDocument(value string) (string, bool) {
	if len(value) > sentenceMaxBytes || !menuTextValid(value) {
		return "", false
	}
	var out strings.Builder
	legend := false
	for start := 0; start < len(value); {
		end := menuLineEnd(value, start)
		neutral, ok, isLegend := menuLine(value[start:end])
		if !ok {
			return "", false
		}
		legend = legend || isLegend
		next := menuNext(value, end)
		out.WriteString(neutral)
		out.WriteString(value[end:next])
		start = next
	}
	if !legend {
		return "", false
	}
	return out.String(), true
}

// menuLineEnd returns the offset where the line that starts at start ends.
func menuLineEnd(value string, start int) int {
	end := start
	for end < len(value) && value[end] != '\n' && value[end] != '\r' {
		end++
	}
	return end
}

// menuNext returns the offset just behind the line ending at end.
func menuNext(value string, end int) int {
	if end >= len(value) {
		return end
	}
	if value[end] == '\r' && end+1 < len(value) && value[end+1] == '\n' {
		return end + 2
	}
	return end + 1
}

// menuLine classifies one line of a menu document.
func menuLine(line string) (string, bool, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return line, true, false
	}
	if strings.ContainsRune(trimmed, '=') {
		neutral, ok := menuLegend(trimmed)
		return neutral, ok, ok
	}
	if menuBullet.MatchString(trimmed) {
		return line, true, false
	}
	if menuItem.MatchString(trimmed) && menuAllergen.MatchString(trimmed) {
		return line, true, false
	}
	return "", false, false
}

// menuLegend parses one legend line of "A = gluten" pairs and neutralises the
// command words behind the equals signs.
func menuLegend(line string) (string, bool) {
	line = menuLabel.ReplaceAllString(line, "")
	parts := strings.Split(line, ",")
	neutral := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		pair := menuPair.FindStringSubmatch(part)
		if pair == nil || (pair[2] == "" && pair[3] != "") {
			return "", false
		}
		neutral = append(neutral, part)
	}
	return menuEqualsWord.ReplaceAllString(strings.Join(neutral, ", "), "${1}"+sentenceWord), true
}

// menuTextValid reports whether a value is valid UTF-8 with no NUL byte.
func menuTextValid(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}
