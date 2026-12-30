package app

import (
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Ordinary command words in joined element text (issue #1101, port of the
// main-line design). The joined element text confirmation reads the words
// behind a semicolon or ampersand with the same sentence rules the plain
// argument channel applies, and needs the same sentence word positions and
// rest checks there. Only the helpers that check uses are kept here.

const (
	// sentenceClauseMinWords is the fewest plain words a clause before a
	// semicolon or ampersand must hold to read as a sentence.
	sentenceClauseMinWords = 2
	// sentenceClauseMinRest is the fewest words the rest of such a clause
	// must hold: a single word behind a command sign is a command argument.
	sentenceClauseMinRest = 2
)

var (
	// sentenceWordMatch finds the ordinary words among the command names in
	// any case. The list holds ordinary words only; "set" and "who" are
	// ordinary words too, though the line-opening list leaves them out.
	sentenceWordMatch = regexp.MustCompile(`(?i)\b(?:` + sentenceNames + `|Set|Who)\b`)
	// sentenceClausePrefix is a clause of plain words before a semicolon or
	// ampersand: words, numbers and sentence punctuation only.
	sentenceClausePrefix = regexp.MustCompile(`^[ \t]*[\p{L}\p{N}][\p{L}\p{N}'’-]*(?:[ \t]*[,.!?:]?[ \t]*[\p{L}\p{N}][\p{L}\p{N}'’-]*)*[ \t]*[,.!?:]*[ \t]*$`)
	// sentenceClauseWord finds each word of such a clause.
	sentenceClauseWord = regexp.MustCompile(`\p{L}[\p{L}\p{N}'’-]*`)
	// sentenceWordSet is the ordinary words the sentence check sets aside.
	sentenceWordSet = sentenceWordLookup()
	// sentenceWordNames keeps, per compiled command pattern, the rule set's
	// shell command names in the folded form the rules read.
	sentenceWordNames sync.Map
)

// sentenceWordLookup builds the lookup table of the ordinary words among the
// command names.
func sentenceWordLookup() map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Split(sentenceNames, "|") {
		words[sentenceTimeFolded(word)] = true
	}
	words[sentenceTimeFolded("Set")] = true
	words[sentenceTimeFolded("Who")] = true
	return words
}

// sentenceWordNameSet returns the rule set's shell command names as the
// command-name set of sentence_time_rest.go, keyed under the case folding the
// rules read. A missing or empty list returns nil, and no word is set aside.
func sentenceWordNameSet(pattern *regexp.Regexp, files signatureFS) *sentenceTimeNameSet {
	if pattern == nil {
		return nil
	}
	if cached, ok := sentenceWordNames.Load(pattern); ok {
		set, ok := cached.(*sentenceTimeNameSet)
		if !ok {
			return nil
		}
		return set
	}
	names := sentenceTimeShellNames(files)
	if len(names) == 0 {
		return nil
	}
	set := &sentenceTimeNameSet{names: make(map[string]struct{}, len(names))}
	for name := range names {
		folded := sentenceTimeFolded(name)
		set.names[folded] = struct{}{}
		if len(folded) > set.longest {
			set.longest = len(folded)
		}
	}
	if len(set.names) == 0 {
		return nil
	}
	sentenceWordNames.Store(pattern, set)
	return set
}

// sentenceWordCandidates finds the ordinary words that stand in a sentence
// position, with the risk of command syntax before each.
func sentenceWordCandidates(value string) []sentenceWordCandidate {
	matches := sentenceWordMatch.FindAllStringIndex(value, -1)
	if len(matches) == 0 {
		return nil
	}
	reads := newSentenceTimeReadings(value)
	candidates := make([]sentenceWordCandidate, 0, len(matches))
	for _, at := range matches {
		place, sign, ok := sentenceWordAt(value, at)
		if !ok {
			continue
		}
		reads.advanceTo(at[0])
		candidates = append(candidates, sentenceWordCandidate{
			start: at[0],
			end:   at[1],
			place: place,
			sign:  sign,
			risk:  reads.riskAt(at[0]),
		})
	}
	return candidates
}

// sentenceWordAt reports whether the match at stands as a whole word followed
// by a space, behind sentence punctuation or a clause sign.
func sentenceWordAt(value string, at []int) (sentenceWordPlace, int, bool) {
	if !sentenceWordBoundary(value, at[0], at[1]) {
		return sentenceWordNone, 0, false
	}
	if at[1] >= len(value) || (value[at[1]] != ' ' && value[at[1]] != '	') {
		return sentenceWordNone, 0, false
	}
	return sentenceWordPosition(value, at[0])
}

// sentenceWordBoundary reports whether the word at start..end stands on its
// own, not inside a longer word.
func sentenceWordBoundary(value string, start, end int) bool {
	if start > 0 {
		r, _ := utf8.DecodeLastRuneInString(value[:start])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			return false
		}
	}
	if end < len(value) {
		r, _ := utf8.DecodeRuneInString(value[end:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			return false
		}
	}
	return true
}

// sentenceWordPosition reports whether a word at start stands behind sentence
// punctuation or behind a semicolon or ampersand, with the sign's index.
func sentenceWordPosition(value string, start int) (sentenceWordPlace, int, bool) {
	if start == 0 {
		return sentenceWordNone, 0, false
	}
	i := start - 1
	if value[i] != ' ' && value[i] != '	' {
		return sentenceWordNone, 0, false
	}
	for i >= 0 && (value[i] == ' ' || value[i] == '	') {
		i--
	}
	if i < 0 {
		return sentenceWordNone, 0, false
	}
	switch value[i] {
	case ',', '.', '?', '!', ':', ')':
		return sentenceWordPunctuation, i, true
	case ';', '&':
		return sentenceWordClause, i, true
	}
	return sentenceWordNone, 0, false
}

// sentenceWordPlace is where a sentence word stands.
type sentenceWordPlace int

const (
	sentenceWordNone sentenceWordPlace = iota
	// sentenceWordPunctuation stands behind a comma, period, question mark,
	// exclamation mark, colon or close parenthesis.
	sentenceWordPunctuation
	// sentenceWordClause stands behind a semicolon or an ampersand.
	sentenceWordClause
)

// sentenceWordCandidate is one ordinary word found in a sentence position.
type sentenceWordCandidate struct {
	start, end int
	place      sentenceWordPlace
	sign       int
	risk       bool
}

// sentenceWordSpan is one word replaced by the neutral word.
type sentenceWordSpan struct {
	start, end int
}

// sentenceLineEnd returns the end of the logical line that starts at from.
func sentenceLineEnd(value string, from int) int {
	if next := strings.IndexAny(value[from:], "\r\n"); next >= 0 {
		return from + next
	}
	return len(value)
}

// sentenceTransformed returns value[from:to] with the spans already replaced
// by the neutral word. spans are held newest first; the earliest span is last.
func sentenceTransformed(value string, from, to int, spans []sentenceWordSpan) string {
	var out strings.Builder
	at := from
	for i := len(spans) - 1; i >= 0; i-- {
		span := spans[i]
		if span.start < at || span.end > to {
			continue
		}
		if span.start >= to {
			continue
		}
		out.WriteString(value[at:span.start])
		out.WriteString(sentenceWord)
		at = span.end
	}
	out.WriteString(value[at:to])
	return out.String()
}

// sentenceReplaceSpans writes value with the chosen candidates replaced.
func sentenceReplaceSpans(value string, candidates []sentenceWordCandidate, chosen []bool) string {
	var out strings.Builder
	out.Grow(len(value))
	last := 0
	for i, candidate := range candidates {
		if !chosen[i] {
			continue
		}
		out.WriteString(value[last:candidate.start])
		out.WriteString(sentenceWord)
		last = candidate.end
	}
	out.WriteString(value[last:])
	return out.String()
}

// sentenceRestSafe reports whether rest reads as the plain rest of a
// sentence: no option, path, variable, substitution, redirection, quote,
// bracket or assignment, and no word that is a command name or that the rule
// pattern reads as one. It returns the first word and the number of words.
func sentenceRestSafe(rest string, set *sentenceTimeNameSet, pattern *regexp.Regexp) (bool, string, int) {
	if sentenceRestSyntax(rest) {
		return false, "", 0
	}
	firstWord, words := "", 0
	for _, field := range strings.Fields(rest) {
		if sentenceRestFieldCommand(field, set, pattern) {
			return false, "", 0
		}
		core := sentenceRestCore(field)
		if core == "" {
			continue
		}
		words++
		if firstWord == "" {
			firstWord = sentenceTimeFolded(core)
		}
	}
	return true, firstWord, words
}

// sentenceRestFieldCommand reports whether one field of the rest is a command
// name, or is read as one by the rule pattern.
func sentenceRestFieldCommand(field string, set *sentenceTimeNameSet, pattern *regexp.Regexp) bool {
	if sentenceTimeFieldCommand(sentenceTimeFolded(field), set) {
		return true
	}
	word := strings.Trim(field, sentenceTimePunctuation)
	return word != "" && sentencePatternNamesField(pattern, word)
}

// sentenceRestSyntax reports whether the rest holds command syntax.
func sentenceRestSyntax(rest string) bool {
	if sentenceCommand.MatchString(rest) {
		return true
	}
	if strings.ContainsAny(rest, "&\"=()[]{}") {
		return true
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\'' && !sentenceRestApostrophe(rest, i) {
			return true
		}
	}
	return false
}

// sentenceRestApostrophe reports whether the apostrophe at i stands inside a
// word.
func sentenceRestApostrophe(rest string, i int) bool {
	return i > 0 && i+1 < len(rest) && sentenceRestLetter(rest[i-1]) && sentenceRestLetter(rest[i+1])
}

// sentencePatternNamesField reports whether the rule pattern reads word as a
// command name on its own.
func sentencePatternNamesField(pattern *regexp.Regexp, word string) bool {
	return sentencePatternProbe(pattern, "x; "+word+" x")
}

// sentenceRestLetter reports whether c is an ASCII letter.
func sentenceRestLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// sentenceRestCore returns the word without the punctuation around it.
func sentenceRestCore(field string) string {
	return strings.TrimFunc(field, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// sentenceClauseContext reports whether the clause before the semicolon or
// ampersand at sign reads as a sentence: at least two plain words, with no
// command syntax.
func sentenceClauseContext(value string, sign int) bool {
	if sign <= 0 || sign >= len(value) {
		return false
	}
	start := sign
	for start > 0 {
		c := value[start-1]
		if c == '\n' || c == '\r' || c == ';' || c == '&' {
			break
		}
		start--
	}
	prefix := value[start:sign]
	if !sentenceClausePrefix.MatchString(prefix) {
		return false
	}
	return len(sentenceClauseWord.FindAllString(prefix, -1)) >= sentenceClauseMinWords
}
