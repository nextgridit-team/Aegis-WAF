package app

import (
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// The derived sentence clause check matches the strict sentence confirmation's
// ordinary-word handling at a clause position for derived element text, where
// the joining removed the markup context the source value had. A matched
// command word is set aside only when it is one of the ordinary words among
// the command names, stands behind a clause separator whose prefix reads as a
// sentence, and the rest of the line is plain sentence text.

const (
	// derivedSentenceClauseMinWords is the fewest plain words a clause before a
	// separator must hold to read as a sentence.
	derivedSentenceClauseMinWords = 2
	// derivedSentenceClauseMinRest is the fewest words the rest of a clause
	// must hold after an ordinary command word.
	derivedSentenceClauseMinRest = 2
)

var (
	// derivedSentenceWordMatch finds the ordinary words among the command names
	// in any case.
	derivedSentenceWordMatch = regexp.MustCompile(`(?i)\b(?:` + sentenceNames + `|Set|Who)\b`)
	// derivedSentenceClausePrefix is a clause of plain words before a separator.
	derivedSentenceClausePrefix = regexp.MustCompile(`^[ \t]*[\p{L}\p{N}][\p{L}\p{N}'’-]*(?:[ \t]*[,.!?:]?[ \t]*[\p{L}\p{N}][\p{L}\p{N}'’-]*)*[ \t]*[,.!?:]*[ \t]*$`)
	// derivedSentenceClauseWord finds each word of such a clause.
	derivedSentenceClauseWord = regexp.MustCompile(`\p{L}[\p{L}\p{N}'’-]*`)
	// derivedSentenceWordSet is the ordinary word lookup in folded form.
	derivedSentenceWordSet = derivedOrdinaryWordSet()
	// derivedSentenceNames keeps, per compiled pattern, the rule set's shell
	// command names.
	derivedSentenceNames sync.Map
)

// derivedOrdinaryWordSet builds the lookup table of the ordinary words among
// the command names, in the case folding the rules read.
func derivedOrdinaryWordSet() map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Split(sentenceNames, "|") {
		words[sentenceTimeFolded(word)] = true
	}
	words[sentenceTimeFolded("Set")] = true
	words[sentenceTimeFolded("Who")] = true
	return words
}

// derivedSentenceNameSet returns the rule set's shell command names keyed
// under the case folding the rules read. A missing or empty list returns nil.
func derivedSentenceNameSet(pattern *regexp.Regexp, files signatureFS) *sentenceTimeNameSet {
	if pattern == nil {
		return nil
	}
	if cached, ok := derivedSentenceNames.Load(pattern); ok {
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
	derivedSentenceNames.Store(pattern, set)
	return set
}

// derivedSentenceClauseConfirmed reports whether every command-rule match in
// a derived value is set aside once the ordinary command words standing at a
// claimable clause position are neutralised and the strict sentence
// confirmation runs over the result.
func derivedSentenceClauseConfirmed(rule int, pattern *regexp.Regexp, files signatureFS, value string) bool {
	set := derivedSentenceNameSet(pattern, files)
	if set == nil || value == "" || len(value) > sentenceMaxBytes || !utf8.ValidString(value) {
		return false
	}
	neutral, changed := derivedNeutralClauseWords(value, pattern, set)
	if !changed {
		return false
	}
	neutral = neutralSentencesFor(rule, pattern, files, neutralClauses(neutralEntities(neutralLinks(neutral))))
	return !pattern.MatchString(neutral)
}

// derivedNeutralClauseWords replaces the ordinary command words standing at
// claimable clause positions with the neutral word, from right to left, and
// reports whether it replaced any.
func derivedNeutralClauseWords(value string, pattern *regexp.Regexp, set *sentenceTimeNameSet) (string, bool) {
	matches := derivedSentenceWordMatch.FindAllStringIndex(value, -1)
	if len(matches) == 0 {
		return value, false
	}
	reads := newSentenceTimeReadings(value)
	type span struct{ start, end int }
	spans := make([]span, 0, len(matches))
	for _, at := range matches {
		reads.advanceTo(at[0])
		claim := derivedWordClaim{value: value, start: at[0], end: at[1], set: set, pattern: pattern}
		if !reads.riskAt(at[0]) && derivedSentenceWordClaimable(claim) {
			spans = append(spans, span{start: at[0], end: at[1]})
		}
	}
	if len(spans) == 0 {
		return value, false
	}
	var out strings.Builder
	out.Grow(len(value))
	last := 0
	for _, s := range spans {
		out.WriteString(value[last:s.start])
		out.WriteString(sentenceWord)
		last = s.end
	}
	out.WriteString(value[last:])
	return out.String(), true
}

// derivedWordClaim is the context of one ordinary command word in a derived
// value.
type derivedWordClaim struct {
	value   string
	start   int
	end     int
	set     *sentenceTimeNameSet
	pattern *regexp.Regexp
}

// derivedSentenceWordClaimable reports whether the word at start..end stands
// on its own behind a clause separator with a sentence prefix and plain rest.
func derivedSentenceWordClaimable(c derivedWordClaim) bool {
	if !derivedSentenceWordBoundary(c.value, c.start, c.end) || !derivedSentenceWordFollowed(c.value, c.end) {
		return false
	}
	if !derivedSentenceWordSet[sentenceTimeFolded(c.value[c.start:c.end])] {
		return false
	}
	sign := derivedSentenceClauseSign(c.value, c.start)
	if sign < 0 || !derivedSentenceClauseContext(c.value, sign) {
		return false
	}
	rest := derivedSentenceLineRest(c.value[c.end:])
	safe, _, words := derivedSentenceRestSafe(rest, c.set, c.pattern)
	return safe && words >= derivedSentenceClauseMinRest
}

// derivedSentenceWordFollowed reports whether a blank follows the word at end.
func derivedSentenceWordFollowed(value string, end int) bool {
	return end < len(value) && (value[end] == ' ' || value[end] == '\t')
}

// derivedSentenceLineRest returns the part of rest up to the next line break.
func derivedSentenceLineRest(rest string) string {
	if next := strings.IndexAny(rest, "\r\n"); next >= 0 {
		return rest[:next]
	}
	return rest
}

// derivedSentenceWordBoundary reports whether the word at start..end stands on
// its own, not inside a longer word.
func derivedSentenceWordBoundary(value string, start, end int) bool {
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

// derivedSentenceClauseSign returns the index of the clause separator directly
// before the word at start, or -1.
func derivedSentenceClauseSign(value string, start int) int {
	i := start - 1
	if i < 0 || !derivedSentenceBlank(value[i]) {
		return -1
	}
	for i >= 0 && derivedSentenceBlank(value[i]) {
		i--
	}
	if i < 0 || !derivedSentenceSeparator(value[i]) {
		return -1
	}
	return i
}

// derivedSentenceBlank reports whether c is a space or a tab.
func derivedSentenceBlank(c byte) bool {
	return c == ' ' || c == '\t'
}

// derivedSentenceSeparator reports whether c separates two sentence clauses.
func derivedSentenceSeparator(c byte) bool {
	return c == ';' || c == '&' || c == ':'
}

// derivedSentenceClauseContext reports whether the clause before the separator
// at sign reads as a sentence: at least two plain words and no command syntax.
func derivedSentenceClauseContext(value string, sign int) bool {
	if sign <= 0 || sign >= len(value) {
		return false
	}
	start := sign
	for start > 0 {
		c := value[start-1]
		if c == '\n' || c == '\r' || derivedSentenceSeparator(c) {
			break
		}
		start--
	}
	prefix := value[start:sign]
	if !derivedSentenceClausePrefix.MatchString(prefix) {
		return false
	}
	return len(derivedSentenceClauseWord.FindAllString(prefix, -1)) >= derivedSentenceClauseMinWords
}

// derivedSentenceRestSafe reports whether rest reads as the plain rest of a
// sentence: no option, path, variable, substitution, redirection, quote,
// bracket or assignment, and no word that is a command name or that the rule
// pattern reads as one.
func derivedSentenceRestSafe(rest string, set *sentenceTimeNameSet, pattern *regexp.Regexp) (bool, string, int) {
	if derivedSentenceRestSyntax(rest) {
		return false, "", 0
	}
	firstWord, words := "", 0
	for _, field := range strings.Fields(rest) {
		if derivedSentenceRestFieldCommand(field, set, pattern) {
			return false, "", 0
		}
		core := derivedSentenceRestCore(field)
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

// derivedSentenceRestFieldCommand reports whether one field of the rest is a
// command name, or is read as one by the rule pattern.
func derivedSentenceRestFieldCommand(field string, set *sentenceTimeNameSet, pattern *regexp.Regexp) bool {
	if sentenceTimeFieldCommand(sentenceTimeFolded(field), set) {
		return true
	}
	word := strings.Trim(field, sentenceTimePunctuation)
	return word != "" && sentencePatternProbe(pattern, "x; "+word+" x")
}

// derivedSentenceRestSyntax reports whether the rest holds command syntax.
func derivedSentenceRestSyntax(rest string) bool {
	if sentenceCommand.MatchString(rest) {
		return true
	}
	if strings.ContainsAny(rest, "&\n\"=()[]{}") || strings.Contains(rest, "\r") {
		return true
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\'' && !derivedSentenceRestApostrophe(rest, i) {
			return true
		}
	}
	return false
}

// derivedSentenceRestApostrophe reports whether the apostrophe at i stands
// inside a word.
func derivedSentenceRestApostrophe(rest string, i int) bool {
	return i > 0 && i+1 < len(rest) && derivedSentenceRestLetter(rest[i-1]) && derivedSentenceRestLetter(rest[i+1])
}

// derivedSentenceRestLetter reports whether c is an ASCII letter.
func derivedSentenceRestLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// derivedSentenceRestCore returns the word without the punctuation around it.
func derivedSentenceRestCore(field string) string {
	return strings.TrimFunc(field, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}
