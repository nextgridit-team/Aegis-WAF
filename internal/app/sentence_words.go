package app

import (
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Sentence words (issue #600), part of sentence confirmation
// (sentence_confirmation.go). Rules 932235 and 932340 read ordinary words that
// are also Unix command names as commands wherever they stand, not only at the
// start of a line or around "time". A job advertisement such as "Full-time
// cook wanted, time off in lieu, make great food" or "join us; tail coats
// provided" was refused for such a word behind a comma or semicolon.
//
// A word is set aside only behind sentence punctuation, or behind a semicolon
// or ampersand whose clause reads as a sentence, and only when the rest of the
// line is plain words with no command name, command syntax, option, path,
// redirection or substitution, and when no reading (sentence_time_lines.go)
// finds a redirection, an assignment or an empty quoted word before it.
// Behind a semicolon or ampersand only a word of sentenceClauseAllow is set
// aside (issue #767): a command that with plain-word arguments just reads or
// prints. Every other command word keeps its weight there.

const (
	// sentenceClauseMinWords is the fewest plain words a clause before a
	// semicolon or ampersand must hold to read as a sentence.
	sentenceClauseMinWords = 2
	// sentenceClauseMinRest is the fewest words the rest of such a clause
	// must hold: a single word behind a command sign is a command argument.
	sentenceClauseMinRest = 2
	// sentenceClauseStops are words that turn a word behind a semicolon or
	// ampersand into a command with an object or a file, never a sentence.
	sentenceClauseStops = `a|an|all|any|and|are|by|each|every|for|her|him|in|is|it|its|me|more|most|much|my|no|not|of|off|on|one|or|our|out|over|some|sure|that|the|them|these|this|those|to|under|up|us|was|well|were|will|with|you|your`
	// sentenceClauseAllow are the only words set aside behind a semicolon or
	// ampersand (issue #767): commands that with plain-word arguments just
	// read or print, and can neither run code nor change, delete or create
	// anything. Every other command word keeps its weight there.
	sentenceClauseAllow = `Arch|Column|File|Find|Fold|Head|Join|Look|Locate|Paste|Sort|Strings|Tail|Who`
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
	// sentenceClauseStopSet is sentenceClauseStops as a lookup table.
	sentenceClauseStopSet = sentenceClauseStopMap()
	// sentenceClauseAllowSet is sentenceClauseAllow as a lookup table, in
	// the folded form the words are read.
	sentenceClauseAllowSet = sentenceClauseAllowMap()
	// sentenceTimeOrdinary is the list of ordinary words that can stand before
	// "time" in a sentence, even where one of them is also a command name.
	sentenceTimeOrdinary = sentenceTimeOrdinaryMap()
	// sentenceWordSet is the ordinary words the sentence check sets aside.
	sentenceWordSet = sentenceWordLookup()
	// sentencePrefixWrappers are the shell wrappers whose rule pattern
	// swallows the rest of the line before another command name.
	sentencePrefixWrappers = sentencePrefixWrapperMap()

	// sentenceWordNames keeps, per compiled command pattern, the rule set's
	// shell command names in the folded form the rules read.
	sentenceWordNames sync.Map
)

// sentenceClauseStopMap builds the lookup table of sentenceClauseStops.
func sentenceClauseStopMap() map[string]bool {
	stops := map[string]bool{}
	for _, word := range strings.Split(sentenceClauseStops, "|") {
		stops[word] = true
	}
	return stops
}

// sentenceClauseAllowMap builds the lookup table of sentenceClauseAllow.
func sentenceClauseAllowMap() map[string]bool {
	allowed := map[string]bool{}
	for _, word := range strings.Split(sentenceClauseAllow, "|") {
		allowed[sentenceTimeFolded(word)] = true
	}
	return allowed
}

// sentenceTimeOrdinaryMap builds the lookup table of sentenceTimeWords.
func sentenceTimeOrdinaryMap() map[string]bool {
	ordinary := map[string]bool{}
	for _, word := range sentenceTimeWords {
		ordinary[sentenceTimeFolded(word)] = true
	}
	return ordinary
}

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

// sentencePrefixWrapperMap builds the lookup table of command wrappers whose
// pattern reads the rest of the line as the command line.
func sentencePrefixWrapperMap() map[string]bool {
	wrappers := map[string]bool{}
	for _, word := range strings.Fields("busybox chrt command doas env ionice nice nohup pkexec setsid stdbuf sudo taskset timeout watch xargs") {
		wrappers[sentenceTimeFolded(word)] = true
	}
	return wrappers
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

// neutralSentenceWords replaces ordinary words that are also command names
// when they stand in an ordinary sentence position and the rest of the line
// reads as a sentence. The words are taken from right to left so a word's
// rest already holds the words set aside after it.
func neutralSentenceWords(pattern *regexp.Regexp, files signatureFS, value string) string {
	if value == "" || pattern == nil {
		return value
	}
	set := sentenceWordNameSet(pattern, files)
	if set == nil {
		return value
	}
	candidates := sentenceWordCandidates(value)
	if len(candidates) == 0 {
		return value
	}
	chosen := make([]bool, len(candidates))
	spans := make([]sentenceWordSpan, 0, len(candidates))
	for i := len(candidates) - 1; i >= 0; i-- {
		if !sentenceWordChosen(value, candidates[i], spans, set, pattern) {
			continue
		}
		chosen[i] = true
		spans = append(spans, sentenceWordSpan{start: candidates[i].start, end: candidates[i].end})
	}
	return sentenceReplaceSpans(value, candidates, chosen)
}

// sentenceWordChosen reports whether one candidate reads as an ordinary
// sentence word whose rest of the line is plain.
func sentenceWordChosen(value string, candidate sentenceWordCandidate, spans []sentenceWordSpan, set *sentenceTimeNameSet, pattern *regexp.Regexp) bool {
	if candidate.risk {
		return false
	}
	if candidate.place == sentenceWordPunctuation && !sentencePunctuationContext(value, candidate.sign, set) {
		return false
	}
	rest := sentenceTransformed(value, candidate.end, sentenceLineEnd(value, candidate.end), spans)
	safe, firstWord, words := sentenceRestSafe(rest, set, pattern)
	if !safe {
		return false
	}
	if candidate.place == sentenceWordClause {
		return sentenceClauseAllowSet[sentenceTimeFolded(value[candidate.start:candidate.end])] &&
			sentenceClauseContext(value, candidate.sign) && words >= sentenceClauseMinRest && !sentenceClauseStopSet[firstWord]
	}
	return true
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

// sentencePunctuationContext reports whether the word before the punctuation
// at sign is not itself a shell command name (other than "time", which has its
// own sentence check), so a word behind a comma is not read as the rest of a
// command prefix.
func sentencePunctuationContext(value string, sign int, set *sentenceTimeNameSet) bool {
	word, wordStart, ok := sentenceWordBefore(value, sign)
	if !ok || set == nil {
		return true
	}
	folded := sentenceTimeFolded(word)
	if !sentenceTimeNameSetHas(set, word) && !sentenceWordSet[folded] {
		return true
	}
	if folded == "time" {
		return sentenceTimeAfterWord(value, wordStart)
	}
	if sentenceWordBehindPunctuation(value, wordStart) {
		return false
	}
	return !sentencePrefixWrappers[folded]
}

// sentenceWordBefore returns the word directly before the punctuation at sign.
func sentenceWordBefore(value string, sign int) (string, int, bool) {
	if sign <= 0 {
		return "", 0, false
	}
	end := sign - 1
	for end >= 0 && (value[end] == ' ' || value[end] == '	') {
		end--
	}
	if end < 0 {
		return "", 0, false
	}
	r, _ := utf8.DecodeLastRuneInString(value[:end+1])
	if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
		return "", 0, false
	}
	wordStart := sentencePreviousWordStart(value, end)
	return value[wordStart : end+1], wordStart, true
}

// sentenceWordBehindPunctuation reports whether the word at start itself
// stands behind sentence punctuation.
func sentenceWordBehindPunctuation(value string, start int) bool {
	place, _, ok := sentenceWordPosition(value, start)
	return ok && place == sentenceWordPunctuation
}

// sentenceTimeAfterWord reports whether the word at wordStart stands after an
// ordinary word on the same line, as "time" does in "Flexible time".
func sentenceTimeAfterWord(value string, wordStart int) bool {
	i := wordStart - 1
	for i >= 0 && (value[i] == ' ' || value[i] == '	') {
		i--
	}
	return i >= 0 && sentenceRestLetter(value[i]) || i >= 0 && value[i] >= '0' && value[i] <= '9'
}

// sentenceTimeTokenStart returns the start of the word that ends in "time"
// or holds it behind a hyphen.
func sentenceTimeTokenStart(value string, start int) int {
	tokenStart := start
	for tokenStart > 0 {
		r, size := utf8.DecodeLastRuneInString(value[:tokenStart])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			tokenStart -= size
			continue
		}
		if r == '-' {
			before := tokenStart - size
			if before > 0 {
				prev, prevSize := utf8.DecodeLastRuneInString(value[:before])
				if unicode.IsLetter(prev) || unicode.IsDigit(prev) {
					tokenStart = before - prevSize
					continue
				}
			}
		}
		break
	}
	return tokenStart
}

// sentenceTimePhraseMode says whether "time" ends a recognised time phrase,
// whose word in front may stand after a semicolon (#804).
type sentenceTimePhraseMode int

const (
	// sentenceTimeNotPhrase is any "time" outside a recognised phrase.
	sentenceTimeNotPhrase sentenceTimePhraseMode = iota
	// sentenceTimeInPhrase is "time" at the end of a recognised phrase.
	sentenceTimeInPhrase
)

// sentenceTimeTokenPosition reports whether the "time" at start stands in an
// ordinary sentence position: inside a word ending in "time" at the start of
// a line, behind sentence punctuation, or behind an ordinary word that is not
// a shell command name. phrase lets the word in front stand after a semicolon
// only for a recognised time phrase. It returns the start of the word to
// check for command syntax before it.
func sentenceTimeTokenPosition(value string, start int, set *sentenceTimeNameSet, phrase sentenceTimePhraseMode) (int, bool) {
	tokenStart := sentenceTimeTokenStart(value, start)
	if tokenStart == 0 {
		return 0, tokenStart < start
	}
	i, c := sentenceCharBefore(value, tokenStart)
	if i < 0 {
		return 0, false
	}
	switch sentenceTimeCharRole(c, tokenStart, start) {
	case sentenceTimeCharPunct:
		return tokenStart, true
	case sentenceTimeCharWord:
		return sentenceTimePreviousWordContext(value, i, set, phrase)
	case sentenceTimeCharNone:
		return 0, false
	}
	return 0, false
}

// sentenceTimeCharKind is what a byte in front of "time" means for a sentence
// position.
type sentenceTimeCharKind int

const (
	sentenceTimeCharNone sentenceTimeCharKind = iota
	sentenceTimeCharPunct
	sentenceTimeCharWord
)

// sentenceCharBefore returns the last non-space byte in front of tokenStart.
func sentenceCharBefore(value string, tokenStart int) (int, byte) {
	i := tokenStart - 1
	if value[i] != ' ' && value[i] != '	' {
		return i, value[i]
	}
	for i >= 0 && (value[i] == ' ' || value[i] == '	') {
		i--
	}
	if i < 0 {
		return -1, 0
	}
	return i, value[i]
}

// sentenceTimeCharRole reads one byte in front of "time": sentence
// punctuation, the end of a word, or neither.
func sentenceTimeCharRole(c byte, tokenStart, start int) sentenceTimeCharKind {
	if c == '\n' || c == '\r' {
		return sentenceTimeCharNone
	}
	if strings.IndexByte(",.?!:)", c) >= 0 {
		return sentenceTimeCharPunct
	}
	if c == '(' && tokenStart < start {
		return sentenceTimeCharPunct
	}
	if sentenceRestLetter(c) || (c >= '0' && c <= '9') {
		return sentenceTimeCharWord
	}
	return sentenceTimeCharNone
}

// sentenceTimePreviousWordContext checks the word before "time" and the
// command syntax in front of it. phrase lets the word in front follow a
// semicolon only for a recognised time phrase.
func sentenceTimePreviousWordContext(value string, end int, set *sentenceTimeNameSet, phrase sentenceTimePhraseMode) (int, bool) {
	wordStart := sentencePreviousWordStart(value, end)
	word := value[wordStart : end+1]
	if set == nil || sentenceTimeNameSetHas(set, word) && !sentenceTimeOrdinary[sentenceTimeFolded(word)] {
		return 0, false
	}
	if !sentenceTimePrefixOK(value, wordStart, phrase) {
		return 0, false
	}
	return wordStart, true
}

// sentenceTimePrefixOK reports whether no command syntax stands directly
// before the word at wordStart. A semicolon is allowed there for a recognised
// time phrase, whose rest neutralTime checks as plain words (#804).
func sentenceTimePrefixOK(value string, wordStart int, phrase sentenceTimePhraseMode) bool {
	if wordStart <= 0 {
		return true
	}
	i, c := sentenceCharBefore(value, wordStart)
	return i < 0 || sentenceTimePrefixAllowed(c, phrase)
}

// sentenceTimePrefixAllowed reports whether c may stand directly in front of
// the word before "time": sentence punctuation, or a semicolon when the word
// stands in a recognised time phrase.
func sentenceTimePrefixAllowed(c byte, phrase sentenceTimePhraseMode) bool {
	if sentenceTimePrefixSyntax(c) {
		return c == ';' && phrase == sentenceTimeInPhrase
	}
	return true
}

// sentenceTimePrefixSyntax reports whether c is command syntax rather than
// sentence punctuation in front of the word before "time".
func sentenceTimePrefixSyntax(c byte) bool {
	return strings.IndexByte("/\\$`=[]{};&|-", c) >= 0
}

// sentencePreviousWordStart returns the start of the word whose last byte is
// at end, including hyphens between its letters.
func sentencePreviousWordStart(value string, end int) int {
	wordStart := end + 1
	for p := wordStart; p > 0; {
		r, size := utf8.DecodeLastRuneInString(value[:p])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			p -= size
			wordStart = p
			continue
		}
		if r == '-' && wordStart <= end {
			before := p - size
			if before > 0 {
				prev, prevSize := utf8.DecodeLastRuneInString(value[:before])
				if unicode.IsLetter(prev) || unicode.IsDigit(prev) {
					p = before - prevSize
					wordStart = p
					continue
				}
			}
		}
		break
	}
	return wordStart
}

// sentenceTimeNameSetHas reports whether word, folded as the rules read it,
// is in the command name set.
func sentenceTimeNameSetHas(set *sentenceTimeNameSet, word string) bool {
	_, ok := set.names[sentenceTimeFolded(word)]
	return ok
}
