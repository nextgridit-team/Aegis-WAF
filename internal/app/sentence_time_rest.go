package app

import (
	"regexp"
	"strings"
	"sync"
	"unicode"
)

// Rules 932230 and 932250 read the word "time" as the start of a command, the
// way 932235 does, so sentence confirmation for them (issues #334, #500)
// replaces it only where no command can follow. sentence_time_lines.go reads
// the line before "time". The patterns of 932230 and 932250 accept any text
// between "time" and the next command name of their lists, so every word
// after "time" is compared with the command names those patterns read.

const (
	// sentenceTimeGarbage are the characters the patterns of the command rules
	// allow between the letters of a name, or before the character that ends
	// it: a quote, a close parenthesis, an open bracket and a backslash.
	sentenceTimeGarbage = "\"')[\\"
	// sentenceTimeNameMarks are the marks a command name can hold.
	sentenceTimeNameMarks = "+._-"
)

// sentenceTimeNameSet is the set of command names one pattern reads after
// "time", and the length of its longest name.
type sentenceTimeNameSet struct {
	names   map[string]struct{}
	longest int
}

// sentencePatternNames keeps, per compiled pattern, the names of the shells
// and commands the pattern reads after "time".
var sentencePatternNames sync.Map

// sentenceCommandNames returns the names of the rule set's shell lists that
// the pattern reads after "time": the pattern reads "time" as the start of a
// command, and a command name can follow it. A missing rule set or an empty
// set keeps the weight of every word after "time".
func sentenceCommandNames(pattern *regexp.Regexp, files signatureFS) *sentenceTimeNameSet {
	if pattern == nil {
		return nil
	}
	if set, ok := cachedSentenceNames(pattern); ok {
		return set
	}
	set := newSentenceTimeNameSet(pattern, files)
	if set == nil {
		return nil
	}
	if stored, loaded := sentencePatternNames.LoadOrStore(pattern, set); loaded {
		cached, ok := stored.(*sentenceTimeNameSet)
		if !ok {
			return nil
		}
		return cached
	}
	return set
}

// cachedSentenceNames returns the command names kept for a pattern.
func cachedSentenceNames(pattern *regexp.Regexp) (*sentenceTimeNameSet, bool) {
	cached, ok := sentencePatternNames.Load(pattern)
	if !ok {
		return nil, false
	}
	set, ok := cached.(*sentenceTimeNameSet)
	return set, ok
}

// newSentenceTimeNameSet reads the names of the rule set's shell lists that
// the pattern reads after "time". A pattern that reads none keeps the weight
// of every word after "time".
func newSentenceTimeNameSet(pattern *regexp.Regexp, files signatureFS) *sentenceTimeNameSet {
	set := &sentenceTimeNameSet{names: map[string]struct{}{}}
	for name := range sentenceTimeShellNames(files) {
		if !pattern.MatchString("time "+name+" x") && !pattern.MatchString("time "+name+")") {
			continue
		}
		folded := sentenceTimeFolded(name)
		set.names[folded] = struct{}{}
		if len(folded) > set.longest {
			set.longest = len(folded)
		}
	}
	if len(set.names) == 0 {
		return nil
	}
	return set
}

// sentenceTimeFolded maps every rune of text to the smallest member of its
// unicode.SimpleFold orbit and lowercases it. The patterns of 932230 and
// 932250 read names under that case folding, so both the words after "time"
// and the names they are compared with are put in this form first.
func sentenceTimeFolded(text string) string {
	return strings.Map(sentenceTimeFold, text)
}

// sentenceTimeFold maps r to the smallest member of its unicode.SimpleFold
// orbit, lowercased. The orbit is a cycle through unicode.SimpleFold, so the
// loop runs over its members and ends back at r.
func sentenceTimeFold(r rune) rune {
	smallest := r
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		if next < smallest {
			smallest = next
		}
	}
	return unicode.ToLower(smallest)
}

// neutralTimeStrict replaces "time" by the neutral word for the patterns of
// rules 932230 and 932250. "time" is replaced only where the line reader of
// sentence_time_lines.go finds no command syntax before it and no word after
// it can be read as the name of a command.
func neutralTimeStrict(pattern *regexp.Regexp, files signatureFS, value string) string {
	if pattern == nil {
		return value
	}
	found := sentenceTimeToken.FindAllStringIndex(value, -1)
	if len(found) == 0 {
		return value
	}
	set := sentenceWordNameSet(pattern, files)
	if set == nil {
		return value
	}
	reads := newSentenceTimeReadings(value)
	names := sentenceCommandNames(pattern, files)
	var out strings.Builder
	copied := 0
	for _, at := range found {
		if !sentenceTimeBoundary(value, at[1]) {
			continue
		}
		wordStart, ok := sentenceTimeTokenPosition(value, at[0], set, sentenceTimeNotPhrase)
		if !ok {
			continue
		}
		reads.advanceTo(wordStart)
		risk := reads.riskAt(wordStart)
		reads.advanceTo(at[1])
		if risk || !sentenceTimeStrictSafe(names, value[at[1]:]) {
			continue
		}
		out.WriteString(value[copied:at[0]])
		out.WriteString(sentenceWord)
		copied = at[1]
	}
	out.WriteString(value[copied:])
	return out.String()
}

// sentenceTimeStrictSafe reports whether no command can follow "time" in rest,
// the text after it: no separator, substitution, redirection, path or option,
// and no word there holds the name of a shell or command in a spelling the
// pattern reads.
func sentenceTimeStrictSafe(names *sentenceTimeNameSet, rest string) bool {
	if names == nil {
		return false
	}
	rest = sentenceTimeSpaced(rest)
	if sentenceTimeCommand.MatchString(rest) {
		return false
	}
	for _, field := range strings.Fields(rest) {
		if sentenceTimeFieldCommand(sentenceTimeFolded(field), names) {
			return false
		}
	}
	return true
}

// sentenceTimeFieldCommand reports whether a word of the text after "time"
// holds the name of a shell or command. The patterns allow the garbage
// characters of sentenceTimeGarbage between the letters of a name and before
// the character that ends it, and read a file-name-like value as a name, so
// the word is checked as it is, with its garbage characters removed, in its
// parts, and on the endings a garbage character touches.
func sentenceTimeFieldCommand(word string, set *sentenceTimeNameSet) bool {
	joined := sentenceTimeBare(word)
	if sentenceTimeName(joined, set) || sentenceTimeFileName(joined, set) {
		return true
	}
	for _, part := range sentenceTimeParts(word) {
		if sentenceTimeName(part.text, set) || sentenceTimeFileName(part.text, set) {
			return true
		}
		if part.garbage && sentenceTimeEndsWithName(part.text, set) {
			return true
		}
	}
	return false
}

// sentenceTimeBare removes the garbage characters the patterns allow in a word
// from it.
func sentenceTimeBare(word string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(sentenceTimeGarbage, r) {
			return -1
		}
		return r
	}, word)
}

// sentenceTimePart is a run of letters, digits and name marks in a word that
// can hold a command name.
type sentenceTimePart struct {
	text    string
	garbage bool
}

// sentenceTimeParts splits a word into its runs of letters, digits and the
// marks a command name can hold. Each part says whether a garbage character
// touches it.
func sentenceTimeParts(word string) []sentenceTimePart {
	runes := []rune(word)
	parts := []sentenceTimePart{}
	for at := 0; at < len(runes); {
		if !sentenceTimeNameRune(runes[at]) {
			at++
			continue
		}
		start := at
		for at < len(runes) && sentenceTimeNameRune(runes[at]) {
			at++
		}
		parts = append(parts, sentenceTimePart{
			text:    string(runes[start:at]),
			garbage: sentenceTimeTouchesGarbage(runes, start, at),
		})
	}
	return parts
}

// sentenceTimeTouchesGarbage reports whether a garbage character stands at
// either end of a run of a word.
func sentenceTimeTouchesGarbage(runes []rune, start, end int) bool {
	if start > 0 && strings.ContainsRune(sentenceTimeGarbage, runes[start-1]) {
		return true
	}
	return end < len(runes) && strings.ContainsRune(sentenceTimeGarbage, runes[end])
}

// sentenceTimeNameRune reports whether r can stand in a command name.
func sentenceTimeNameRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(sentenceTimeNameMarks, r)
}

// sentenceTimeName reports whether a word, without the punctuation around it,
// is the name of a shell or command.
func sentenceTimeName(word string, set *sentenceTimeNameSet) bool {
	_, ok := set.names[strings.Trim(word, sentenceTimePunctuation)]
	return ok
}

// sentenceTimeEndsWithName reports whether a word ends with the name of a
// shell or command.
func sentenceTimeEndsWithName(word string, set *sentenceTimeNameSet) bool {
	from := len(word) - set.longest
	if from < 0 {
		from = 0
	}
	for at := from; at < len(word); at++ {
		if _, ok := set.names[word[at:]]; ok {
			return true
		}
	}
	return false
}

// sentenceTimeFileName reports whether a word with a dot in it ends, in the
// part after a dot, with the name of a shell or command: the patterns read
// file-name-like values after "time" as a command name.
func sentenceTimeFileName(word string, set *sentenceTimeNameSet) bool {
	if !strings.Contains(word, ".") {
		return false
	}
	for _, part := range strings.Split(word, ".") {
		if sentenceTimeEndsWithName(part, set) {
			return true
		}
	}
	return false
}
