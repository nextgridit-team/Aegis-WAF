package app

import (
	"regexp"
	"sort"
	"strings"
)

// Rule 932340 reads the words that can start another command ("command",
// "env", "eval", "time", "watch") and ends its own continuation at a fixed
// list of trailing command names. The compiled engine's view of the rule
// also reads a shell command name of the rule set's own Unix shell lists
// behind such a word, in plain words: the word stands at the start of a
// value or behind a shell separator, a substitution or a quote, is followed
// by white space and an optional quote, and the next word is one of the
// names the rule set's shell lists hold. The sentence checks
// (sentence_confirmation.go) keep
// setting the ordinary words aside where the rest of a line reads as plain
// text, so prose with "time", "watch" and "command" keeps passing. The
// stored set bytes, digest, rule ids and the confirmation behavior stay
// unchanged: as with the word continuation of command_word_continuation.go,
// only the copy the engine compiles from is extended.

// starterWordCommandRuleSource finds the pattern of rule 932340 in a rule
// set file, in the file's own escaped form.
var starterWordCommandRuleSource = regexp.MustCompile(`\"@rx ((?:[^\"\\]|\\.)+)\"\s*\\\s*\"id:932340,`)

// starterWordCommandStarter is the word group of rule 932340, the words
// that can start another command.
const starterWordCommandStarter = `(?:command|env|eval|time|watch)`

const (
	// starterWordCommandPrefix stands in front of the command names: the
	// start of the value or a shell separator, quotation mark or
	// substitution, white space and one quote, then the starter word, an
	// optional quote, white space and another optional quote. \x22 and
	// \x27 are the quote characters, \x60 the backtick, so the text stays
	// valid in a rule file's escaped form.
	starterWordCommandPrefix = `(?:\A|[;|&\n\r\x60]|\$\()[ 	]{0,32}[\x22\x27]?[ 	]{0,32}` +
		starterWordCommandStarter + `[\x22\x27]?[\s\x0b]+[\x22\x27]?(?:`
	// starterWordCommandSuffix closes the name group and requires the name
	// to stand on its own: the next character is not one a command name can
	// hold, or the value ends. The hyphen stands first in the class: the
	// engine compiles case-insensitive patterns through a rewrite that
	// appends the folded case ranges after the members, and a class whose
	// last member is a hyphen does not survive that unchanged.
	starterWordCommandSuffix = `)(?:[^-a-zA-Z0-9_.]|$)`
	// starterWordCommandFlags is the prefix every rule pattern of the
	// command rules carries; the extension wraps the whole pattern, so its
	// alternative is read under the same flags.
	starterWordCommandFlags = "(?i)"
)

// starterWordCommandNameFiles returns the files compiled into the engine
// with rule 932340's pattern extended to the shell command names of the rule
// set's Unix shell lists, in a copy. A set without those lists, or whose
// 932340 does not carry the expected flags, is returned unchanged. The names
// of commands that with plain-word arguments only read or print
// (sentenceClauseAllow) are left out: the sentence check reads those as
// ordinary words.
func starterWordCommandNameFiles(files signatureFS) signatureFS {
	names := starterWordWeightedNames(files)
	if len(names) == 0 {
		return files
	}
	alternation := shellNameAlternation(names)
	var patched signatureFS
	for name, data := range files {
		if !strings.HasSuffix(name, ".conf") {
			continue
		}
		text := string(data)
		found := starterWordCommandRuleSource.FindStringSubmatchIndex(text)
		if found == nil || !strings.HasPrefix(text[found[2]:found[3]], starterWordCommandFlags) {
			continue
		}
		if patched == nil {
			patched = signatureFS{}
			for otherName, otherData := range files {
				patched[otherName] = otherData
			}
		}
		// The original pattern keeps its own end-of-value anchor; the added
		// alternative reads the starter word and the command name wherever
		// they stand in the value, as the rule's own branches do.
		extended := starterWordCommandFlags + "(?:" +
			text[found[2]+len(starterWordCommandFlags):found[3]] + "|" +
			starterWordCommandPrefix + alternation + starterWordCommandSuffix + ")"
		patched[name] = []byte(text[:found[2]] + extended + text[found[3]:])
	}
	if patched != nil {
		return patched
	}
	return files
}

// shellNameAlternation returns the names as a regexp alternation of quoted
// literals, longest first.
func shellNameAlternation(names map[string]struct{}) string {
	quoted := make([]string, 0, len(names))
	for name := range names {
		quoted = append(quoted, regexp.QuoteMeta(name))
	}
	sort.Slice(quoted, func(i, j int) bool {
		if len(quoted[i]) != len(quoted[j]) {
			return len(quoted[i]) > len(quoted[j])
		}
		return quoted[i] < quoted[j]
	})
	return strings.Join(quoted, "|")
}

// sentenceStarterWordSet holds the words that can start another command in
// the folded form the sentence check reads them.
var sentenceStarterWordSet = sentenceStarterWords()

// sentenceStarterWords builds the folded set of the words that can start
// another command, as rule 932340's word group lists them.
func sentenceStarterWords() map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Fields("command env eval time watch") {
		words[sentenceTimeFolded(word)] = true
	}
	return words
}

// starterWordWeightedNames returns the shell command names of the rule set's
// Unix shell lists without the names of commands that with plain-word
// arguments only read or print (sentenceClauseAllow): those the sentence
// check reads as ordinary words, so the weight behind a starter word is kept
// for every other name.
func starterWordWeightedNames(files signatureFS) map[string]struct{} {
	names := sentenceTimeShellNames(files)
	if len(names) == 0 {
		return nil
	}
	for word := range sentenceClauseAllowSet {
		delete(names, word)
	}
	return names
}

// sentenceStarterBoundary are the characters that end a command name in the
// rule's own boundary class and read as shell syntax when one of them
// stands glued to a word: separators, redirections and the further
// characters a command name can be followed by in a value.
const sentenceStarterBoundary = ";&=?/@:<>"

// sentenceStarterRestWord returns the first word of rest the way the rule's
// boundary class reads the name behind a command-starting word: leading
// white space, punctuation and quotes are stripped as sentenceTimeWord
// does, and the word ends at the first boundary character glued to it, so
// a name followed by such a character is read as the name at a boundary.
// separated reports whether a boundary character ended the word.
func sentenceStarterRestWord(rest string) (word string, separated bool) {
	first := sentenceTimeWord(rest)
	if at := strings.IndexAny(first, sentenceStarterBoundary); at >= 0 {
		return first[:at], true
	}
	return first, false
}

// sentenceStarterNameAhead reports whether word, one of the words that can
// start another command standing at the start of a line, is followed in
// rest by a shell command name of the rule set, or by a shell boundary
// character glued to the first word of the rest. Such a word keeps its
// weight there (sentence_confirmation.go): the word is set aside as a
// sentence opening only where the rest of the line reads as plain text,
// whatever case the line is written in. A name of a command that with
// plain-word arguments only reads or prints counts as an ordinary word.
func sentenceStarterNameAhead(files signatureFS, word, rest string) bool {
	if !sentenceStarterWordSet[sentenceTimeFolded(word)] {
		return false
	}
	first, separated := sentenceStarterRestWord(rest)
	if first == "" {
		return false
	}
	if separated {
		return true
	}
	names := starterWordWeightedNames(files)
	if len(names) == 0 {
		return false
	}
	_, ok := names[strings.ToLower(first)]
	return ok
}
