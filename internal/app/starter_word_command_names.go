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
// (sentence_confirmation.go) set
// the ordinary words aside only where the text after the word positively
// reads as the rest of a sentence, so prose with "time", "watch" and
// "command" keeps passing. The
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
	// starterWordCommandNameClass is the shared definition of the
	// characters a command name can hold: the rule's own boundary class
	// ends a name at every other character. The sentence confirmation
	// behind a command-starting word reads the same class
	// (starterWordCommandNameByte), so the check and the rule cannot drift
	// apart. The hyphen stands first in the class: the engine compiles
	// case-insensitive patterns through a rewrite that appends the folded
	// case ranges after the members, and a class whose last member is a
	// hyphen does not survive that unchanged.
	starterWordCommandNameClass = `-a-zA-Z0-9_.`
	// starterWordCommandSuffix closes the name group and requires the name
	// to stand on its own: the next character is not one a command name can
	// hold, or the value ends.
	starterWordCommandSuffix = `)(?:[^` + starterWordCommandNameClass + `]|$)`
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

// starterWordCommandNameByte reports whether c can stand inside a command
// name, per the shared definition of starterWordCommandNameClass: every
// other character is one of the rule's own boundary class and ends a name.
func starterWordCommandNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '-' || c == '_' || c == '.'
}

// sentenceStarterRestWord reads the first word of rest, the rest of the line
// behind a command-starting word that opens the line, the way the rule
// itself matches the name behind such a word: one optional quote in front
// of it, then the run of characters a command name can hold. It returns the
// word in lower case and whether that word is all there is to it — one
// whole word of the rule's name class, standing on the line. A rest without
// a word reports alone=false: the next word then stands behind a line
// break, where the rule's own white-space class reads a command name. A
// word that ends at any other character before its own end carries a
// character of the rule's own boundary class and reports alone=false as
// well.
func sentenceStarterRestWord(rest string) (word string, alone bool) {
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return "", false
	}
	field := fields[0]
	if field[0] == '"' || field[0] == '\'' {
		field = field[1:]
	}
	end := 0
	for end < len(field) && starterWordCommandNameByte(field[end]) {
		end++
	}
	if end == 0 || end != len(field) {
		return strings.ToLower(field[:end]), false
	}
	return strings.ToLower(field), true
}

// sentenceStarterAhead reports whether word, one of the words that can
// start another command standing at the start of a line, keeps the weight
// of rule there (sentence_confirmation.go). Rule 932340 reads the text
// after the word positively: the word is set aside only where that text
// reads as the rest of a sentence (sentenceStarterNameAhead). The other
// command rules keep their own reading of the first word of the rest
// (sentenceStarterListedNameAhead).
func sentenceStarterAhead(rule int, files signatureFS, word, rest string) bool {
	if rule == unixNoArgumentRule {
		return sentenceStarterNameAhead(files, word, rest)
	}
	return sentenceStarterListedNameAhead(files, word, rest)
}

// sentenceStarterBoundary are the characters that end a command name in the
// rule's own boundary class and read as shell syntax when one of them
// stands glued to a word: separators, redirections and the further
// characters a command name can be followed by in a value.
const sentenceStarterBoundary = ";&=?/@:<>"

// sentenceStarterListedRestWord returns the first word of rest the way
// the rule's boundary class reads the name behind a command-starting
// word: leading white space, punctuation and quotes are stripped as
// sentenceTimeWord does, and the word ends at the first boundary
// character glued to it, so a name followed by such a character is
// read as the name at a boundary. separated reports whether a
// boundary character ended the word.
func sentenceStarterListedRestWord(rest string) (word string, separated bool) {
	first := sentenceTimeWord(rest)
	if at := strings.IndexAny(first, sentenceStarterBoundary); at >= 0 {
		return first[:at], true
	}
	return first, false
}

// sentenceStarterListedNameAhead reports whether word, one of the words
// that can start another command standing at the start of a line, is
// followed in rest by a shell command name of the rule set, or by a
// shell boundary character glued to the first word of the rest. Such a
// word keeps its weight there (sentence_confirmation.go): the word is
// set aside as a sentence opening only where the rest of the line
// reads as plain text, whatever case the line is written in. A name of
// a command that with plain-word arguments only reads or prints counts
// as an ordinary word.
func sentenceStarterListedNameAhead(files signatureFS, word, rest string) bool {
	if !sentenceStarterWordSet[sentenceTimeFolded(word)] {
		return false
	}
	first, separated := sentenceStarterListedRestWord(rest)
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

// sentenceStarterNameAhead reports whether word, one of the words that can
// start another command standing at the start of a line, keeps the weight
// of rule 932340 there (sentence_confirmation.go): the text after the word
// must positively read as the rest of a sentence for the word to be set
// aside, and it does not when the line ends at the word or holds only
// white space, when the next word is not one whole word of the rule's name
// class (a character of the rule's own boundary class stands before its
// end), or when the next word is a shell command name of the rule set's
// weighted lists, whatever case the line is written in. A name of a command
// that with plain-word arguments only reads or prints counts as an
// ordinary word.
func sentenceStarterNameAhead(files signatureFS, word, rest string) bool {
	if !sentenceStarterWordSet[sentenceTimeFolded(word)] {
		return false
	}
	first, alone := sentenceStarterRestWord(rest)
	if !alone {
		return true
	}
	names := starterWordWeightedNames(files)
	if len(names) == 0 {
		return false
	}
	_, ok := names[first]
	return ok
}
