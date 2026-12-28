package app

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Windows sentences (issue #364), part of sentence confirmation. CRS 932125,
// 932370 and 932380 look for the names of Windows programs and PowerShell
// aliases after a line break. Many are ordinary words, so an address with the
// line "San Francisco" or a message with "Update: the meeting moved" was
// refused.
//
// Windows ignores case, so a capital letter alone proves nothing. Two lists of
// words are replaced by a neutral one before the rule's own pattern is run
// again: words that are no program at all, and words that name no command that,
// with plain words behind it, can read or write a file or start one (#856).
// Whatever else the pattern finds still counts.

var (
	// windowsName begins a line and is not the name of a program: a command
	// inside diskpart, the first part of a longer file name, or an alias with
	// a full stop, as in "II. Results".
	windowsName = regexp.MustCompile(`(^|[\r\n])([ \t]*)(?:(?:Desk|GPT|Microsoft|Offline|San)\b|(?:Fl|Ft|II|Sp)\.)([^\r\n]*)`)
	// windowsNameRest is how a line goes on after such a name.
	windowsNameRest = regexp.MustCompile(`^(?:[ \t]*$|[,.:!?)]+(?:\s|$)|['’]s\b|-[\p{L}\d]|[ \t]+[–—-][ \t]|[ \t]+["'(]?[\p{L}\d])`)
	// windowsProgram begins a line and is set aside only when the word names
	// no command that, with plain words behind it, can read or write a file or
	// start a program (#856): a read-only PowerShell alias, or no program at
	// all. A program word that can act on a file keeps its weight.
	windowsProgram = regexp.MustCompile(`(^|[\r\n])([ 	]*)(?:GM|Remote|Te|Tracker|Update|UPDATE)\b([^\r\n]*)`)
	// windowsClause is the same program behind a semicolon, where PowerShell
	// begins a command and a sentence goes on in lower case (issue #445).
	windowsClause = regexp.MustCompile(`(;)([ \t]*)(?i:update)\b([^\r\n;]*)`)
	// windowsArgument finds what such a program could act on: options, paths,
	// file names, addresses, variables, assignments and expressions.
	windowsArgument = regexp.MustCompile(`[(){}\[\]@=/]|[%!][\p{L}\d_]|(?:^|\D)\.[\p{L}\d_]|\d\.[\p{L}_]|:[^\s\d]`)

	// windowsCommandSource finds the patterns of the rules in the rule set.
	windowsCommandSource = regexp.MustCompile(`"@rx ((?:[^"\\]|\\.)+)"\s*\\\s*"id:(932125|932370|932380),`)
)

// windowsCommands keeps the patterns compiled last, as unixCommands does.
var windowsCommands struct {
	sync.Mutex
	source   string
	patterns map[int]*regexp.Regexp
}

// windowsCommandPatterns returns the patterns of the three rules in a rule set
// by rule id, compiled as the engine compiles them. A rule that cannot be read
// is left out, and nothing is confirmed for it.
func windowsCommandPatterns(set signatureSet) map[int]*regexp.Regexp {
	found := windowsCommandSource.FindAllSubmatch(set.Files[unixCommandFile], -1)
	var source strings.Builder
	for _, rule := range found {
		source.Write(rule[0])
	}
	windowsCommands.Lock()
	defer windowsCommands.Unlock()
	if windowsCommands.patterns != nil && windowsCommands.source == source.String() {
		return windowsCommands.patterns
	}
	patterns := make(map[int]*regexp.Regexp, len(found))
	for _, rule := range found {
		pattern, e := regexp.Compile("(?s)" + strings.ReplaceAll(string(rule[1]), `\"`, `"`))
		id, idError := strconv.Atoi(string(rule[2]))
		if e != nil || idError != nil {
			continue
		}
		patterns[id] = pattern
	}
	windowsCommands.source, windowsCommands.patterns = source.String(), patterns
	return patterns
}

// neutralWindowsWords replaces the listed words that begin a sentence on a
// line of their own, and "update" behind a semicolon.
func neutralWindowsWords(value string) string {
	value = neutralOpenings(value, windowsName, windowsNameRest.MatchString)
	return neutralOpenings(neutralOpenings(value, windowsProgram, harmlessWindowsRest), windowsClause, harmlessWindowsRest)
}

// harmlessWindowsRest reports whether a program can do nothing harmful with the
// text behind its name.
func harmlessWindowsRest(rest string) bool {
	return sentenceRest.MatchString(rest) && !sentenceCommand.MatchString(rest) && !windowsArgument.MatchString(rest)
}

// neutralOpenings replaces the word that begins a line or clause when the rest
// of it, without its plain tags, is harmless.
func neutralOpenings(value string, opening *regexp.Regexp, harmless func(string) bool) string {
	return opening.ReplaceAllStringFunc(value, func(line string) string {
		part := opening.FindStringSubmatch(line)
		if !harmless(sentenceTag.ReplaceAllString(part[3], " ")) {
			return line
		}
		return part[1] + part[2] + sentenceWord + part[3]
	})
}

// onlyWindowsSentences reports whether the pattern finds nothing in the values
// once the listed words are replaced.
func onlyWindowsSentences(pattern *regexp.Regexp, values []string) bool {
	total := 0
	for _, value := range values {
		total += len(value)
		if total > sentenceMaxBytes || !utf8.ValidString(value) || pattern.MatchString(neutralWindowsWords(value)) {
			return false
		}
	}
	return len(values) > 0
}
