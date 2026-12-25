package app

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Sentence confirmation (issues #334, #500), part of prose confirmation. CRS
// 932235 looks for the names of Unix commands after a line break or a
// separator and ignores case. Many names are ordinary words, so a message was
// refused when a line began with "Look at the numbers" or "Install the shelf".
// Rules 932230 and 932250 also read the word "time" as the start of a command,
// so job advertisements that mention working time and a free perk were refused.
//
// Unix command names are case-sensitive, and "time" starts a command only
// where a command can stand. Such words are therefore replaced by a neutral
// one, and each rule's own pattern is run again on the result. Its weight on an
// argument is not counted when the pattern then matches none of the values.
// Whatever else the pattern finds in them still counts. windows_sentences.go
// does the same for the rules for Windows commands.

const (
	// unixShortCommandRule and unixDirectCommandRule are CRS's rules for 2-3
	// character Unix commands and direct Unix command execution (issues #334,
	// #500); both read "time" as a command prefix.
	unixShortCommandRule  = 932230
	unixDirectCommandRule = 932250
	// unixCommandRule is CRS's rule for Unix commands without evasion.
	unixCommandRule = 932235
	unixCommandFile = "@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf"
	// sentenceMaxBytes bounds the values considered; longer ones always count.
	sentenceMaxBytes = 16 << 10
	// sentenceWord replaces the words set aside. No command has this name.
	sentenceWord = "Word"
	// sentenceNames are the ordinary words among the command names.
	sentenceNames = `Alias|Alpine|Arch|Batch|Bridge|Cancel|Chef|Column|Command|Compose|Composer|Compress|Crash|Dash|Dialog|Diff|Docker|Done|Echo|Expand|Expect|Export|Fetch|File|Find|Finger|Fish|Flock|Fold|Function|Genie|Hash|Head|Highlight|History|Install|Java|Join|Knife|Latex|Locate|Look|Mail|Make|Mount|Nice|Node|Octave|Paste|Patch|Perl|Ping|Post|Puppet|Python|Rake|Rename|Repeat|Replace|Route|Sandbox|Sash|Screen|Script|Service|Shred|Sleep|Sort|Split|Strings|Tail|Task|Time|Touch|Trap|View|Volatility|Wall|Watch|Wish|Yarn`
)

var (
	// sentenceOpening is a capitalised ordinary word at the start of a line,
	// and the rest of the line.
	sentenceOpening = regexp.MustCompile(`(^|[\r\n])([ \t]*)(` + sentenceNames + `)\b([^\r\n]*)`)
	// sentenceRest is how a line goes on after such a word: with punctuation,
	// with a word, or not at all.
	sentenceRest = regexp.MustCompile(`^(?:[ \t]*$|[,.:!?)]+(?:\s|$)|[ \t]+[–—-][ \t]|[ \t]+["'(]?(?:\d+[ \t]+)?\p{L})`)
	// sentenceCommand finds what belongs to a command and not to a sentence:
	// options, paths, wildcards, variables, pipes and redirections.
	sentenceCommand = regexp.MustCompile("(?:^|\\s)(?:-{1,2}[A-Za-z]|[.~]{0,2}/)|[$`\\\\|*<>~^]")
	sentenceTag     = regexp.MustCompile(`</?[A-Za-z][A-Za-z0-9]*>`)
	// sentenceTime is "time" where no command can stand: behind a word that
	// is not a command itself, or as the end of a longer word.
	sentenceTime = regexp.MustCompile(`(?i)((?:^|[\s("'>,.])(?:a|all|any|at|closing|delivery|each|enough|every|first|full|good|half|have|in|last|lead|less|long|more|much|my|next|no|of|on|one|opening|our|part|real|same|save|second|short|some|spare|spend|spent|take|takes|that|the|their|third|this|to|took|waiting|what|which|your)[ \t]+|\p{L})time\b`)

	// unixCommandSource finds the patterns of the three rules in the rule set.
	unixCommandSource = regexp.MustCompile(`"@rx ((?:[^"\\]|\\.)+)"\s*\\\s*"id:(932230|932235|932250),`)
)

// unixCommands keeps the patterns compiled last. Policies nearly always share
// one rule set, and the patterns are large.
var unixCommands struct {
	sync.Mutex
	source   string
	patterns map[int]*regexp.Regexp
}

// unixCommandPatterns returns the patterns of 932230, 932235 and 932250 in a
// rule set by rule id, compiled as the engine compiles them. A rule that cannot
// be read or compiled is left out, and nothing is confirmed for it.
func unixCommandPatterns(set signatureSet) map[int]*regexp.Regexp {
	found := unixCommandSource.FindAllSubmatch(set.Files[unixCommandFile], -1)
	var source strings.Builder
	for _, rule := range found {
		source.Write(rule[0])
	}
	unixCommands.Lock()
	defer unixCommands.Unlock()
	if unixCommands.patterns != nil && unixCommands.source == source.String() {
		return unixCommands.patterns
	}
	patterns := make(map[int]*regexp.Regexp, len(found))
	for _, rule := range found {
		pattern, e := regexp.Compile("(?sm)" + strings.ReplaceAll(string(rule[1]), `\"`, `"`))
		id, idError := strconv.Atoi(string(rule[2]))
		if e != nil || idError != nil {
			continue
		}
		patterns[id] = pattern
	}
	unixCommands.source, unixCommands.patterns = source.String(), patterns
	return patterns
}

// unixCommandPattern returns the pattern of 932235 in a rule set, compiled as
// the engine compiles it, or nil when it cannot be read. Without a pattern
// nothing is confirmed.
func unixCommandPattern(set signatureSet) *regexp.Regexp {
	return unixCommandPatterns(set)[unixCommandRule]
}

// neutralSentences replaces the ordinary words that begin a sentence on a new
// line, and "time" inside a sentence.
func neutralSentences(value string) string {
	value = sentenceOpening.ReplaceAllStringFunc(value, func(line string) string {
		part := sentenceOpening.FindStringSubmatch(line)
		rest := sentenceTag.ReplaceAllString(part[4], " ")
		if !sentenceRest.MatchString(rest) || sentenceCommand.MatchString(rest) {
			return line
		}
		return part[1] + part[2] + sentenceWord + part[4]
	})
	return sentenceTime.ReplaceAllString(value, "${1}"+sentenceWord)
}

// onlySentences reports whether the pattern finds nothing in the values once
// the ordinary words in sentences, links, tags and names are replaced.
func onlySentences(pattern *regexp.Regexp, values []string) bool {
	total := 0
	for _, value := range values {
		total += len(value)
		if total > sentenceMaxBytes || !utf8.ValidString(value) {
			return false
		}
		if pattern.MatchString(neutralSentences(neutralClauses(neutralEntities(neutralLinks(value))))) {
			return false
		}
	}
	return len(values) > 0
}

// sentenceArguments remembers, per request, whether an argument holds only
// sentences for a rule, so repeating a parameter cannot multiply the work.
type sentenceArguments map[proseVerdict]bool

// waiveSentence removes the weight of one matched value of a command rule when
// its argument holds only sentences, and reports whether it did.
func (w *waiverContext) waiveSentence(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	pattern, check := w.modes.unixCommands[id], onlySentences
	if pattern == nil {
		pattern, check = w.modes.windowsCommands[id], onlyWindowsSentences
	}
	if pattern == nil {
		return false
	}
	argument := proseVerdict{rule: id, name: data.Variable().Name(), key: data.Key()}
	verdict, known := w.sentences[argument]
	if !known {
		verdict = check(pattern, argumentValues(state, data))
		w.sentences[argument] = verdict
	}
	if verdict {
		w.removed += weight
		w.prose.add(id)
	}
	return verdict
}
