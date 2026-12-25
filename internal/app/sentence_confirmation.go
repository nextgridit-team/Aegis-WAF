package app

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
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
	// sentenceTimeWords are the ordinary words that can stand before "time".
	sentenceTimeWords = []string{
		"a", "all", "any", "at", "closing", "delivery", "each", "enough", "every", "first", "full", "good",
		"half", "have", "in", "last", "lead", "less", "long", "more", "much", "my", "next", "no", "of", "on",
		"one", "opening", "our", "part", "real", "same", "save", "second", "short", "some", "spare", "spend",
		"spent", "take", "takes", "that", "the", "their", "third", "this", "to", "took", "waiting", "what",
		"which", "your",
	}
	// sentenceTime is "time" where a command may not stand: behind a word that
	// is not a command itself, or as the end of a longer word.
	sentenceTime = regexp.MustCompile(`(?i)((?:^|[\s("'>,.])(?:` + strings.Join(sentenceTimeWords, "|") + `)[ 	]+|\p{L})time\b`)

	// unixCommandSource finds the patterns of the three rules in the rule set.
	unixCommandSource = regexp.MustCompile(`"@rx ((?:[^"\\]|\\.)+)"\s*\\\s*"id:(932230|932235|932250),`)
	// sentenceTimeCommand finds what belongs to a command after "time":
	// options, paths, variables, substitutions, redirections, wildcards,
	// separators, brackets and assignments.
	sentenceTimeCommand = regexp.MustCompile(`(?:^|[ 	])(?:-{1,2}[A-Za-z]|\?)|[/\\$` + "`" + `|;&<>*~^({}\[\]=]`)
	// sentenceTimePunctuation ends a sentence or a word before the next one.
	sentenceTimePunctuation = ",.:!?)(" + `"'`
)

const (
	// sentenceTimeGarbage are the characters the patterns of the command rules
	// allow between the letters of a name, or before the character that ends
	// it: a quote, a close parenthesis, an open bracket and a backslash.
	sentenceTimeGarbage = "\"')[\\"
	// sentenceTimeNameMarks are the marks a command name can hold.
	sentenceTimeNameMarks = "+._-"
)

// unixShellNames are the names in the lists the command rules are built from,
// and the shells and tools that can start a command. The pattern of a rule
// ignores case, so the names do too.
var unixShellNames struct {
	sync.Once
	names   map[string]struct{}
	longest int
}

// sentenceShellNames returns the names in the lists the command rules are
// built from. An empty set keeps the weight of every word after "time".
func sentenceShellNames() map[string]struct{} {
	unixShellNames.Do(func() {
		unixShellNames.names = loadUnixShellNames()
		for name := range unixShellNames.names {
			if len(name) > unixShellNames.longest {
				unixShellNames.longest = len(name)
			}
		}
	})
	return unixShellNames.names
}

// sentenceNameLongest returns the length of the longest command name of the
// rule set's lists.
func sentenceNameLongest() int {
	sentenceShellNames()
	return unixShellNames.longest
}

// loadUnixShellNames reads the command lists of the rule set. An empty set
// keeps the weight of every word after "time".
func loadUnixShellNames() map[string]struct{} {
	names := map[string]struct{}{}
	set, e := bundledSignatureSet()
	if e != nil {
		return names
	}
	for _, file := range []string{
		"@owasp_crs/unix-shell.data",
		"@owasp_crs/unix-shell-builtins.data",
		"@owasp_crs/unix-shell-aliases.data",
	} {
		for _, line := range strings.Split(string(set.Files[file]), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "$") {
				continue
			}
			if at := strings.LastIndexByte(line, '/'); at >= 0 {
				line = line[at+1:]
			}
			if line != "" {
				names[strings.ToLower(line)] = struct{}{}
			}
		}
	}
	for _, name := range []string{
		"sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "ash", "busybox",
		"cmd", "powershell", "pwsh", "env", "exec", "eval", "su", "sudo", "xargs",
		"perl", "python", "python3", "ruby", "node", "php", "lua", "awk", "sed", "grep",
		"nc", "ncat", "netcat", "socat", "curl", "wget",
	} {
		names[name] = struct{}{}
	}
	return names
}

// sentenceTimeSpaced turns every Unicode space into an ordinary space, so the
// checks after "time" judge the words that follow it as the rules do.
func sentenceTimeSpaced(text string) string {
	if strings.IndexFunc(text, func(r rune) bool { return r != ' ' && unicode.IsSpace(r) }) < 0 {
		return text
	}
	return strings.Map(func(r rune) rune {
		if r != '\r' && r != '\n' && unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, text)
}

// sentenceTimeRedirected reports whether an angle bracket stands earlier on
// the same line as "time", outside a plain HTML tag.
func sentenceTimeRedirected(prefix string) bool {
	if at := strings.LastIndexAny(prefix, "\r\n") + 1; at > 0 {
		prefix = prefix[at:]
	}
	return strings.ContainsAny(sentenceTag.ReplaceAllString(prefix, ""), "<>")
}

// sentenceTimeNames keeps, per compiled pattern, the names of the shells and
// commands the pattern reads after "time".
var sentenceTimeNames sync.Map

// sentenceCommandNames returns the names of the shells and commands of the
// rule set's lists that the pattern of a rule reads after "time": the pattern
// reads "time" as the start of a command, and a command name can follow it on
// the line. An empty set keeps the weight of every word after "time".
func sentenceCommandNames(pattern *regexp.Regexp) map[string]struct{} {
	if names, ok := cachedCommandNames(pattern); ok {
		return names
	}
	names := map[string]struct{}{}
	for name := range sentenceShellNames() {
		if pattern.MatchString("time "+name+" x") || pattern.MatchString("time "+name+")") {
			names[name] = struct{}{}
		}
	}
	if stored, ok := sentenceTimeNames.LoadOrStore(pattern, names); ok {
		if cached, ok := stored.(map[string]struct{}); ok {
			return cached
		}
	}
	return names
}

// cachedCommandNames returns the command names kept for a pattern.
func cachedCommandNames(pattern *regexp.Regexp) (map[string]struct{}, bool) {
	cached, ok := sentenceTimeNames.Load(pattern)
	if !ok {
		return nil, false
	}
	names, ok := cached.(map[string]struct{})
	return names, ok
}

// sentenceTimeSafe reports whether no command can follow "time" on the line:
// no separator, substitution, redirection, path or option, and no word on the
// line holds the name of a shell or command in a spelling the pattern reads.
func sentenceTimeSafe(pattern *regexp.Regexp, rest string) bool {
	rest = sentenceTimeSpaced(rest)
	if sentenceTimeCommand.MatchString(rest) || pattern == nil {
		return false
	}
	names := sentenceCommandNames(pattern)
	if len(names) == 0 {
		return false
	}
	for _, field := range strings.Fields(rest) {
		if sentenceTimeFieldCommand(strings.ToLower(field), names) {
			return false
		}
	}
	return true
}

// sentenceTimeFieldCommand reports whether a word of the line holds the name
// of a shell or command. The patterns allow the garbage characters of
// sentenceTimeGarbage between the letters of a name and before the character
// that ends it, and read a file-name-like value as a name, so the word is
// checked as it is, with its garbage characters removed, in its parts, and on
// the endings a garbage character touches.
func sentenceTimeFieldCommand(word string, names map[string]struct{}) bool {
	joined := sentenceTimeBare(word)
	if sentenceTimeName(joined, names) || sentenceTimeFileName(joined, names) {
		return true
	}
	for _, part := range sentenceTimeParts(word) {
		if sentenceTimeName(part.text, names) || sentenceTimeFileName(part.text, names) {
			return true
		}
		if part.garbage && sentenceTimeEndsWithName(part.text, names) {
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
func sentenceTimeName(word string, names map[string]struct{}) bool {
	_, ok := names[strings.Trim(word, sentenceTimePunctuation)]
	return ok
}

// sentenceTimeEndsWithName reports whether a word ends with the name of a
// shell or command.
func sentenceTimeEndsWithName(word string, names map[string]struct{}) bool {
	from := len(word) - sentenceNameLongest()
	if from < 0 {
		from = 0
	}
	for at := from; at < len(word); at++ {
		if _, ok := names[word[at:]]; ok {
			return true
		}
	}
	return false
}

// sentenceTimeFileName reports whether a word with a dot in it ends, in the
// part after a dot, with the name of a shell or command: the patterns read
// file-name-like values after "time" as a command name.
func sentenceTimeFileName(word string, names map[string]struct{}) bool {
	if !strings.Contains(word, ".") {
		return false
	}
	for _, part := range strings.Split(word, ".") {
		if sentenceTimeEndsWithName(part, names) {
			return true
		}
	}
	return false
}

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
	for _, pattern := range unixCommands.patterns {
		sentenceTimeNames.Delete(pattern)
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
// line, and "time" inside a sentence, for one of the command rules.
func neutralSentences(value string, rule int, pattern *regexp.Regexp) string {
	value = sentenceOpening.ReplaceAllStringFunc(value, func(line string) string {
		part := sentenceOpening.FindStringSubmatch(line)
		rest := sentenceTag.ReplaceAllString(part[4], " ")
		if !sentenceRest.MatchString(rest) || sentenceCommand.MatchString(rest) {
			return line
		}
		return part[1] + part[2] + sentenceWord + part[4]
	})
	return neutralTimes(value, rule, pattern)
}

// neutralTimes replaces "time" in a value for rule. Rules 932230 and 932250,
// and any line with an angle bracket before "time", replace it only where no
// command can follow; 932235 replaces it as before on its other lines.
func neutralTimes(value string, rule int, pattern *regexp.Regexp) string {
	found := sentenceTime.FindAllStringSubmatchIndex(value, -1)
	if len(found) == 0 {
		return value
	}
	var out strings.Builder
	copied := 0
	for _, at := range found {
		end := at[1]
		rest := value[end:]
		line := strings.IndexAny(rest, "\r\n")
		if line >= 0 {
			rest = rest[:line]
		}
		if rule != unixCommandRule || sentenceTimeRedirected(value[:at[3]]) {
			if (line >= 0 && strings.TrimSpace(rest) == "") || !sentenceTimeSafe(pattern, rest) {
				continue
			}
		}
		out.WriteString(value[copied:at[3]])
		out.WriteString(sentenceWord)
		copied = at[1]
	}
	out.WriteString(value[copied:])
	return out.String()
}

// onlySentences reports whether the rule's pattern finds nothing in the values
// once the ordinary words in sentences, links, tags, names and menu legends
// are replaced.
func onlySentences(rule int, pattern *regexp.Regexp, values []string) bool {
	total := 0
	for _, value := range values {
		total += len(value)
		if total > sentenceMaxBytes || !utf8.ValidString(value) {
			return false
		}
	}
	if neutral, ok := neutralMenus(values); ok {
		values = neutral
	}
	for _, value := range values {
		if pattern.MatchString(neutralSentences(neutralClauses(neutralEntities(neutralLinks(value))), rule, pattern)) {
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
	pattern, check := w.modes.unixCommands[id], func(pattern *regexp.Regexp, values []string) bool {
		return onlySentences(id, pattern, values)
	}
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
