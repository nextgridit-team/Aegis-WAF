package app

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The sentence check for rule 932235 reads each line as the rule reads it,
// part of sentence confirmation (sentence_confirmation.go). Ordinary text
// around "time" is neutralized only where command syntax before it cannot
// place a command after it. A time phrase whose word in front follows a
// semicolon is neutralized only when the rest of its line reads as plain
// words (#804). Plain HTML tags are set aside where they are ordinary
// markup.

const (
	// sentenceTimePunctuation ends a word or a sentence around "time".
	sentenceTimePunctuation = ",.:!?)(" + "\"'"
)

var (
	// sentenceTimeToken finds "time" as a word or at the end of a longer word
	// (issue #600). Whether it stands in an ordinary sentence position is
	// decided by sentenceTimeTokenPosition.
	sentenceTimeToken = regexp.MustCompile(`(?i)time\b`)
	// sentenceTimeCommand finds syntax after "time" that belongs to a command:
	// options, paths, variables, substitutions, redirections, wildcards,
	// separators, brackets and assignments.
	sentenceTimeCommand = regexp.MustCompile("(?:^|[ \t])(?:-{1,2}[A-Za-z]|\\?)|[/\\\\$`|;&<>*~^({}\\[\\]=]")
	// sentenceTimeTagLeaders are the characters directly in front of a tag that
	// make the tag command syntax rather than plain HTML.
	sentenceTimeTagLeaders = ";|&($`"
)

// neutralTime replaces "time" by the neutral word where the logical line reads
// as an ordinary sentence for rule 932235 or 932340.
func neutralTime(pattern *regexp.Regexp, files signatureFS, value string) string {
	found := sentenceTimeToken.FindAllStringIndex(value, -1)
	if len(found) == 0 {
		return value
	}
	set := sentenceWordNameSet(pattern, files)
	if set == nil {
		return value
	}
	reads := newSentenceTimeReadings(value)
	var out strings.Builder
	copied := 0
	var names map[string]struct{}
	namesLoaded := false
	legacyEnds := make(map[int]bool)
	phrases := make(map[int]sentenceTimePhraseMode)
	for _, at := range sentenceTime.FindAllStringSubmatchIndex(value, -1) {
		legacyEnds[at[1]] = true
		if sentenceTimeIsPhrase(value, at) {
			phrases[at[1]] = sentenceTimeInPhrase
		}
	}
	for _, at := range found {
		if !sentenceTimeBoundary(value, at[1]) {
			continue
		}
		wordStart, ok := sentenceTimeTokenPosition(value, at[0], set, phrases[at[1]])
		if !ok {
			continue
		}
		reads.advanceTo(wordStart)
		risk := reads.riskAt(wordStart)
		reads.advanceTo(at[1])
		lineEnd := len(value)
		moreLines := false
		if next := strings.IndexAny(value[at[1]:], "\r\n"); next >= 0 {
			lineEnd = at[1] + next
			moreLines = true
		}
		if legacyEnds[at[1]] {
			if risk || sentenceTimeSemicolonBefore(value, wordStart) {
				if !namesLoaded {
					names = sentenceTimeShellNames(files)
					namesLoaded = true
				}
				rest := value[at[1]:lineEnd]
				if (moreLines && strings.TrimSpace(rest) == "") || !sentenceTimeSafe(pattern, names, rest) {
					continue
				}
			}
		} else {
			if risk {
				continue
			}
			rest := value[at[1]:lineEnd]
			if safe, _, _ := sentenceRestSafe(rest, set, pattern); !safe {
				continue
			}
		}
		out.WriteString(value[copied:at[0]])
		out.WriteString(sentenceWord)
		copied = at[1]
	}
	out.WriteString(value[copied:])
	return out.String()
}

// sentenceTimeIsPhrase reports whether the sentenceTime match at ends a
// recognised time phrase, such as "this time", rather than a word that ends in
// "time". Only a recognised phrase may stand behind a semicolon (#804).
func sentenceTimeIsPhrase(value string, at []int) bool {
	return at[3] > at[2] && (value[at[3]-1] == ' ' || value[at[3]-1] == '\t')
}

// sentenceTimeSemicolonBefore reports whether a semicolon stands directly
// before the word at wordStart, with only spaces or tabs between them. The
// word then stands in the command position after that separator.
func sentenceTimeSemicolonBefore(value string, wordStart int) bool {
	j := wordStart - 1
	for j >= 0 && (value[j] == ' ' || value[j] == '\t') {
		j--
	}
	return j >= 0 && value[j] == ';'
}

// sentenceTimeReadings reads a value once, from its start, carrying three
// readings side by side: one with no quote open, one inside a single quote and
// one inside a double quote. Each reading follows its own logical shell line,
// so quoting alone does not hide command syntax on a line. The read is linear.
type sentenceTimeReadings struct {
	value string
	pos   int
	reads [3]sentenceTimeReading
}

// sentenceTimeReading is one reading of the value. Each reading follows its own
// logical shell line, where a line break continues the line when a backslash
// escapes it or when it stands inside the open quote.
type sentenceTimeReading struct {
	quote      byte // the open quote: 0, '\'' or '"'
	ansi       bool // the open single quote began with "$'"
	escaped    bool // the byte just read was a backslash
	prevDollar bool // the byte just read was an unescaped dollar
	lineStart  int  // the start of the logical line
	tokenEq    bool // the current shell word holds an unescaped '='
	redirect   bool // a redirection stands outside quotes on this line
	emptyWord  bool // an empty quoted word stands outside quotes on this line
	emptyTrack bool // empty quoted words count as syntax before the word
	emptyQuote bool // the open quote holds no byte yet
	skipTagTo  int  // a plain HTML tag runs to here; its brackets are text
}

// newSentenceTimeReadings prepares the three readings of value.
func newSentenceTimeReadings(value string) *sentenceTimeReadings {
	reads := &sentenceTimeReadings{value: value}
	reads.reads[1].quote = '\''
	reads.reads[2].quote = '"'
	for i := range reads.reads {
		reads.reads[i].emptyTrack = true
	}
	return reads
}

// advanceTo reads the value up to end with all three readings.
func (s *sentenceTimeReadings) advanceTo(end int) {
	for s.pos < end {
		at := s.pos
		for i := range s.reads {
			s.reads[i].step(s.value, at)
		}
		s.pos = at + 1 + sentenceTimeLineFeed(s.value, at)
	}
}

// riskAt reports whether any reading finds a redirection, an assignment or a
// quoted empty word outside quotes on its logical line before wordStart.
func (s *sentenceTimeReadings) riskAt(wordStart int) bool {
	for i := range s.reads {
		if s.reads[i].riskAt(s.value, wordStart) {
			return true
		}
	}
	return false
}

// riskAt reports whether the reading finds such syntax before wordStart.
func (r *sentenceTimeReading) riskAt(value string, wordStart int) bool {
	if r.redirect || r.tokenEq || (r.emptyTrack && r.emptyWord) {
		return true
	}
	if r.quote != 0 || wordStart < 2 || wordStart-2 < r.lineStart {
		return false
	}
	pair := value[wordStart-2 : wordStart]
	return pair == "''" || pair == `""`
}

// step reads the byte at at in this reading.
func (r *sentenceTimeReading) step(value string, at int) {
	c := value[at]
	prevDollar := r.prevDollar
	r.prevDollar = false
	if r.escaped {
		r.escaped = false
		return
	}
	if r.quote != 0 {
		r.quoted(c)
		return
	}
	r.unquoted(value, at, c, prevDollar)
}

// quoted reads one byte inside the open quote.
func (r *sentenceTimeReading) quoted(c byte) {
	if c == '\\' && (r.quote != '\'' || r.ansi) {
		r.emptyQuote = false
		r.escaped = true
		return
	}
	if c == r.quote {
		if r.emptyQuote {
			r.emptyWord = true
		}
		r.quote, r.ansi, r.emptyQuote = 0, false, false
		return
	}
	r.emptyQuote = false
}

// unquoted reads one byte outside quotes.
func (r *sentenceTimeReading) unquoted(value string, at int, c byte, prevDollar bool) {
	switch c {
	case '\\':
		r.escaped = true
	case '\r', '\n':
		r.breakLine(value, at)
	case '\'', '"':
		r.toggleQuote(c, prevDollar)
	case '$':
		r.prevDollar = true
	default:
		r.outside(value, at, c)
	}
}

// outside reads one byte outside quotes that is not quoting or a line break.
func (r *sentenceTimeReading) outside(value string, at int, c byte) {
	if sentenceTimeSeparator(c) {
		r.tokenEq = false
	}
	switch c {
	case '=':
		r.tokenEq = true
	case '<', '>':
		if at >= r.skipTagTo {
			r.openAngle(value, at, c)
		}
	}
}

// breakLine records a line break outside quotes, which starts a new logical
// line.
func (r *sentenceTimeReading) breakLine(value string, at int) {
	r.lineStart = at + 1 + sentenceTimeLineFeed(value, at)
	r.tokenEq = false
	r.redirect = false
	r.emptyWord = false
	r.skipTagTo = 0
}

// sentenceTimeLineFeed returns one when the line break at at is a CRLF pair,
// so that the caller also moves past the line feed after the carriage return.
func sentenceTimeLineFeed(value string, at int) int {
	if value[at] == '\r' && at+1 < len(value) && value[at+1] == '\n' {
		return 1
	}
	return 0
}

// toggleQuote opens the quote c in this reading.
func (r *sentenceTimeReading) toggleQuote(c byte, prevDollar bool) {
	r.quote = c
	r.ansi = c == '\'' && prevDollar
	r.emptyQuote = true
}

// openAngle records an angle bracket outside quotes, unless it belongs to a
// plain HTML tag. A tag directly behind command syntax stays in.
func (r *sentenceTimeReading) openAngle(value string, at int, c byte) {
	if c == '<' {
		if end := sentenceTimeTagEnd(value, at); end > 0 && !sentenceTimeTagSyntax(value, at) {
			r.skipTagTo = end
			return
		}
	}
	r.redirect = true
}

// sentenceTimeTagEnd returns the end of the HTML tag that starts at at, or -1
// when no tag starts there.
func sentenceTimeTagEnd(value string, at int) int {
	i := at + 1
	if i < len(value) && value[i] == '/' {
		i++
	}
	if i >= len(value) || !sentenceTimeLetter(value[i]) {
		return -1
	}
	for i++; i < len(value) && sentenceTimeTagByte(value[i]); i++ {
	}
	if i < len(value) && value[i] == '>' {
		return i + 1
	}
	return -1
}

// sentenceTimeTagByte reports whether c can stand inside a tag name.
func sentenceTimeTagByte(c byte) bool {
	return sentenceTimeLetter(c) || c >= '0' && c <= '9'
}

// sentenceTimeTagSyntax reports whether the tag at tagStart follows command
// syntax on the logical line.
func sentenceTimeTagSyntax(value string, tagStart int) bool {
	for i := tagStart - 1; i >= 0; {
		c := value[i]
		if c == ' ' || c == '\t' {
			i--
			continue
		}
		if c == '\r' || c == '\n' {
			if before := sentenceTimeEscapedBreak(value, i); before >= 0 {
				i = before
				continue
			}
		}
		return strings.IndexByte(sentenceTimeTagLeaders, c) >= 0
	}
	return false
}

// sentenceTimeEscapedBreak returns the index before the backslashes that
// escape the line break at i, or -1 when the break is not escaped.
func sentenceTimeEscapedBreak(prefix string, i int) int {
	if prefix[i] == '\n' && i > 0 && prefix[i-1] == '\r' {
		i--
	}
	j := i - 1
	for j >= 0 && prefix[j] == '\\' {
		j--
	}
	if (i-1-j)%2 == 0 {
		return -1
	}
	return j
}

// sentenceTimeWordStart returns the start of the word that stands in front of
// "time": the listed ordinary word, or the longer word that ends in "time".
func sentenceTimeWordStart(value string, at []int) int {
	group := value[at[2]:at[3]]
	if !strings.HasSuffix(group, " ") && !strings.HasSuffix(group, "\t") {
		return sentenceTimeRuneWordStart(value, at[3])
	}
	end := at[3]
	for end > at[2] && (value[end-1] == ' ' || value[end-1] == '\t') {
		end--
	}
	start := end
	for start > 0 && sentenceTimeLetter(value[start-1]) {
		start--
	}
	return start
}

// sentenceTimeRuneWordStart returns the start of the longer word that ends
// before end.
func sentenceTimeRuneWordStart(value string, end int) int {
	start := end
	for start > 0 {
		r, size := utf8.DecodeLastRuneInString(value[:start])
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			break
		}
		start -= size
	}
	return start
}

// sentenceTimeBoundary reports whether the "time" ending at end is a word on
// its own or the end of a word.
func sentenceTimeBoundary(value string, end int) bool {
	if end >= len(value) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(value[end:])
	return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
}

// sentenceTimeLetter reports whether c is an ASCII letter.
func sentenceTimeLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// sentenceTimeSeparator reports whether c ends a shell word.
func sentenceTimeSeparator(c byte) bool {
	return strings.IndexByte(" \t;|&<>()`\r\n", c) >= 0
}

// sentenceTimeSafe reports whether no command can follow "time" on the rest of
// the line.
func sentenceTimeSafe(pattern *regexp.Regexp, names map[string]struct{}, rest string) bool {
	rest = sentenceTimeSpaced(rest)
	if sentenceTimeCommand.MatchString(rest) {
		return false
	}
	word := sentenceTimeWord(rest)
	if word == "" {
		return true
	}
	if names == nil {
		return false
	}
	if _, ok := names[strings.ToLower(word)]; ok {
		return false
	}
	return pattern == nil || !sentencePatternProbe(pattern, "x; "+regexp.QuoteMeta(word)+" x")
}

// sentenceTimeSpaced turns every Unicode space other than a line break into an
// ordinary space, so the words after "time" are read as the rules read them.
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

// sentenceTimeWord returns the first word after "time", without quotes or
// punctuation in front of it. Every Unicode space separates words here.
func sentenceTimeWord(rest string) string {
	rest = strings.TrimLeftFunc(rest, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(sentenceTimePunctuation, r)
	})
	if at := strings.IndexFunc(rest, unicode.IsSpace); at >= 0 {
		rest = rest[:at]
	}
	rest = strings.Trim(rest, "\"'")
	return strings.Map(func(r rune) rune {
		if r == '\'' || r == '"' {
			return -1
		}
		return r
	}, rest)
}

// sentenceTimeShellFiles are the rule set's command name lists.
var sentenceTimeShellFiles = []string{
	"@owasp_crs/unix-shell.data",
	"@owasp_crs/unix-shell-builtins.data",
	"@owasp_crs/unix-shell-aliases.data",
}

// sentenceTimeShellNames reads the command names of the rule set's Unix shell
// lists. An empty or missing list keeps the weight of the words after "time".
func sentenceTimeShellNames(files signatureFS) map[string]struct{} {
	if len(files) == 0 {
		return nil
	}
	names := map[string]struct{}{}
	loaded := 0
	for _, name := range sentenceTimeShellFiles {
		data, ok := files[name]
		if !ok || len(data) == 0 {
			continue
		}
		loaded++
		sentenceTimeAddNames(names, data)
	}
	if loaded == 0 {
		return nil
	}
	return names
}

// sentenceTimeAddNames adds the names of one shell data file to names.
func sentenceTimeAddNames(names map[string]struct{}, data []byte) {
	for _, line := range strings.Split(string(data), "\n") {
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
