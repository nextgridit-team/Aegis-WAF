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
// place a command after it. Plain HTML tags are set aside where they are
// ordinary markup.

const (
	// sentenceTimePunctuation ends a word or a sentence around "time".
	sentenceTimePunctuation = ",.:!?)(" + "\"'"
)

var (
	// sentenceTimeCommand finds syntax after "time" that belongs to a command:
	// options, paths, variables, substitutions, redirections, wildcards,
	// separators, brackets and assignments.
	sentenceTimeCommand = regexp.MustCompile("(?:^|[ \t])(?:-{1,2}[A-Za-z]|\\?)|[/\\\\$`|;&<>*~^({}\\[\\]=]")
	// sentenceTimeTagLeaders are the characters directly in front of a tag that
	// make the tag command syntax rather than plain HTML.
	sentenceTimeTagLeaders = ";|&($`"
)

// neutralTime replaces "time" by the neutral word where the logical line reads
// as an ordinary sentence for rule 932235.
func neutralTime(pattern *regexp.Regexp, files signatureFS, value string) string {
	found := sentenceTime.FindAllStringSubmatchIndex(value, -1)
	if len(found) == 0 {
		return value
	}
	lines := newSentenceTimeLines(value)
	var out strings.Builder
	copied := 0
	var names map[string]struct{}
	namesLoaded := false
	for _, at := range found {
		place := lines.advance(at[3])
		lineEnd := len(value)
		moreLines := false
		if next := strings.IndexAny(value[at[1]:], "\r\n"); next >= 0 {
			lineEnd = at[1] + next
			moreLines = true
		}
		if sentenceTimeRisk(value, at, place) {
			if !namesLoaded {
				names = sentenceTimeShellNames(files)
				namesLoaded = true
			}
			rest := value[at[1]:lineEnd]
			if (moreLines && strings.TrimSpace(rest) == "") || !sentenceTimeSafe(pattern, names, rest) {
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

// sentenceTimeLines reads a value once, from its start, and keeps the start
// of the logical shell line at each position. A line break continues the line
// when a backslash escapes it or when it stands inside an open quote; several
// line breaks in a row continue it as well. The read is linear.
type sentenceTimeLines struct {
	value      string
	pos        int  // the next byte to read
	lineStart  int  // the start of the logical line
	hardStart  int  // the start of the line, continued only over escaped breaks
	quote      byte // the open quote: 0, '\'' or '"'
	ansi       bool // the open single quote began with "$'"
	escaped    bool // the byte at escapedAt is escaped by a backslash
	escapedAt  int  // the byte a backslash escaped, or -1
	apostrophe bool // a quote in the line sits inside a word
}

// newSentenceTimeLines prepares a read of value from its start.
func newSentenceTimeLines(value string) *sentenceTimeLines {
	return &sentenceTimeLines{value: value, escapedAt: -1}
}

// sentenceTimePlace is the start of the logical line that holds a match and
// whether the quoting before the match is undecided.
type sentenceTimePlace struct {
	start     int
	undecided bool
}

// advance reads the value up to end and returns where the logical line that
// holds end starts, with whether the quoting before end is undecided: a quote
// is still open there, or a quote looks like an apostrophe inside a word.
func (s *sentenceTimeLines) advance(end int) sentenceTimePlace {
	for s.pos < end {
		s.step()
	}
	if s.quote != 0 {
		return sentenceTimePlace{start: s.hardStart, undecided: true}
	}
	return sentenceTimePlace{start: s.lineStart, undecided: s.apostrophe}
}

// step reads one byte of the value.
func (s *sentenceTimeLines) step() {
	at := s.pos
	c := s.value[at]
	s.pos++
	switch {
	case s.escaped:
		s.escapedByte(at, c)
	case c == '\\' && s.escapes():
		s.escaped = true
	case c == '\r' || c == '\n':
		s.breakLine(at)
	case c == '\'' || c == '"':
		s.toggleQuote(c, at)
	}
}

// escapedByte records the byte at that a backslash escapes, and a line break
// among them continues the line.
func (s *sentenceTimeLines) escapedByte(at int, c byte) {
	s.escaped = false
	s.escapedAt = at
	if c == '\r' || c == '\n' {
		s.pos += sentenceTimeLineFeed(s.value, at)
	}
}

// breakLine records the line break at at. Outside a quote it starts a new
// logical line; inside a quote the logical line goes on. The hard start moves
// on either way, so it gives the line when the quoting cannot be decided.
func (s *sentenceTimeLines) breakLine(at int) {
	s.pos += sentenceTimeLineFeed(s.value, at)
	s.hardStart = s.pos
	if s.quote == 0 {
		s.lineStart = s.pos
		s.apostrophe = false
	}
}

// sentenceTimeLineFeed returns one when the line break at at is a CRLF pair,
// so that the caller also moves past the line feed after the carriage return.
func sentenceTimeLineFeed(value string, at int) int {
	if value[at] == '\r' && at+1 < len(value) && value[at+1] == '\n' {
		return 1
	}
	return 0
}

// escapes reports whether a backslash escapes the next byte: outside quotes,
// in double quotes and in "$'..." quoting, but not in single quotes.
func (s *sentenceTimeLines) escapes() bool {
	return s.quote != '\'' || s.ansi
}

// toggleQuote opens or closes the quote at at, and notes a quote that sits
// inside a word, as an apostrophe does.
func (s *sentenceTimeLines) toggleQuote(c byte, at int) {
	if sentenceTimeMidWord(s.value, at) {
		s.apostrophe = true
	}
	if c == '\'' {
		s.toggleSingle(at)
		return
	}
	s.toggleDouble()
}

// toggleSingle opens or closes a single quote at at, including the "$'..."
// form.
func (s *sentenceTimeLines) toggleSingle(at int) {
	if s.quote == '"' {
		return
	}
	if s.quote == '\'' {
		s.quote, s.ansi = 0, false
		return
	}
	s.quote = '\''
	s.ansi = at > 0 && s.value[at-1] == '$' && s.escapedAt != at-1
}

// toggleDouble opens or closes a double quote.
func (s *sentenceTimeLines) toggleDouble() {
	if s.quote == '\'' {
		return
	}
	if s.quote == '"' {
		s.quote = 0
		return
	}
	s.quote = '"'
}

// sentenceTimeMidWord reports whether a quote at at sits between two word
// bytes.
func sentenceTimeMidWord(value string, at int) bool {
	return at > 0 && at+1 < len(value) &&
		sentenceTimeWordByte(value[at-1]) && sentenceTimeWordByte(value[at+1])
}

// sentenceTimeWordByte reports whether c can stand inside a word, so that a
// quote directly beside it is read as an apostrophe.
func sentenceTimeWordByte(c byte) bool {
	return sentenceTimeLetter(c) || (c >= '0' && c <= '9') || c >= utf8.RuneSelf
}

// sentenceTimeRisk reports whether command syntax stands before "time" on the
// logical line, so that the words before it need not be prose. With quoting
// that may be an apostrophe, only a redirection or an assignment counts, not
// the quoting itself.
func sentenceTimeRisk(value string, at []int, place sentenceTimePlace) bool {
	if sentenceTimeRedirection(value[place.start:at[3]]) {
		return true
	}
	wordStart := sentenceTimeWordStart(value, at)
	if !place.undecided && wordStart >= place.start+2 {
		if quotes := value[wordStart-2 : wordStart]; quotes == "''" || quotes == `""` {
			return true
		}
	}
	tokenStart := sentenceTimeTokenStart(value, place.start, wordStart)
	return strings.IndexByte(value[tokenStart:wordStart], '=') >= 0
}

// sentenceTimeWordStart returns the start of the word that stands in front of
// "time": the listed ordinary word, or the longer word that ends in "time".
func sentenceTimeWordStart(value string, at []int) int {
	group := value[at[2]:at[3]]
	if !strings.HasSuffix(group, " ") && !strings.HasSuffix(group, "	") {
		return sentenceTimeRuneWordStart(value, at[3])
	}
	end := at[3]
	for end > at[2] && (value[end-1] == ' ' || value[end-1] == '	') {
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

// sentenceTimeLetter reports whether c is an ASCII letter.
func sentenceTimeLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// sentenceTimeTokenStart returns the start of the shell word that contains the
// text before wordStart. Quotes are skipped so that a space inside one does
// not end the word, and a backslash also escapes a line break.
func sentenceTimeTokenStart(value string, lineStart, wordStart int) int {
	quote := byte(0)
	tokenStart := lineStart
	for i := lineStart; i < wordStart; i++ {
		c := value[i]
		if c == '\\' {
			i = sentenceTimeEscapedEnd(value, i, wordStart)
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if sentenceTimeSeparator(c) {
			tokenStart = i + 1
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
		}
	}
	return tokenStart
}

// sentenceTimeEscapedEnd returns the index of the last byte a backslash at i
// escapes, so that the caller moves past it; a CRLF break counts as one.
func sentenceTimeEscapedEnd(value string, i, limit int) int {
	i++
	if i < limit && value[i] == '\r' && i+1 < limit && value[i+1] == '\n' {
		return i + 1
	}
	return i
}

// sentenceTimeSeparator reports whether c ends a shell word.
func sentenceTimeSeparator(c byte) bool {
	return strings.IndexByte(" 	;|&<>()`\r\n", c) >= 0
}

// sentenceTimeRedirection reports whether an angle bracket stands in prefix,
// outside a plain HTML tag. A tag directly behind command syntax stays in.
func sentenceTimeRedirection(prefix string) bool {
	var kept strings.Builder
	last := 0
	for _, at := range sentenceTag.FindAllStringIndex(prefix, -1) {
		if sentenceTimeTagSyntax(prefix, at[0]) {
			continue
		}
		kept.WriteString(prefix[last:at[0]])
		last = at[1]
	}
	kept.WriteString(prefix[last:])
	return strings.ContainsAny(kept.String(), "<>")
}

// sentenceTimeTagSyntax reports whether the tag at tagStart follows command
// syntax on the logical line.
func sentenceTimeTagSyntax(prefix string, tagStart int) bool {
	for i := tagStart - 1; i >= 0; {
		c := prefix[i]
		if c == ' ' || c == '	' {
			i--
			continue
		}
		if c == '\r' || c == '\n' {
			if before := sentenceTimeEscapedBreak(prefix, i); before >= 0 {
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
	return pattern == nil || !pattern.MatchString("x; "+regexp.QuoteMeta(word)+" x")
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
