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

// neutralTime replaces "time" by the neutral word where the line reads as an
// ordinary sentence for rule 932235.
func neutralTime(pattern *regexp.Regexp, files signatureFS, value string) string {
	found := sentenceTime.FindAllStringSubmatchIndex(value, -1)
	if len(found) == 0 {
		return value
	}
	var out strings.Builder
	copied := 0
	var names map[string]struct{}
	namesLoaded := false
	for _, at := range found {
		lineStart := strings.LastIndexAny(value[:at[3]], "\r\n") + 1
		lineEnd := len(value)
		moreLines := false
		if next := strings.IndexAny(value[at[1]:], "\r\n"); next >= 0 {
			lineEnd = at[1] + next
			moreLines = true
		}
		if sentenceTimeRisk(value, at, lineStart) {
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

// sentenceTimeRisk reports whether command syntax stands before "time" on the
// line, so that the words before it need not be prose.
func sentenceTimeRisk(value string, at []int, lineStart int) bool {
	if sentenceTimeRedirection(value[lineStart:at[3]]) {
		return true
	}
	wordStart := sentenceTimeWordStart(value, at)
	if wordStart > lineStart && value[wordStart-1] == '(' {
		return true
	}
	if wordStart >= lineStart+2 {
		if quotes := value[wordStart-2 : wordStart]; quotes == "''" || quotes == `""` {
			return true
		}
	}
	tokenStart := sentenceTimeTokenStart(value, lineStart, wordStart)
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
// not end the word.
func sentenceTimeTokenStart(value string, lineStart, wordStart int) int {
	quote := byte(0)
	tokenStart := lineStart
	for i := lineStart; i < wordStart; i++ {
		c := value[i]
		if c == '\\' {
			i++
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ' ', '\t', ';', '|', '&', '<', '>', '(', ')', '`', '\r', '\n':
			tokenStart = i + 1
		}
	}
	return tokenStart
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
// syntax on the line.
func sentenceTimeTagSyntax(prefix string, tagStart int) bool {
	for i := tagStart - 1; i >= 0; i-- {
		if prefix[i] == ' ' || prefix[i] == '\t' {
			continue
		}
		return strings.IndexByte(sentenceTimeTagLeaders, prefix[i]) >= 0
	}
	return false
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
