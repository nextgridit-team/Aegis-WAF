package app

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// File mentions (issue #371), part of prose confirmation. CRS 930120 looks for
// the names of well-known files anywhere in an argument. Many are bare names
// such as package.json or config.yml, so every text that mentions one was
// refused.
//
// A text that is used as a path does not open a file it mentions: the whole
// text would have to be the path. Names that stand as a word between other
// words are therefore replaced by a neutral word, and the rule's own list is
// searched again in the result. The rule's weight on an argument is not counted
// when nothing is found. Values without other words, absolute paths, parent
// directories, URLs and escapes still count, and so do names behind a program
// or a statement that reads files.

const (
	// fileNameRule is CRS's rule for access to well-known files.
	fileNameRule = 930120
	fileNameList = "@owasp_crs/lfi-os-files.data"
	// mentionMaxBytes bounds the values considered; longer ones always count.
	mentionMaxBytes = 16 << 10
	// partSigns begin a new part of a text. Behind <>{}$ nothing is replaced.
	partSigns = "\r\n;&|("
)

var (
	// mentionEscape finds what can hide a name or the end of a path.
	mentionEscape = regexp.MustCompile(`[\\\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|%[0-9A-Fa-f]{2}|%[uU]|\./`)
	// mentionPart is a stretch of text and the sign in front of it, which can
	// begin a command or an expression.
	mentionPart = regexp.MustCompile(`[\r\n;&|<>{}$(]?[^\r\n;&|<>{}$(]*`)
	mentionWord = regexp.MustCompile(`[^ \t]+`)
	// mentionName is a file name with an extension, with or without quotes, a
	// directory in front and punctuation behind.
	mentionName = regexp.MustCompile("^([\"'“„`]?)((?:[\\w.-]*\\w/)*)(\\.?\\w[\\w-]*(?:\\.[\\w-]+)*)((?:['’]s)?[\"'”“`]?[).,:!?]*)$")
	// mentionPlain is a word of ordinary language.
	mentionPlain = regexp.MustCompile(`^["'“„*]*\p{L}[\p{L}'’-]*["'”“).,:!?*]*$`)
	// quotedWord is a neutral word in backticks, as in Markdown.
	quotedWord = regexp.MustCompile("`(?:[\\w.-]+/)*" + sentenceWord + "(?:['’]s)?`")
	// mentionOption is an option of a command, such as -f or --config=x.
	mentionOption = regexp.MustCompile(`(?:^|[ \t])--?[A-Za-z]`)
	// mentionMark begins the item of a list.
	mentionMark = regexp.MustCompile(`^(?:[-*•–—]|#?\d{1,4}[.):]?)$`)
)

// fileReaders are programs that read or run a file, or start such a program,
// and statements that are followed by the name of a file. A text that begins
// with one can be a command. The list cannot name every program; it is needed
// only for a value that is a whole command by itself.
var fileReaders = markupSet(`attrib awk base64 bash bat bunzip bzip2 busybox bzcat call cat chmod chown cmd column command comm copy cp curl cut dash
	dd del deno df diff doas docker du echo ed egrep emacs env erase eval ex exec expand fc fgrep file find findstr fmt fold gawk gc get-content git grep
	gzip hd head hexdump include include_once import infile invoke-item ii java join jq kubectl less ln load look ls m4 mawk more move mv nano
	nawk nc ncat nice nl node nohup notepad od openssl outfile dumpfile paste perl php popen powershell pr print printf pwsh python
	python2 python3 readfile readlink ren rename replace rm require require_once rev robocopy rsync ruby sc scp sed sh shred shuf sort source
	split ssh start stat strings sudo sum system tac tail tar tee time timeout touch truncate type uniq unlink vi view vim watch wc wget xargs xcopy
	xxd zcat zip zsh`)

// sentenceStarts begin a sentence in a text, and are not the name of a program.
var sentenceStarts = markupSet(`a add an and attach because both but change check create delete download every first
	he here i in it it's its maybe my no now of on one or our please read remove restart save send set she some that the
	there these they this to update upload use we what when why with you your
	bitte das der die ich wir el la las le les los`)

// fileNameKey is the length of the beginning by which the names are found.
const fileNameKey = 3

// nameIndex holds the names of the rule's list by their first bytes, so that a
// long text is searched once and not once for each name.
type nameIndex map[string][]string

// in reports whether one of the names occurs in a text.
func (names nameIndex) in(text string) bool {
	for i := 0; i+fileNameKey <= len(text); i++ {
		for _, name := range names[text[i:i+fileNameKey]] {
			if strings.HasPrefix(text[i:], name) {
				return true
			}
		}
	}
	return false
}

// fileNames keeps the list parsed last. Policies nearly always share one rule
// set.
var fileNames struct {
	sync.Mutex
	source []byte
	names  nameIndex
}

// listedFileNames returns the entries of the rule's list in lower case, read as
// the engine reads them. An empty list confirms nothing, and so does one with
// a name too short for the index.
func listedFileNames(files signatureFS) nameIndex {
	source := files[fileNameList]
	fileNames.Lock()
	defer fileNames.Unlock()
	if fileNames.names != nil && bytes.Equal(fileNames.source, source) {
		return fileNames.names
	}
	names := nameIndex{}
	for line := range strings.Lines(string(source)) {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || line[0] == '#' {
			continue
		}
		if len(line) < fileNameKey {
			names = nameIndex{}
			break
		}
		names[line[:fileNameKey]] = append(names[line[:fileNameKey]], line)
	}
	fileNames.source, fileNames.names = source, names
	return names
}

// onlyMentionsFiles reports whether the listed names occur in the values only
// as words of a text.
func onlyMentionsFiles(names nameIndex, values []string) bool {
	total := 0
	for _, value := range values {
		total += len(value)
		if total > mentionMaxBytes || !utf8.ValidString(value) || mentionEscape.MatchString(value) {
			return false
		}
		if hasListedName(names, neutralMentions(value)) {
			return false
		}
	}
	return len(names) > 0 && len(values) > 0
}

// hasListedName reports whether the engine could find a listed name in a text:
// as it is, or with its path put into the shortest form. The engine also maps
// some characters to ASCII, so a word counts when it holds such a character
// and a sign that separates directories or an extension.
func hasListedName(names nameIndex, text string) bool {
	text = strings.ToLower(strings.ReplaceAll(text, "+", " "))
	for _, word := range strings.Fields(text) {
		word = strings.TrimRight(word, ".,:!?)")
		foreign := strings.IndexFunc(word, func(r rune) bool { return r >= utf8.RuneSelf })
		if foreign >= 0 && strings.ContainsFunc(word, isPathSign) {
			return true
		}
	}
	if names.in(text) {
		return true
	}
	if !strings.Contains(text, "/") {
		return false
	}
	parts := strings.Split(path.Clean(text), "/")
	for i := range parts {
		parts[i] = strings.TrimRight(parts[i], ". ")
	}
	return names.in(strings.Join(parts, "/"))
}

// isPathSign reports whether the low byte of a character, to which the engine
// can shorten it, is a full stop or a slash.
func isPathSign(r rune) bool {
	low := byte(r & 0xff)
	return low == '.' || low == '/' || low == '\\' || r == '\uff0e' || r == '\uff0f' || r == '\uff3c'
}

// neutralMentions replaces the file names that stand between the words of a
// text. Without an ordinary word beside them nothing is replaced.
func neutralMentions(value string) string {
	plain := 0
	for _, word := range mentionWord.FindAllString(strings.NewReplacer("\r", " ", "\n", " ").Replace(value), -1) {
		if mentionPlain.MatchString(word) && len(word) > 1 {
			plain++
		}
	}
	if plain == 0 {
		return value
	}
	begins := beginsValue
	return mentionPart.ReplaceAllStringFunc(value, func(part string) string {
		replaced, ok := neutralPart(part, begins)
		begins = beginsPart
		if !ok {
			return part
		}
		return replaced
	})
}

// neutralPart replaces the file names in one part of a text, unless the part
// can be a command. The function begins judges how a part without a sign in
// front starts.
func neutralPart(part string, begins func([]string) bool) (string, bool) {
	sign := part[:len(part)-len(strings.TrimLeft(part, partSigns))]
	words := mentionWord.FindAllString(part[len(sign):], -1)
	if sign != "" {
		begins = beginsPart
	}
	if len(words) == 0 || mentionOption.MatchString(part) || !begins(words) {
		return part, false
	}
	// A quoted name directly behind a bracket is the argument of a function.
	before := strings.Trim(sign, "\r\n")
	replaced := sign + mentionWord.ReplaceAllStringFunc(part[len(sign):], func(word string) string {
		name, last := mentionName.FindStringSubmatch(word), before
		before = word
		if !isFileName(name) || name[1] != "" && !quotable(last) {
			return word
		}
		return name[1] + name[2] + sentenceWord + name[4]
	})
	return replaced, !strings.Contains(quotedWord.ReplaceAllString(replaced, ""), "`")
}

// isFileName reports whether a match of mentionName has an extension.
func isFileName(name []string) bool { return name != nil && strings.Contains(name[3], ".") }

// quotable reports whether a quoted file name behind a word is part of a text.
// Programming languages and SQL read a file with a quoted name.
func quotable(before string) bool {
	word := bareWord(before)
	return before == "" || mentionMark.MatchString(before) || mentionPlain.MatchString(before) && !fileReaders[word] && word != "from"
}

// beginsPart reports whether the words behind a separator begin a text. A shell
// could run them, so they need a word that no program has as its name. At
// the mark of a list a shell would look for a program with the name of the mark.
func beginsPart(words []string) bool {
	if mentionMark.MatchString(words[0]) {
		return beginsValue(words)
	}
	if isFileName(mentionName.FindStringSubmatch(words[0])) {
		return namesOneFile(words)
	}
	return mentionPlain.MatchString(words[0]) && sentenceStarts[bareWord(words[0])]
}

// beginsValue reports whether the first words of a value begin a text and not a
// command. Most words that do not read a file are accepted.
func beginsValue(words []string) bool {
	if mentionMark.MatchString(words[0]) {
		if words = words[1:]; len(words) == 0 {
			return true
		}
	}
	if isFileName(mentionName.FindStringSubmatch(words[0])) {
		return namesOneFile(words)
	}
	word := bareWord(words[0])
	if !mentionPlain.MatchString(words[0]) || fileReaders[strings.ReplaceAll(word, "'", "")] {
		return false
	}
	// A word in lower case directly before a file has the form of a command.
	command := len(words) > 1 && strings.ToLower(words[0]) == words[0] && isFileName(mentionName.FindStringSubmatch(words[1]))
	return !command || sentenceStarts[word]
}

// namesOneFile reports whether no word behind the first can name a file. The
// first could be a program, such as python3.11, that reads another file.
func namesOneFile(words []string) bool {
	return !slices.ContainsFunc(words[1:], func(word string) bool { return strings.Contains(strings.TrimRight(word, "\"'”“`).,:!?"), ".") })
}

// bareWord returns a word in lower case without the signs around it.
func bareWord(word string) string { return strings.ToLower(strings.Trim(word, `"'“”„*).,:!?`)) }
