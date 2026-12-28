package app

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Verbs that begin SQL statements (issue #429), part of structured text
// confirmation. CRS 942360 matches Create, Select, Update and similar verbs
// behind a list marker, a number, a symbol or an empty line, so that "- Create
// an account" counted as SQL injection.
//
// The rule's weight on an argument is not counted when no verb in such a place
// can begin a statement. That is the case for "update the opening hours": the
// first word behind the verb would have to be the name of a table or column, and
// words such as "the" are not. Behind a number that follows words on the same
// line, the text behind the number counts only when it is a complete statement
// that a database would accept (statement_midline_shape.go). An attacker can
// still introduce such a name as an alias (delete a from members a), so the
// next word must not be a keyword. In a SELECT it could be an alias itself, so
// the word after it must not continue the statement either. All other forms
// that the rule matches keep their weight, and so does every other rule.

const (
	// statementRule is CRS's rule for concatenated SQL statements.
	statementRule = 942360
	// statementLineRule is the detection pack rule that repeats the statement
	// branch of 942360 with multiline anchors, so a statement on a later line
	// is still noticed since Coraza v3.9.0 anchors ^ to the whole value.
	statementLineRule = 600140
	// statementAfterWordsRule is the detection pack rule for the statement
	// branch behind a number that follows ordinary words on the same line
	// (issue #524).
	statementAfterWordsRule = 600150
	// statementLevelOneRule is the detection pack rule for GRANT, EXEC, MERGE,
	// BACKUP, USE and SHUTDOWN behind a number, which no rule reads at
	// paranoia level 1 (issue #524).
	statementLevelOneRule = 600151
	// statementMaxBytes bounds the values considered; longer ones always count.
	statementMaxBytes = 4 << 10
)

var (
	// statementNumber matches a number before a statement verb: a plain
	// number, a decimal or exponent, an ordinal suffix and a comma directly
	// behind it (issue #604).
	statementNumber = `[0-9]+(?:\.[0-9]+)?(?:[a-z]+[0-9]*)?[.,)]?`
	// statementNumberComment is a SQL comment that can stand in place of the
	// white space between a number and the verb behind it (issue #777). A
	// line comment counts only with the line break that ends it: without
	// one, the verb stands inside the comment and no statement follows the
	// number.
	statementNumberComment = `/[*][^*]*[*]+(?:[^/*][^*]*[*]+)*/|--[^\n]*\n|#[^\n]*\n`
	// statementComment is a SQL comment standing in place of white space
	// between a verb and its first word (issue #604).
	statementComment = `/[*][^*]*[*]+(?:[^/*][^*]*[*]+)*/|--[^\n]*\n?|#[^\n]*\n?`
	// statementVerb is the branch of rule 942360 and of detection pack rules
	// 600140 and 600150 for a verb behind the start of a line and signs, or
	// behind a number that follows words on the same line, where a comment
	// can stand in place of the white space behind the number (issue #777).
	// It also names the
	// level-1 verbs of rule 600151 so that a task is judged the same way. A
	// statement shape (midlineCompleteStatement); at the start of a value the
	// first group holds verbs that always count. The exception reads every line
	// 600140 matches; CRS 942360 itself reads the branch only at the start of
	// the value since Coraza v3.9.0.
	statementVerb = regexp.MustCompile(`(?ism)(?:^(?:json\.)?[^a-z_]+|[a-z][a-z0-9_]*[ 	,;:(\[-]+(?:json\.)?` + statementNumber + `(?:[\s\x0b]|` + statementNumberComment + `)+)(?:(alter|union(?:[\s\x0b]|` + statementComment + `)*(?:all|sele|distin)|(?:truncate|desc)(?:[\s\x0b]|` + statementComment + `)+[@0-9a-z_*])|((?:create|delete|drop|insert|load|rename|select|update|union|grant|merge|backup|use)(?:[\s\x0b]|` + statementComment + `)+[@0-9a-z_*]|exec(?:ute)?\b(?:[\s\x0b]|` + statementComment + `)*(?:['"@(]|[0-9a-z_])|shutdown\b))`)
	// statementOther covers the other parts of the rule, and encoded characters,
	// which the rule decodes before it looks at the text.
	statementOther = regexp.MustCompile(`(?is)%(?:[0-9a-f]{2}|u)|load_file|group_concat|regexp|(?:alter|create|truncate|update|rename|delete|desc|insert|select|load)[\s\x0b]+char|end[\s\x0b]*\)|["'0-9A-Z_-z][\s\x0b]+as\b[\s\x0b]*["'0-9A-Z_-z]+[\s\x0b]*\bfrom`)
	// taskWords is a verb with the two words behind it.
	taskWords = regexp.MustCompile(`^[A-Za-z]+[ \t\r\n]+([A-Za-z]+)[ \t\r\n]+([A-Za-z]+)`)
	// nextWord is the word at the beginning of a text.
	nextWord = regexp.MustCompile(`^[A-Za-z]+`)
)

// taskObjects lists the words that can stand between a verb and what it acts
// on. "and" is for a second verb, as in "create and edit".
var taskObjects = wordSet(`a an and another her his its my new old our the their these this those your`)

// taskReserved lists the keywords, in addition to searchReserved, that can stand
// behind a name in a statement or begin the next statement.
//
// Numbered steps whose object word is one of these keywords, such as "1.
// Select the second option", "1. Update the table of contents" or "1. Delete
// the row from the list", stay refused (issue #524): learning such words as
// task objects would also accept a form such as "1. Update table set admin=1"
// that can continue a statement.
var taskReserved = wordSet(`
	backup bulk checkpoint close containing contains dbcc deallocate declare deny
	disable enable force go goto is kill member multiset open openquery
	openrowset option output print qualify raiserror readtext receive reconfigure
	restore return save send shutdown starting throw truncate updatetext use
	waitfor writetext`)

// onlyTaskVerbs reports whether a value has verbs that the rule matches, and
// none of them can begin an SQL statement.
func onlyTaskVerbs(value string) bool {
	if len(value) > statementMaxBytes || !utf8.ValidString(value) {
		return false
	}
	value = strings.ReplaceAll(value, "+", " ") // as the rule does
	if statementOther.MatchString(value) {
		return false
	}
	verbs := statementVerb.FindAllStringSubmatchIndex(value, -1)
	for _, verb := range verbs {
		if midlinePlacement(value, verb[0]) {
			at, _ := statementVerbSpan(verb)
			if !midlineCompleteStatement(value[at:]) {
				continue // ordinary prose behind a word and a number
			}
			return false
		}
		at, _ := statementVerbSpan(verb)
		text := value[at:]
		if lineStartSignWord(text) {
			if completeStatement(text) {
				return false
			}
			continue
		}
		if verb[2] >= 0 {
			return false
		}
		if isLevelOneStatementText(text) {
			if completeStatement(text) {
				return false
			}
			continue
		}
		if !isTask(text) {
			return false
		}
	}
	return len(verbs) > 0
}

// lineStartSignWord reports whether the first word behind the verb at the
// start of text begins with a variable sign, which the line rules read as the
// first character behind a statement verb. Such a value is judged by whether
// the text behind the verb is a complete statement.
func lineStartSignWord(text string) bool {
	verb := nextWord.FindString(text)
	if verb == "" {
		return false
	}
	rest := strings.TrimLeft(text[len(verb):], " 	\r\n\x0b")
	return strings.HasPrefix(rest, "@")
}

// statementVerbSpan returns the bounds of the verb token in a statementVerb
// match, whether the first or the second verb group matched.
func statementVerbSpan(match []int) (int, int) {
	if match[4] >= 0 {
		return match[4], match[5]
	}
	return match[2], match[3]
}

// midlinePlacement reports whether a statementVerb match starts with words and
// a number on the same line rather than with signs at the start of a line. The
// line-start branch starts with a non-letter or with "json."; the mid-line
// branch starts with a letter.
func midlinePlacement(value string, at int) bool {
	if at < 0 || at >= len(value) {
		return false
	}
	b := value[at]
	if !asciiLetter(b) {
		return false
	}
	if at == 0 || value[at-1] == '\n' {
		return !strings.HasPrefix(strings.ToLower(value[at:]), "json.")
	}
	return true
}

// asciiLetter reports whether b is an ASCII letter in either case.
func asciiLetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// isTask reports whether a text that begins with a verb cannot be a statement.
func isTask(text string) bool {
	words := taskWords.FindStringSubmatch(text)
	if words == nil || !taskObjects[strings.ToLower(words[1])] {
		return false
	}
	second, rest := strings.ToLower(words[2]), text[len(words[0]):]
	if keepsStatement(second) || continuesWord(rest) {
		return false
	}
	blank := strings.TrimLeft(rest, " \t\r\n")
	if strings.HasPrefix(blank, ":") {
		return false // a label in front of the next statement
	}
	return !strings.EqualFold(text[:len("select")], "select") || endsSelect(blank)
}

// endsSelect reports whether the text behind a name and its alias cannot
// continue a SELECT: a sentence or the text ends, another item of a list begins,
// or a word follows that is no keyword.
func endsSelect(text string) bool {
	if text == "" || strings.ContainsRune(".!?", rune(text[0])) || strings.HasPrefix(text, "- ") || strings.HasPrefix(text, "* ") {
		return true
	}
	word := nextWord.FindString(text)
	if word == "" || continuesWord(text[len(word):]) {
		return false
	}
	word = strings.ToLower(word)
	return word == "and" || word == "or" || !keepsStatement(word) // no operator can follow an alias
}

// keepsStatement reports whether a word can continue a statement behind a name.
// NEW and OLD are reserved only as names, for the rows of a trigger.
func keepsStatement(word string) bool {
	return word != "new" && word != "old" && (searchReserved[word] || taskReserved[word])
}

// continuesWord reports whether a text begins with a character that belongs to
// the word in front of it.
func continuesWord(text string) bool {
	next, _ := utf8.DecodeRuneInString(text)
	return next == '_' || next == '$' || next == '#' || next == '@' || unicode.In(next, unicode.L, unicode.M, unicode.N)
}
