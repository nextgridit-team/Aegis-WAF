package app

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Short verb list items (issue #490), part of structured text confirmation.
// Release notes, changelogs and task lists begin short items with an ordinary
// verb and its object: "* Update translations", "* Create account", "* Load
// more items". CRS 942360 reads a verb behind a list marker as the start of an
// SQL statement. Longer task items are confirmed by statement_verbs.go (issue
// #429); this file confirms the shorter ones.
//
// An item counts only when the verb stands directly behind a list marker at
// the start of its line and cannot begin an SQL statement in any dialect:
//
//   - Create, Drop and Load are followed by a word that is no object keyword
//     of those statements (CREATE TABLE, DROP INDEX, LOAD DATA). SQL needs
//     that keyword directly behind the verb.
//   - Rename, Update and Insert are followed by a word, and the rest of the
//     line holds no SQL word that could continue the statement (TO for a
//     rename, SET for an update, VALUES, SELECT or INTO for an insert). Every
//     following line must begin with a list marker, which no SQL continuation
//     can cross, so an item beside the first one cannot complete it.
//
// Only ASCII letters, digits, ordinary punctuation and ASCII list markers are
// accepted; a value with a quote, semicolon, comment or control character
// never qualifies. The value is bounded like a task text. Any other form that
// the rule matches keeps its weight, and so does every other rule.

const (
	// listItemTailCount bounds the lines a value may hold.
	listItemTailCount = 200
	// listItemMarker is a list marker at the start of a line: a bullet or a
	// number with a dot or a parenthesis, with an optional checkbox behind it.
	listItemMarker = `[ \t]*(?:[-*+]|\d{1,3}[.)])(?:[ \t]+\[[ xX]\])?[ \t]+`
)

var (
	// listItemPrefix is a line that holds nothing but a list marker in front
	// of the verb.
	listItemPrefix = regexp.MustCompile(`^` + listItemMarker + `$`)
	// listItemTail is a following line that begins with a list marker.
	listItemTail = regexp.MustCompile(`^` + listItemMarker)
	// listItemHead is the verb and the word directly behind it.
	listItemHead = regexp.MustCompile(`^([A-Za-z]+)[ \t\r\n]+([A-Za-z]+)`)
	// listItemWord finds the words of a line.
	listItemWord = regexp.MustCompile(`[A-Za-z]+`)
	// listItemUnsafe finds signs no item may hold: a quote, a semicolon and
	// the start or end of a SQL comment.
	listItemUnsafe = regexp.MustCompile("[\"'`;]|--|/\\*|\\*/")
)

// statementCreateWords lists the object keywords that can stand directly
// behind CREATE or DROP in an SQL statement of any dialect.
var statementCreateWords = wordSet(`
	access aggregate algorithm assertion asymmetric authorization cast cluster
	collation column concurrent constraint contract conversion credential database
	default definer directory domain editionable editioning event extension
	external force foreign fulltext function global index java language library
	link local login materialized method noforce operator or owned partition
	policy procedural profile public publication queue replace resource restore
	role routine rule schema security sequence server service sharing spatial
	statistics subscription synonym table tablespace temp temporary transform
	trigger trusted type unique user view workload`)

// statementLoadWords lists the words that can follow LOAD in MySQL.
var statementLoadWords = wordSet(`
	concurrent data delayed file from high_priority ignore index local
	low_priority table xml`)

// statementRestWords lists the SQL words that can continue a statement behind
// the object of Update, Insert or Rename.
var statementRestWords = mergeWordSets(searchReserved, taskReserved, functionReserved, wordSet(`
	cast concurrent data delayed definer high_priority infile local
	low_priority materialized publication routine subscription xml`))

// onlyVerbItems reports whether every verb that 942360 reads as the start of
// an SQL statement is a task text (#429) or a short list item (issue #490).
func onlyVerbItems(value string) bool {
	return onlyTaskVerbs(value) || onlyListItemVerbs(value)
}

// onlyListItemVerbs reports whether a value has verbs that 942360 reads as
// statements and none of them begins one; each is either a task text or a
// short list item.
func onlyListItemVerbs(value string) bool {
	if !listItemBounded(value) {
		return false
	}
	raw := value
	value = strings.ReplaceAll(value, "+", " ") // as the rule does
	if statementOther.MatchString(value) {
		return false
	}
	verbs := statementVerb.FindAllStringSubmatchIndex(value, -1)
	for _, verb := range verbs {
		if verb[2] >= 0 || (!isTask(value[verb[4]:]) && !listItemVerb(raw, value, verb[4])) {
			return false
		}
	}
	return len(verbs) > 0
}

// listItemBounded reports whether a value is an item text at all: printable
// ASCII, valid UTF-8, at most statementMaxBytes, and no quote, semicolon,
// comment or control character.
func listItemBounded(value string) bool {
	return len(value) <= statementMaxBytes && utf8.ValidString(value) && listItemASCII(value) && !listItemUnsafe.MatchString(value)
}

// listItemASCII reports whether a value holds printable ASCII and blanks only.
func listItemASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b >= 0x7f || b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return false
		}
	}
	return true
}

// listItemVerb reports whether the verb at offset at, which stands behind a
// list marker on its line, cannot begin an SQL statement. raw is the value
// before "+" was replaced by a space, so that a "+" marker can be read.
func listItemVerb(raw, value string, at int) bool {
	start := strings.LastIndexByte(value[:at], '\n') + 1
	if !listItemPrefix.MatchString(raw[start:at]) {
		return false
	}
	text := value[at:]
	head := listItemHead.FindStringSubmatchIndex(text)
	if head == nil {
		return false
	}
	verb, object := strings.ToLower(text[head[2]:head[3]]), strings.ToLower(text[head[4]:head[5]])
	rest := text[head[1]:]
	switch verb {
	case "create", "drop":
		return !statementCreateWords[object]
	case "load":
		return !statementLoadWords[object]
	case "rename", "update", "insert":
		return listItemRestOK(rest)
	default:
		return false
	}
}

// listItemRestOK reports whether the text behind the object of an Update,
// Insert or Rename item cannot continue the statement: no SQL word on the
// same line, and only list items on the lines behind it.
func listItemRestOK(rest string) bool {
	line := rest
	if at := strings.IndexAny(rest, "\r\n"); at >= 0 {
		line, rest = rest[:at], rest[at:]
	} else {
		rest = ""
	}
	return !hasStatementWord(line) && listItemTailsOK(rest)
}

// listItemTailsOK reports whether every line behind the first begins with a
// list marker, or is blank.
func listItemTailsOK(rest string) bool {
	lines := strings.Split(rest, "\n")
	if len(lines) > listItemTailCount {
		return false
	}
	for _, tail := range lines {
		tail = strings.TrimRight(tail, "\r")
		if strings.TrimSpace(tail) != "" && !listItemTail.MatchString(tail) {
			return false
		}
	}
	return true
}

// hasStatementWord reports whether a text holds a word that SQL can use to
// continue a statement.
func hasStatementWord(text string) bool {
	for _, word := range listItemWord.FindAllString(text, -1) {
		if statementRestWords[strings.ToLower(word)] {
			return true
		}
	}
	return false
}

// mergeWordSets joins word sets into a lookup set of their words.
func mergeWordSets(sets ...map[string]bool) map[string]bool {
	merged := map[string]bool{}
	for _, set := range sets {
		for word := range set {
			merged[word] = true
		}
	}
	return merged
}
