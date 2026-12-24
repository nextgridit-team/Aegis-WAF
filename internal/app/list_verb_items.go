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
// An item counts only when the verb stands directly behind a bullet list
// marker at the start of its line and cannot begin an SQL statement in any
// dialect:
//
//   - Bullets only: "-", "*" or "+". A numbered marker is never confirmed,
//     here or on a following line: "1)" closes a bracket and "1." is a
//     number, so SQL Server lets a second statement follow either without a
//     semicolon, while a bullet is an operator that needs an operand, so no
//     statement can start behind it.
//   - The verb and the word behind it stand on the same line; a line that
//     ends after the verb is refused, so the object can never be the first
//     word of the next line.
//   - Create, Drop and Load are followed by a word that is no object keyword
//     of those statements in the grammar of any supported database (CREATE
//     TABLE, DROP CERTIFICATE, LOAD DATA). SQL needs that keyword directly
//     behind the verb.
//   - Rename, Update and Insert are followed by a word, and the rest of the
//     line holds no SQL word that could continue the statement (TO for a
//     rename, SET for an update, VALUES, SELECT or INTO for an insert). Every
//     following line must begin with a bullet marker, which no SQL
//     continuation can cross, so an item beside the first one cannot complete
//     it. The same line rule holds behind Create, Drop and Load.
//
// Only ASCII letters, digits, ordinary punctuation and ASCII bullet markers
// are accepted; a value with a quote, semicolon, comment or control character
// never qualifies. The value is bounded like a task text. Any other form that
// the rule matches keeps its weight, and so does every other rule.

const (
	// listItemTailCount bounds the lines a value may hold.
	listItemTailCount = 200
	// listItemMarker is a bullet list marker at the start of a line: "-", "*"
	// or "+", with an optional checkbox behind it. A numbered marker is never
	// one; see the comment above.
	listItemMarker = `[ 	]*(?:[-*+])(?:[ 	]+\[[ xX]\])?[ 	]+`
)

var (
	// listItemPrefix is a line that holds nothing but a list marker in front
	// of the verb.
	listItemPrefix = regexp.MustCompile(`^` + listItemMarker + `$`)
	// listItemTail is a following line that begins with a list marker.
	listItemTail = regexp.MustCompile(`^` + listItemMarker)
	// listItemHead is the verb and the word directly behind it on the same
	// line. A line break between the two would let the first word of the next
	// line fill the object slot and escape the following-line rule.
	listItemHead = regexp.MustCompile(`^([A-Za-z]+)[ 	]+([A-Za-z]+)`)
	// listItemWord finds the words of a line.
	listItemWord = regexp.MustCompile(`[A-Za-z]+`)
	// listItemUnsafe finds signs no item may hold: a quote, a semicolon and
	// the start or end of a SQL comment.
	listItemUnsafe = regexp.MustCompile("[\"'`;]|--|/\\*|\\*/")
)

// statementCreateWords lists the word that can stand directly behind CREATE or
// DROP: every object keyword and every modifier that can stand in front of
// one, such as TEMPORARY, UNLOGGED, VIRTUAL, UNIQUE, CLUSTERED, NONCLUSTERED,
// BITMAP and RECURSIVE. It is taken from the CREATE and DROP statements of the
// grammars of the supported databases: MySQL 8.4 and MariaDB (SQL Statements,
// Data Definition; MariaDB also CREATE CATALOG), PostgreSQL 17 (SQL Commands),
// Microsoft SQL Server (T-SQL CREATE and DROP), Oracle Database 23ai (SQL
// Language Reference, including CREATE ANALYTIC VIEW, CREATE ATTRIBUTE
// DIMENSION, CREATE DATA GRANT, CREATE END USER, CREATE HIERARCHY, CREATE JSON
// RELATIONAL DUALITY VIEW, CREATE LOCKDOWN PROFILE, CREATE LOGICAL PARTITION
// TRACKING, CREATE MACRO, CREATE MLE ENV, CREATE PFILE, CREATE PMEM FILESTORE,
// CREATE PRIVATE TEMPORARY TABLE, CREATE GUARANTEED RESTORE POINT, CREATE TRUE
// CACHE, CREATE VECTOR INDEX and CREATE HYBRID VECTOR INDEX) and SQLite (CREATE
// and DROP syntax). "tables" is kept as the plural of TABLE.
var statementCreateWords = wordSet(`
	access aggregate algorithm analytic application asymmetric assertion assembly
	attribute audit authorization availability bigfile binding bitmap broker
	catalog cast certificate cluster clustered collation column columnstore
	concurrent constraint context contract controlfile conversion credential
	cryptographic data database default definer dimension directive diskgroup
	directory domain edition editionable editioning end endpoint event extension
	external flashback force foreign fulltext function global group guaranteed
	hierarchy hybrid iceberg index indextype inmemory java json language library
	link local lockdown logfile logical login macro master materialized message
	method mle multivalue noforce nonclustered noneditionable operator or outline
	owned package partition pfile pluggable pmem policy primary private
	procedural procedure profile property public publication queue recursive
	reference remote replace resource restore role rollback route routine rule
	schema search security selective sensitivity sequence server service sharing
	signature smallfile spatial spfile statistics stoplist subscription symmetric
	synonym table tables tablespace temp temporary text transform trigger true
	trusted type undo unique unlogged user vector view virtual workload xml`)

// statementLoadWords lists the word that can stand directly behind LOAD in the
// grammars of MySQL 8.4 and MariaDB (LOAD DATA, LOAD XML, LOAD INDEX, LOAD
// TABLE).
var statementLoadWords = wordSet(`
	cache concurrent data delayed file from high_priority ignore index infile
	into local low_priority master replace table xml`)

// statementRestWords lists the SQL words that can continue a statement behind
// the object of Update, Insert or Rename: the reserved words of the checks in
// structured_text.go, statement_verbs.go and function_words.go, and the
// keywords that the grammars of the supported databases add there (COLUMN and
// USER for RENAME COLUMN and RENAME USER in MySQL, MariaDB, PostgreSQL and
// SQL Server).
var statementRestWords = mergeWordSets(searchReserved, taskReserved, functionReserved, wordSet(`
	cast column concurrent data delayed definer high_priority infile local
	low_priority materialized publication routine subscription user xml`))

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
		return !statementCreateWords[object] && listItemTailsOK(listItemNextLines(rest))
	case "load":
		return !statementLoadWords[object] && listItemTailsOK(listItemNextLines(rest))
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
	line, rest := listItemLine(rest)
	return !hasStatementWord(line) && listItemTailsOK(rest)
}

// listItemLine splits the rest of the item at the real end of its line.
func listItemLine(rest string) (string, string) {
	if at := strings.IndexAny(rest, "\r\n"); at >= 0 {
		return rest[:at], rest[at:]
	}
	return rest, ""
}

// listItemNextLines returns the lines behind the first line with their line
// endings kept.
func listItemNextLines(rest string) string {
	_, next := listItemLine(rest)
	return next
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
