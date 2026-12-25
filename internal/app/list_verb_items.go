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
// marker at the start of its line and one of the confirmed verbs, Create,
// Drop, Load, Update or Insert. That rests on one property of the supported
// databases, which needs no complete word list:
//
//   - A bullet ("-", "*" or "+") is an operator and needs an operand. A
//     numbered marker is never confirmed, here or on a following line: "1)"
//     closes a bracket and "1." is a number, so SQL Server lets a second
//     statement follow either without a semicolon.
//   - Create, Drop, Load, Update and Insert are reserved words in SQL Server
//     (T-SQL reserved keywords), so none of them can be the operand behind a
//     bullet: the batch does not parse and nothing of it runs.
//   - The other supported databases (MySQL 8.4 and MariaDB, PostgreSQL 17,
//     Oracle Database 23ai, SQLite) need a semicolon between two statements,
//     and a value with a semicolon never qualifies.
//   - Rename is not a reserved word in SQL Server and can be read as a column
//     name, so it is not a confirmed verb; an item that begins with it keeps
//     the weight of the rule, which is a known limit.
//
// The value as a whole, a bullet item inside it included, is therefore not
// valid SQL in any supported database. The shared decision of
// statementWaivable (statement_waiver.go) asks onlyVerbItems for every
// exception that can leave out the weight of a statement behind a number or a
// list marker, so this check and the task check of statement_verbs.go answer
// with one decision.
//
// The checks below are a second line of defence. They are not complete and do
// not have to be:
//
//   - The verb and the word behind it stand on the same line; a line that
//     ends after the verb is refused, so the object can never be the first
//     word of the next line.
//   - Create, Drop and Load are followed by a word that is no object keyword
//     of those statements in the grammar of any supported database (CREATE
//     TABLE, DROP CERTIFICATE, LOAD DATA). SQL needs that keyword directly
//     behind the verb.
//   - Update and Insert are followed by a word, and the rest of the line
//     holds no SQL word that could continue the statement (SET for an update,
//     VALUES, SELECT or INTO for an insert).
//   - No word behind the verb, neither the object nor a word further on the
//     same line, is one of the statement words the lists name (EXEC,
//     SHUTDOWN, CREATE TABLE). A word that begins a statement only together
//     with one of its keywords is refused only when that keyword follows, so
//     "Create backup copy" and "Create release notes" stay items.
//   - Every following line must begin with a bullet marker, so no statement
//     can follow the item on a line of its own. Lines before the item are not
//     judged here: rule 942360 does not read a verb at the very start of a
//     value, and a statement behind a marker or a number there is refused by
//     the same shared decision.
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
// BITMAP, RECURSIVE, SHARDED, DUPLICATED, BLOCKCHAIN and IMMUTABLE. It is taken
// from the CREATE and DROP statements of the grammars of the supported
// databases: MySQL 8.4 and MariaDB (SQL Statements, Data Definition; MariaDB
// also CREATE CATALOG), PostgreSQL 17 (SQL Commands), Microsoft SQL Server
// (T-SQL CREATE and DROP), Oracle Database 23ai (SQL Language Reference,
// including CREATE ANALYTIC VIEW, CREATE ATTRIBUTE DIMENSION, CREATE DATA
// GRANT, CREATE END USER, CREATE HIERARCHY, CREATE JSON RELATIONAL DUALITY
// VIEW, CREATE LOCKDOWN PROFILE, CREATE LOGICAL PARTITION TRACKING, CREATE
// MACRO, CREATE MLE ENV, CREATE PFILE, CREATE PMEM FILESTORE, CREATE PRIVATE
// TEMPORARY TABLE, CREATE GUARANTEED RESTORE POINT, CREATE TRUE CACHE, CREATE
// VECTOR INDEX, CREATE HYBRID VECTOR INDEX, CREATE BLOCKCHAIN TABLE, CREATE
// IMMUTABLE TABLE, CREATE SHARDED TABLE and CREATE DUPLICATED TABLE) and SQLite
// (CREATE and DROP syntax). "tables" is kept as the plural of TABLE.
var statementCreateWords = wordSet(`
	access aggregate algorithm analytic application asymmetric assertion assembly
	attribute audit authorization availability bigfile binding bitmap blockchain
	broker catalog cast certificate cluster clustered collation column columnstore
	concurrent constraint context contract controlfile conversion credential
	cryptographic data database default definer dimension directive diskgroup
	directory domain duplicated edition editionable editioning end endpoint event
	extension external flashback force foreign fulltext function global group
	guaranteed hierarchy hybrid iceberg immutable index indextype inmemory java
	json language library link local lockdown logfile logical login macro master
	materialized message method mle multivalue noforce nonclustered noneditionable
	operator or outline owned package partition pfile pluggable pmem policy
	primary private procedural procedure profile property public publication queue
	recursive reference remote replace resource restore role rollback route
	routine rule schema search security selective sensitivity sequence server
	service sharded sharing signature smallfile spatial spfile statistics
	stoplist subscription symmetric synonym table tables tablespace temp temporary
	text transform trigger true trusted type undo unique unlogged user vector view
	virtual workload xml`)

// statementLoadWords lists the word that can stand directly behind LOAD in the
// grammars of MySQL 8.4 and MariaDB (LOAD DATA, LOAD XML, LOAD INDEX, LOAD
// TABLE).
var statementLoadWords = wordSet(`
	cache concurrent data delayed file from high_priority ignore index infile
	into local low_priority master replace table xml`)

// statementRestWords lists SQL words that can continue a statement behind the
// object of Update or Insert: the reserved words of the checks in
// structured_text.go, statement_verbs.go and function_words.go, and keywords
// that the grammars of the supported databases add there. It is a second line
// of defence, not a complete list.
var statementRestWords = mergeWordSets(searchReserved, taskReserved, functionReserved, wordSet(`
	cast column concurrent data delayed definer high_priority infile local
	low_priority materialized publication routine subscription user xml`))

// statementStartWords lists words that can begin a statement of a supported
// database with a name, expression or similar behind them, taken from the
// grammars of MySQL 8.4 and MariaDB (SQL Statements), PostgreSQL 17 (SQL
// Commands), Microsoft SQL Server (T-SQL), Oracle Database 23ai (SQL
// statements) and SQLite. It is a second line of defence, not a complete
// list. A word that begins a statement only together with one of its keywords
// is not here but in statementFollowWords.
var statementStartWords = wordSet(`
	abort administer alter analyze associate audit begin bulk call checkpoint
	close cluster commit dbcc deallocate declare delete deny desc describe
	disable discard disassociate do enable end exec execute explain flush goto
	grant handler insert kill listen merge move noaudit notify open pragma
	prepare print purge raiserror readtext receive reconfigure reindex rename
	replace reset restart return revert revoke rollback savepoint select send set
	setuser shutdown table throw truncate updatetext update use vacuum values
	waitfor with writetext`)

// statementFollowWords lists, for a word that begins a statement only together
// with one of its keywords, the keywords that can follow it: CREATE TABLE,
// DROP TABLE, LOAD DATA, BACKUP DATABASE, RELEASE SAVEPOINT and their like. A
// word whose keyword does not stand behind it begins no statement there, so an
// ordinary item such as "Create backup copy" or "Create release notes" stays an
// item. The keyword sets are those of the CREATE and DROP statements above and
// of the same grammars.
var statementFollowWords = map[string]map[string]bool{
	"attach":    wordSet(`database`),
	"backup":    wordSet(`certificate database lock log master service stage`),
	"change":    wordSet(`master replication`),
	"check":     wordSet(`table tables`),
	"checksum":  wordSet(`table tables`),
	"clone":     wordSet(`instance local`),
	"comment":   wordSet(`on`),
	"create":    statementCreateWords,
	"detach":    wordSet(`database`),
	"drop":      statementCreateWords,
	"flashback": wordSet(`database table transaction`),
	"import":    wordSet(`foreign table`),
	"install":   wordSet(`component plugin`),
	"load":      statementLoadWords,
	"lock":      wordSet(`instance table tables`),
	"optimize":  wordSet(`partition table tables`),
	"purge":     wordSet(`binary dba_recyclebin index logs master recyclebin table tables`),
	"reassign":  wordSet(`owned`),
	"refresh":   wordSet(`materialized`),
	"release":   wordSet(`savepoint`),
	"repair":    wordSet(`table tables view`),
	"restore":   wordSet(`certificate database file filelistonly headeronly labelonly log master service verifyonly`),
	"save":      wordSet(`tran transaction`),
	"security":  wordSet(`label`),
	"start":     wordSet(`group replica slave transaction`),
	"stop":      wordSet(`group replica slave`),
	"uninstall": wordSet(`component plugin`),
	"unlock":    wordSet(`instance table tables`),
}

// copyEndWords are the words that complete a COPY statement behind its table:
// COPY table FROM or TO in PostgreSQL.
var copyEndWords = wordSet(`from to`)

// onlyVerbItems reports whether every verb that 942360 reads as the start of
// an SQL statement is a task text (#429) or a short list item (issue #490),
// and none of them can begin a statement. It is the one decision asked by
// statementWaivable for statements behind a number or a list marker:
// statement_waiver.go consults it for every exception that can leave out the
// weight of such a value, and the structured-text waiver of 942360 admits a
// value on the same condition. A verb counts as a task when it isTask, and as
// a short list item when the value is bounded like an item and listItemVerb
// accepts it behind its bullet marker.
func onlyVerbItems(value string) bool {
	if len(value) > statementMaxBytes || !utf8.ValidString(value) {
		return false
	}
	raw := value
	value = strings.ReplaceAll(value, "+", " ") // as the rule does
	if statementOther.MatchString(value) {
		return false
	}
	verbs := statementVerb.FindAllStringSubmatchIndex(value, -1)
	items := listItemBounded(raw)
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
		if isTask(text) {
			continue
		}
		if !items || !listItemVerb(raw, value, at) {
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
// bullet marker on its line, cannot begin an SQL statement. raw is the value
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
	behind, tails := listItemLine(text[head[1]:])
	return !hasStatementStart(object+" "+behind) && listItemTailsOK(tails) && listItemVerbFamily(verb, object, behind)
}

// listItemVerbFamily reports whether the verb is a confirmed one (Create,
// Drop, Load, Update or Insert) and the object behind it is no statement of
// the verb's own family, given the rest of the first line behind the object.
// Create and Drop take an object keyword (CREATE TABLE), Load takes its own
// (LOAD DATA), and behind Update and Insert no SQL word on the line can
// continue the statement (SET, VALUES, SELECT, INTO). Rename is not a
// confirmed verb: it is no reserved word in SQL Server and can be read as a
// column name. hasStatementStart already refuses a statement behind the verb.
func listItemVerbFamily(verb, object, behind string) bool {
	switch verb {
	case "create", "drop":
		return !statementCreateWords[object]
	case "load":
		return !statementLoadWords[object]
	case "update", "insert":
		return !hasStatementWord(behind)
	default:
		return false
	}
}

// hasStatementStart reports whether a text holds a word that can begin a
// statement: a word of statementStartWords, a word of statementFollowWords
// with its keyword directly behind it, or COPY with its table and FROM or TO.
// The word lists behind it are a second line of defence and are not complete.
func hasStatementStart(text string) bool {
	words := listItemWord.FindAllString(text, -1)
	for i := range words {
		words[i] = strings.ToLower(words[i])
	}
	for i, word := range words {
		if statementStartWords[word] {
			return true
		}
		next := ""
		if i+1 < len(words) {
			next = words[i+1]
		}
		if follow := statementFollowWords[word]; follow != nil && follow[next] {
			return true
		}
		if word == "copy" && i+2 < len(words) && copyEndWords[words[i+2]] {
			return true
		}
	}
	return false
}

// listItemLine splits the rest of the item at the real end of its line.
func listItemLine(rest string) (string, string) {
	if at := strings.IndexAny(rest, "\r\n"); at >= 0 {
		return rest[:at], rest[at:]
	}
	return rest, ""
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
