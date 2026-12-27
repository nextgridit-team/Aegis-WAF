package app

import (
	"strings"
)

// Complete statements behind a number (issue #524).
//
// A word, a number and a verb are ordinary English: "Step 2 create account",
// "Room 3 drop table by the door", "Reactor 4 shutdown". The text behind the
// number therefore counts as a statement only when it is a complete statement
// that a database would accept, and nothing but a further clause of that
// statement, a semicolon, a comment or the end of the value follows. A verb
// with an object word alone, as in "create table members", is not complete.
//
// The parser is deliberately small and conservative: where it cannot tell an
// ordinary phrase from a statement, the text stays accepted and the weight
// does not count. Object words that are also ordinary words follow the same
// rule.

// stmtToken is one word, number, quoted string or punctuation mark. gap
// reports whether whitespace or a comment separated it from the token before.
type stmtToken struct {
	text, lower string
	kind        stmtTokenKind
	gap         bool
}

type stmtTokenKind uint8

const (
	stmtWord stmtTokenKind = iota
	stmtNumber
	stmtString
	stmtPunct
)

var (
	// midlineObjectTypes are the object words CREATE, DROP, ALTER and TRUNCATE
	// take before a name.
	midlineObjectTypes = wordSet(`table database view index user role procedure function trigger schema`)

	// createClauses are clause words that can stand behind the name of the
	// objects other than TABLE and DATABASE.
	createClauses = wordSet(`as on identified with returns return language begin is using authorization algorithm definer security immutable cluster force depends`)
	// createTableClauses continue a CREATE TABLE behind its column list.
	createTableClauses = wordSet(`as like engine default charset character collate comment partition inherits with without tablespace auto_increment row_format check union`)
	// alterActions can follow ALTER object name.
	alterActions = wordSet(`add drop modify rename set owner alter enable disable validate compile refresh comment attach detach switch no rebuild reorganize partition remove change convert algorithm lock force order cluster inherit`)
	// dropClauses can follow a DROP name.
	dropClauses = wordSet(`cascade restrict`)
	// deleteClauses can follow a DELETE FROM name.
	deleteClauses = wordSet(`where order limit using returning`)
	// updateClauses can follow an UPDATE assignment.
	updateClauses = wordSet(`where order limit from returning set`)
	// selectClauses can follow a SELECT source or expression list.
	selectClauses = wordSet(`where order group having limit offset union intersect except join inner outer left right full cross on using into for with fetch returning window natural straight_join as set`)
	// systemDatabases are the databases USE is read for at the start of a value.
	systemDatabases = wordSet(`master msdb model tempdb mysql information_schema performance_schema sys`)
	// midlineGrantPrivileges lists the privilege words GRANT can start with.
	midlineGrantPrivileges = wordSet(`all alter any authenticate backup checkpoint connect control create delete drop event exec execute function impersonate index insert lock privilege privileges process receive references reload replication role routine schema select server showplan shutdown table take trigger update usage user view`)
	// levelOneVerbs are the statement verbs rule 600151 covers behind a number.
	levelOneVerbs = wordSet(`grant exec execute merge backup use shutdown`)
	// createTableTypes are the column types a CREATE TABLE column definition
	// names behind its column name.
	createTableTypes = wordSet(`int integer tinyint smallint mediumint bigint serial bigserial smallserial decimal numeric dec fixed float double real bit bool boolean char nchar varchar nvarchar varchar2 text tinytext mediumtext longtext ntext clob nclob binary varbinary blob tinyblob mediumblob longblob bytea image date time datetime datetime2 smalldatetime timestamp timestamptz year interval json jsonb xml uuid uniqueidentifier money smallmoney enum set geometry geography point polygon linestring array hstore inet cidr macaddr rowid number raw long character national`)
	// tableConstraintWords begin a table constraint inside a CREATE TABLE
	// column list.
	tableConstraintWords = wordSet(`primary foreign unique check constraint index key fulltext spatial exclude like period`)
	// accountOptionWords are the options a CREATE USER or CREATE LOGIN accepts
	// behind WITH, FROM or WITHOUT.
	accountOptionWords = wordSet(`password login external provider schema language sid type certificate asymmetric group default_schema default_language default_database allow_encrypted_value_modifications`)
	// triggerEvents are the events a CREATE TRIGGER clause names.
	triggerEvents = wordSet(`insert update delete truncate merge select`)
	// comparisonWords are the keywords that compare an operand in a WHERE or ON
	// clause.
	comparisonWords = wordSet(`in like is between exists regexp rlike similar`)
)

var statementParsers = map[string]func([]stmtToken) bool{
	"create":   createComplete,
	"alter":    alterComplete,
	"drop":     dropComplete,
	"truncate": truncateComplete,
	"delete":   deleteComplete,
	"insert":   insertComplete,
	"update":   updateComplete,
	"select":   selectStatementComplete,
	"union":    unionComplete,
	"grant":    grantComplete,
	"exec":     execComplete,
	"execute":  execComplete,
	"merge":    mergeComplete,
	"backup":   backupComplete,
	"load":     loadComplete,
	"rename":   renameComplete,
	"use":      useComplete,
	"waitfor":  waitforComplete,
	"begin":    beginComplete,
	"commit":   commitComplete,
	"lock":     lockComplete,
	"restore":  restoreComplete,
	"revoke":   revokeComplete,
	"set":      setComplete,
}

// completeStatement reports whether the text that starts with a statement verb
// is a complete SQL statement.
func completeStatement(text string) bool {
	tokens, ok := tokenizeStatement(text)
	if !ok || len(tokens) == 0 || tokens[0].kind != stmtWord {
		return false
	}
	word := tokens[0].lower
	if word == "shutdown" {
		return shutdownComplete(text, tokens)
	}
	parse := statementParsers[word]
	return parse != nil && parse(tokens)
}

// midlineCompleteStatement reports whether a verb behind words and a number on
// the same line begins a complete statement. USE, SHUTDOWN and DESC are not
// read mid-line: they only count at the start of a value.
func midlineCompleteStatement(text string) bool {
	word := strings.ToLower(nextWord.FindString(text))
	if word == "use" || word == "shutdown" || word == "desc" {
		return false
	}
	return completeStatement(text)
}

// tokenizeStatement splits text into words, numbers, quoted strings and single
// punctuation marks, dropping whitespace and SQL comments.
func tokenizeStatement(text string) ([]stmtToken, bool) {
	var tokens []stmtToken
	gap := false
	for i := 0; i < len(text); {
		if isStatementSpace(text[i]) {
			gap = true
			i++
			continue
		}
		if end, ok := skipStatementComment(text, i); ok {
			if end > len(text) {
				return nil, false
			}
			gap = true
			i = end
			continue
		}
		token, end, ok := nextStatementToken(text, i)
		if !ok {
			return nil, false
		}
		token.gap = gap
		gap = false
		tokens = append(tokens, token)
		i = end
	}
	return tokens, true
}

func isStatementSpace(b byte) bool {
	return b == ' ' || b == '	' || b == '\n' || b == '\r' || b == '\x0b' || b == '\f'
}

func skipStatementComment(text string, i int) (int, bool) {
	switch text[i] {
	case '#':
		return skipToLineEnd(text, i), true
	case '-':
		if i+1 < len(text) && text[i+1] == '-' {
			return skipToLineEnd(text, i), true
		}
	case '/':
		if i+1 < len(text) && text[i+1] == '*' {
			return skipBlockComment(text, i), true
		}
	}
	return i, false
}

func skipToLineEnd(text string, i int) int {
	for i < len(text) && text[i] != '\n' {
		i++
	}
	return i
}

func skipBlockComment(text string, i int) int {
	end := strings.Index(text[i+2:], "*/")
	if end < 0 {
		return len(text) + 1
	}
	return i + end + 4
}

func nextStatementToken(text string, i int) (stmtToken, int, bool) {
	c := text[i]
	switch {
	case c == '\'' || c == '"' || c == '`':
		end, ok := scanQuoted(text, i, c)
		if !ok {
			return stmtToken{}, i, false
		}
		return stmtToken{text: text[i:end], lower: strings.ToLower(text[i:end]), kind: stmtString}, end, true
	case c >= '0' && c <= '9':
		return numberToken(text, i), scanNumber(text, i), true
	case isWordStart(c):
		end := scanWord(text, i)
		return stmtToken{text: text[i:end], lower: strings.ToLower(text[i:end]), kind: stmtWord}, end, true
	default:
		return stmtToken{text: string(c), lower: string(c), kind: stmtPunct}, i + 1, true
	}
}

func numberToken(text string, i int) stmtToken {
	end := scanNumber(text, i)
	return stmtToken{text: text[i:end], lower: text[i:end], kind: stmtNumber}
}

func scanNumber(text string, i int) int {
	for i < len(text) && (isWordByte(text[i]) || text[i] == '.') {
		i++
	}
	return i
}

func scanWord(text string, i int) int {
	for i < len(text) && isWordByte(text[i]) {
		i++
	}
	return i
}

func scanQuoted(text string, start int, quote byte) (int, bool) {
	for i := start + 1; i < len(text); i++ {
		if text[i] == quote {
			if i+1 < len(text) && text[i+1] == quote {
				i++
				continue
			}
			return i + 1, true
		}
	}
	return 0, false
}

func isWordStart(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b == '@' || b == '#'
}

// isWordByte reports whether b can continue a word. Bytes from 0x80 on are
// word bytes, not separators: the supported databases accept them inside
// identifiers (MySQL and MariaDB in unquoted names, the others in quoted
// ones), so a word that continues with one can still be the name of a table,
// a column or a grantee.
func isWordByte(b byte) bool {
	return isWordStart(b) || b >= '0' && b <= '9' || b == '$' || b >= 0x80
}

// isIdent reports whether a token can be a name in a statement. Numbers are
// never names, so RENAME TABLE 5 TO TABLE 6 is not a statement.
func isIdent(t stmtToken) bool {
	if t.kind == stmtString {
		return true
	}
	return t.kind == stmtWord && t.text != "" && t.text[0] != '@'
}

func isVariable(t stmtToken) bool {
	return t.kind == stmtWord && strings.HasPrefix(t.text, "@")
}

// statementEnds reports whether only an allowed clause, a semicolon, a comma
// when allowed, or the end of the value follows the statement.
func statementEnds(tokens []stmtToken, i int, clauses map[string]bool, comma bool) bool {
	if i >= len(tokens) {
		return true
	}
	t := tokens[i]
	if t.kind == stmtPunct {
		return t.text == ";" || comma && t.text == ","
	}
	return t.kind == stmtWord && clauses[t.lower]
}

// hasTokenAt reports whether tokens[i] is the given word.
func hasWordAt(tokens []stmtToken, i int, word string) bool {
	return i < len(tokens) && tokens[i].kind == stmtWord && tokens[i].lower == word
}

// skipParen returns the index behind the parenthesis at i, or false when it is
// missing or unbalanced.
func skipParen(tokens []stmtToken, i int) (int, bool) {
	if i >= len(tokens) || tokens[i].kind != stmtPunct || tokens[i].text != "(" {
		return i, false
	}
	depth := 0
	for ; i < len(tokens); i++ {
		if tokens[i].kind != stmtPunct {
			continue
		}
		if tokens[i].text == "(" {
			depth++
		}
		if tokens[i].text == ")" {
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return i, false
}

var createParsers = map[string]func([]stmtToken, int) bool{
	"database": func(tokens []stmtToken, i int) bool { return statementEnds(tokens, i, nil, false) },
	"table":    createTableComplete,
	"user":     createAccountComplete,
	"login":    createAccountComplete,
	"function": createFunctionComplete,
	"trigger":  createTriggerComplete,
}

func createComplete(tokens []stmtToken) bool {
	i, object, ok := createTarget(tokens)
	if !ok {
		return false
	}
	if parse := createParsers[object]; parse != nil {
		return parse(tokens, i)
	}
	return createObjectComplete(tokens, i)
}

// createTarget finds the object word after CREATE and the name behind it,
// returning the index behind the name.
func createTarget(tokens []stmtToken) (int, string, bool) {
	i := 1
	for i < len(tokens) && tokens[i].kind == stmtWord && !midlineObjectTypes[tokens[i].lower] {
		i++
	}
	if i >= len(tokens) || !midlineObjectTypes[tokens[i].lower] {
		return 0, "", false
	}
	object := tokens[i].lower
	i++
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return 0, "", false
	}
	return i + 1, object, true
}

func createTableComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) {
		return false
	}
	if tokens[i].kind == stmtPunct && tokens[i].text == "(" {
		end, ok := skipParen(tokens, i)
		if !ok || !createTableColumnsComplete(tokens[i+1:end-1]) {
			return false
		}
		return statementEnds(tokens, end, createTableClauses, false)
	}
	if hasWordAt(tokens, i, "as") {
		return createTableAsComplete(tokens, i+1)
	}
	if hasWordAt(tokens, i, "like") {
		return i+1 < len(tokens) && isIdent(tokens[i+1])
	}
	return false
}

// createTableColumnsComplete reports whether a CREATE TABLE parenthesis holds
// a column with a known type or a table constraint, separated by commas.
func createTableColumnsComplete(inner []stmtToken) bool {
	if len(inner) == 0 {
		return false
	}
	for start := 0; start < len(inner); {
		end := topLevelComma(inner, start)
		if !createTableItemValid(inner[start:end]) {
			return false
		}
		start = end + 1
	}
	return true
}

func createTableItemValid(item []stmtToken) bool {
	if len(item) < 2 || item[0].kind != stmtWord {
		return false
	}
	if tableConstraintWords[item[0].lower] {
		return true
	}
	return isIdent(item[0]) && item[1].kind == stmtWord && createTableTypes[item[1].lower]
}

// createTableAsComplete reports whether AS is followed by a query source that
// a database accepts: SELECT, WITH, VALUES, TABLE or a parenthesised SELECT.
func createTableAsComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) {
		return false
	}
	if hasWordAt(tokens, i, "select") || hasWordAt(tokens, i, "with") || hasWordAt(tokens, i, "values") || hasWordAt(tokens, i, "table") {
		return true
	}
	if isPunct(tokens[i], "(") {
		return hasWordAt(tokens, i+1, "select")
	}
	return false
}

// createAccountComplete reports whether a CREATE USER or CREATE LOGIN names a
// clause with its operand, such as IDENTIFIED BY, WITH PASSWORD or FOR LOGIN.
func createAccountComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) {
		return false
	}
	if hasWordAt(tokens, i, "identified") || hasWordAt(tokens, i, "password") {
		return i+1 < len(tokens)
	}
	if createAccountOption(tokens, i) {
		return true
	}
	return hasWordAt(tokens, i, "for") && createAccountLogin(tokens, i+1)
}

func createAccountOption(tokens []stmtToken, i int) bool {
	if !hasWordAt(tokens, i, "with") && !hasWordAt(tokens, i, "from") && !hasWordAt(tokens, i, "without") {
		return false
	}
	return i+1 < len(tokens) && tokens[i+1].kind == stmtWord && accountOptionWords[tokens[i+1].lower]
}

func createAccountLogin(tokens []stmtToken, i int) bool {
	return hasWordAt(tokens, i, "login") || hasWordAt(tokens, i, "logon") || hasWordAt(tokens, i, "external")
}

// createFunctionComplete reports whether a CREATE FUNCTION declares its return
// type or return value behind the optional parameter list.
func createFunctionComplete(tokens []stmtToken, i int) bool {
	if i < len(tokens) && isPunct(tokens[i], "(") {
		end, ok := skipParen(tokens, i)
		if !ok {
			return false
		}
		i = end
	}
	if hasWordAt(tokens, i, "returns") || hasWordAt(tokens, i, "return") {
		return i+1 < len(tokens)
	}
	return false
}

// createTriggerComplete reports whether a CREATE TRIGGER names its timing and
// event, optionally behind ON table.
func createTriggerComplete(tokens []stmtToken, i int) bool {
	i = triggerTimingIndex(tokens, i)
	if hasWordAt(tokens, i, "instead") {
		return hasWordAt(tokens, i+1, "of") && triggerEventAt(tokens, i+2)
	}
	if hasWordAt(tokens, i, "before") || hasWordAt(tokens, i, "after") || hasWordAt(tokens, i, "for") {
		return triggerEventAt(tokens, i+1)
	}
	return false
}

func triggerTimingIndex(tokens []stmtToken, i int) int {
	if hasWordAt(tokens, i, "on") && i+1 < len(tokens) && isIdent(tokens[i+1]) {
		return i + 2
	}
	return i
}

func triggerEventAt(tokens []stmtToken, i int) bool {
	return i < len(tokens) && tokens[i].kind == stmtWord && triggerEvents[tokens[i].lower]
}

func createObjectComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) {
		return false
	}
	t := tokens[i]
	if t.kind == stmtPunct && t.text == "(" {
		return true
	}
	if t.kind != stmtWord || i+1 >= len(tokens) || !createClauses[t.lower] {
		return false
	}
	if t.lower == "for" {
		return hasWordAt(tokens, i+1, "login") || hasWordAt(tokens, i+1, "logon") || hasWordAt(tokens, i+1, "external")
	}
	return true
}

func alterComplete(tokens []stmtToken) bool {
	if len(tokens) < 5 || tokens[1].kind != stmtWord || !midlineObjectTypes[tokens[1].lower] {
		return false
	}
	if !isIdent(tokens[2]) || tokens[3].kind != stmtWord || !alterActions[tokens[3].lower] {
		return false
	}
	return len(tokens) > 4
}

func dropComplete(tokens []stmtToken) bool {
	if len(tokens) < 3 || tokens[1].kind != stmtWord {
		return false
	}
	object := tokens[1].lower
	if !dropObjectAllowed(object) {
		return false
	}
	i := 2
	if next, ok := dropIfExists(tokens, 2); ok {
		i = next
	} else if dropNeedsIfExists(object) {
		return false
	}
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return false
	}
	return statementEnds(tokens, i+1, dropClauses, true)
}

func dropObjectAllowed(object string) bool {
	return midlineObjectTypes[object] || object == "tables"
}

func dropNeedsIfExists(object string) bool {
	return object != "table" && object != "tables" && object != "database"
}

func dropIfExists(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i, "if") && hasWordAt(tokens, i+1, "exists") {
		return i + 2, true
	}
	return i, false
}

func truncateComplete(tokens []stmtToken) bool {
	if len(tokens) < 3 || !hasWordAt(tokens, 1, "table") || !isIdent(tokens[2]) {
		return false
	}
	return statementEnds(tokens, 3, nil, false)
}

func deleteComplete(tokens []stmtToken) bool {
	if len(tokens) < 3 || !hasWordAt(tokens, 1, "from") || !isIdent(tokens[2]) {
		return false
	}
	if hasWordAt(tokens, 3, "where") {
		return conditionComplete(tokens, 4)
	}
	return statementEnds(tokens, 3, deleteClauses, false)
}

// conditionComplete reports whether a WHERE or ON clause behind its keyword
// compares an operand. A clause word alone is not complete.
func conditionComplete(tokens []stmtToken, i int) bool {
	for ; i < len(tokens); i++ {
		t := tokens[i]
		if t.kind == stmtPunct {
			if t.text == "=" || t.text == "<" || t.text == ">" || t.text == "!" {
				return true
			}
			if t.text == ";" {
				return false
			}
			continue
		}
		if t.kind == stmtWord && comparisonWords[t.lower] {
			return true
		}
	}
	return false
}

func insertComplete(tokens []stmtToken) bool {
	i := 1
	if hasWordAt(tokens, i, "into") {
		i++
	}
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return false
	}
	i++
	if i < len(tokens) && tokens[i].kind == stmtPunct && tokens[i].text == "(" {
		end, ok := skipParen(tokens, i)
		if !ok {
			return false
		}
		i = end
	}
	if hasWordAt(tokens, i, "values") {
		return insertValuesComplete(tokens, i+1)
	}
	if hasWordAt(tokens, i, "select") {
		return i+1 < len(tokens)
	}
	return hasWordAt(tokens, i, "default")
}

// insertValuesComplete reports whether VALUES names a parenthesis, optionally
// behind ROW.
func insertValuesComplete(tokens []stmtToken, i int) bool {
	if hasWordAt(tokens, i, "row") {
		i++
	}
	if i >= len(tokens) || !isPunct(tokens[i], "(") {
		return false
	}
	_, ok := skipParen(tokens, i)
	return ok
}

func updateComplete(tokens []stmtToken) bool {
	if len(tokens) < 6 || !isIdent(tokens[1]) || !hasWordAt(tokens, 2, "set") || !isIdent(tokens[3]) ||
		!isPunct(tokens[4], "=") || !isValueToken(tokens[5]) {
		return false
	}
	i := 6
	if hasWordAt(tokens, i, "where") {
		return conditionComplete(tokens, i+1)
	}
	return statementEnds(tokens, i, updateClauses, true)
}

func isValueToken(t stmtToken) bool {
	switch t.kind {
	case stmtNumber, stmtString, stmtWord:
		return t.lower != "where" && t.lower != "order" && t.lower != "limit" && t.lower != "from"
	case stmtPunct:
		return t.text == "-" || t.text == "+"
	}
	return false
}

func selectStatementComplete(tokens []stmtToken) bool {
	if len(tokens) < 2 || !tokens[0].isWord("select") {
		return false
	}
	from := topLevelWord(tokens, 1, "from")
	if from >= 0 {
		if from == 1 || !selectListValid(tokens[1:from]) {
			return false
		}
		return selectSourceEnds(tokens, from+1)
	}
	return selectNoFromComplete(tokens[1:])
}

func selectNoFromComplete(list []stmtToken) bool {
	if len(list) == 0 {
		return false
	}
	if u := topLevelWord(list, 0, "union"); u >= 0 {
		return u > 0 && selectNoFromListComplete(list[:u]) && unionTailComplete(list[u:])
	}
	return selectNoFromListComplete(list)
}

// selectNoFromListComplete reports whether a select list without FROM is
// complete: comma-separated literals, variables, dotted names or function calls,
// with at least one item that marks the list as SQL rather than ordinary words.
// A function call must have its parenthesis attached to the name, as a
// database reads a built-in function.
func selectNoFromListComplete(list []stmtToken) bool {
	if len(list) == 0 {
		return false
	}
	marked := false
	end := topLevelSelectTail(list)
	for start := 0; start < end; {
		itemEnd := topLevelComma(list[:end], start)
		item := list[start:itemEnd]
		if !selectNoFromItemValid(item) {
			return false
		}
		if selectNoFromItemMarked(item) {
			marked = true
		}
		start = itemEnd + 1
	}
	if end < len(list) {
		return marked && statementEnds(list, end, selectClauses, false)
	}
	return marked
}

// topLevelSelectTail returns the index of the first token behind the select
// list that continues the statement: a semicolon or a clause word at the top
// level, outside any parenthesis.
func topLevelSelectTail(list []stmtToken) int {
	depth := 0
	for i, t := range list {
		if t.kind == stmtPunct {
			depth = selectParenDepth(depth, t.text)
			if depth == 0 && t.text == ";" {
				return i
			}
			continue
		}
		if depth == 0 && t.kind == stmtWord && selectClauses[t.lower] {
			return i
		}
	}
	return len(list)
}

func selectParenDepth(depth int, punct string) int {
	if punct == "(" {
		return depth + 1
	}
	if punct == ")" && depth > 0 {
		return depth - 1
	}
	return depth
}

func selectNoFromItemValid(item []stmtToken) bool {
	for len(item) > 1 && (hasWordAt(item, 0, "distinct") || hasWordAt(item, 0, "all")) {
		item = item[1:]
	}
	if len(item) == 0 {
		return false
	}
	if len(item) == 1 {
		return singleSelectToken(item[0])
	}
	if selectCallKeyword[item[0].lower] {
		return false
	}
	if end, ok := tightSelectCall(item); ok {
		return selectCallArgsValid(item[2 : end-1])
	}
	return isDottedIdent(item)
}

func selectNoFromItemMarked(item []stmtToken) bool {
	for len(item) > 1 && (hasWordAt(item, 0, "distinct") || hasWordAt(item, 0, "all")) {
		item = item[1:]
	}
	if len(item) == 0 {
		return false
	}
	if len(item) == 1 {
		t := item[0]
		switch t.kind {
		case stmtNumber, stmtString:
			return true
		case stmtPunct:
			return false
		case stmtWord:
			return isVariable(t) || selectLiteralWords[t.lower]
		}
		return false
	}
	_, ok := tightSelectCall(item)
	return ok
}

// tightSelectCall reports whether item is a function call whose parenthesis
// stands directly behind the name, and returns the index behind it.
func tightSelectCall(item []stmtToken) (int, bool) {
	if len(item) < 3 || item[0].kind != stmtWord || !isPunct(item[1], "(") || item[1].gap {
		return 0, false
	}
	end, ok := skipParen(item, 1)
	if !ok || end != len(item) {
		return 0, false
	}
	return end, true
}

// selectCallKeyword words are select keywords that are no function name.
var selectCallKeyword = wordSet(`all distinct top unique`)

func selectCallArgsValid(args []stmtToken) bool {
	if len(args) == 0 {
		return true
	}
	for start := 0; start < len(args); {
		end := topLevelComma(args, start)
		if !selectItemValid(args[start:end]) {
			return false
		}
		start = end + 1
	}
	return true
}

func selectSourceEnds(tokens []stmtToken, i int) bool {
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return false
	}
	i++
	if hasWordAt(tokens, i, "where") {
		return conditionComplete(tokens, i+1)
	}
	return statementEnds(tokens, i, selectClauses, false)
}

func selectListValid(list []stmtToken) bool {
	if len(list) == 0 {
		return false
	}
	for start := 0; start < len(list); {
		end := topLevelComma(list, start)
		if !selectItemValid(list[start:end]) {
			return false
		}
		start = end + 1
	}
	return true
}

func topLevelComma(list []stmtToken, from int) int {
	depth := 0
	for i := from; i < len(list); i++ {
		if list[i].kind != stmtPunct {
			continue
		}
		switch list[i].text {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				return i
			}
		}
	}
	return len(list)
}

func selectItemValid(item []stmtToken) bool {
	if len(item) == 0 {
		return false
	}
	if len(item) == 1 {
		return singleSelectToken(item[0])
	}
	if hasWordAt(item, 0, "distinct") || hasWordAt(item, 0, "all") {
		return selectItemValid(item[1:])
	}
	if isSelectCall(item) {
		return true
	}
	return isDottedIdent(item)
}

func singleSelectToken(t stmtToken) bool {
	switch t.kind {
	case stmtWord, stmtNumber, stmtString:
		return true
	case stmtPunct:
		return t.text == "*"
	}
	return false
}

func isSelectCall(item []stmtToken) bool {
	if len(item) < 3 || item[0].kind != stmtWord || !isPunct(item[1], "(") {
		return false
	}
	end, ok := skipParen(item, 1)
	return ok && end == len(item)
}

func isDottedIdent(item []stmtToken) bool {
	if !isIdent(item[0]) {
		return false
	}
	for i := 1; i < len(item); i += 2 {
		if i+1 >= len(item) || !isPunct(item[i], ".") || !isIdent(item[i+1]) {
			return false
		}
	}
	return true
}

var selectLiteralWords = wordSet(`null true false`)

func unionComplete(tokens []stmtToken) bool {
	if len(tokens) == 0 || !tokens[0].isWord("union") {
		return false
	}
	return unionTailComplete(tokens)
}

// unionTailComplete reports whether a UNION clause, and any UNION clause behind
// it, forms complete SELECT statements. It loops so a long chain of UNION
// clauses stays linear and needs no recursion.
func unionTailComplete(tokens []stmtToken) bool {
	for {
		rest, ok := unionSelectTail(tokens)
		if !ok {
			return false
		}
		if from := topLevelWord(rest, 1, "from"); from >= 0 {
			return unionFromComplete(rest, from)
		}
		list := rest[1:]
		u := topLevelWord(list, 0, "union")
		if u < 0 {
			return selectNoFromListComplete(list)
		}
		if u == 0 || !selectNoFromListComplete(list[:u]) {
			return false
		}
		tokens = list[u:]
	}
}

// unionSelectTail returns the tokens that begin at SELECT behind a UNION
// clause, optionally behind ALL or DISTINCT.
func unionSelectTail(tokens []stmtToken) ([]stmtToken, bool) {
	i := 1
	if hasWordAt(tokens, i, "all") || hasWordAt(tokens, i, "distinct") {
		i++
	}
	if !hasWordAt(tokens, i, "select") {
		return nil, false
	}
	rest := tokens[i:]
	if len(rest) < 2 {
		return nil, false
	}
	return rest, true
}

func unionFromComplete(rest []stmtToken, from int) bool {
	if from == 1 || !selectListValid(rest[1:from]) {
		return false
	}
	return selectSourceEnds(rest, from+1)
}

func topLevelWord(tokens []stmtToken, from int, word string) int {
	depth := 0
	for i := from; i < len(tokens); i++ {
		t := tokens[i]
		if t.kind == stmtPunct {
			if t.text == "(" {
				depth++
			}
			if t.text == ")" && depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && t.kind == stmtWord && t.lower == word {
			return i
		}
	}
	return -1
}

func grantComplete(tokens []stmtToken) bool {
	if !grantStartValid(tokens) {
		return false
	}
	i := grantPrivilegesEnd(tokens, 1)
	if hasWordAt(tokens, i, "on") {
		return grantOnComplete(tokens, i)
	}
	if hasWordAt(tokens, i, "to") {
		return i+2 <= len(tokens) && statementEnds(tokens, i+2, grantClauses, false)
	}
	return false
}

func grantStartValid(tokens []stmtToken) bool {
	return len(tokens) >= 4 && tokens[1].kind == stmtWord && midlineGrantPrivileges[tokens[1].lower]
}

func grantPrivilegesEnd(tokens []stmtToken, i int) int {
	for i < len(tokens) && tokens[i].kind == stmtWord && midlineGrantPrivileges[tokens[i].lower] {
		i++
		if i < len(tokens) && isPunct(tokens[i], ",") {
			i++
		}
	}
	return i
}

func grantOnComplete(tokens []stmtToken, on int) bool {
	to := topLevelWord(tokens, on+1, "to")
	if to <= on+1 || to+1 >= len(tokens) {
		return false
	}
	return statementEnds(tokens, to+2, grantClauses, false)
}

var grantClauses = wordSet(`with`)

func execComplete(tokens []stmtToken) bool {
	i := 1
	if i < len(tokens) && isPunct(tokens[i], "(") {
		i++
	}
	if i >= len(tokens) {
		return false
	}
	t := tokens[i]
	if t.kind == stmtString {
		return execStringEnds(tokens, i+1)
	}
	if isVariable(t) {
		return true
	}
	if t.kind != stmtWord {
		return false
	}
	return execSystemName(t.lower) || execQualified(tokens, i)
}

// execStringEnds reports whether only an argument, a comma, a semicolon or the
// end of the value follows a string in EXEC.
func execStringEnds(tokens []stmtToken, i int) bool {
	for i < len(tokens) {
		t := tokens[i]
		if t.kind == stmtPunct && (t.text == "," || t.text == ";") {
			return true
		}
		if t.kind == stmtNumber || t.kind == stmtString || isVariable(t) || t.isWord("null") || t.isWord("default") {
			i++
			continue
		}
		return false
	}
	return true
}

func execSystemName(name string) bool {
	return strings.HasPrefix(name, "sp_") || strings.HasPrefix(name, "xp_")
}

func execQualified(tokens []stmtToken, i int) bool {
	j := i + 1
	for j < len(tokens) && isPunct(tokens[j], ".") {
		j++
	}
	return j > i+1 && j < len(tokens) && tokens[j].kind == stmtWord
}

func mergeComplete(tokens []stmtToken) bool {
	i := 1
	if hasWordAt(tokens, i, "into") {
		i++
	}
	if i >= len(tokens) || !isIdent(tokens[i]) || !hasWordAt(tokens, i+1, "using") {
		return false
	}
	if i+2 >= len(tokens) {
		return false
	}
	on := topLevelWord(tokens, i+3, "on")
	return on > i+2 && on+1 < len(tokens) && conditionComplete(tokens, on+1)
}

func backupComplete(tokens []stmtToken) bool {
	if len(tokens) < 5 || !hasWordAt(tokens, 1, "database") && !hasWordAt(tokens, 1, "log") {
		return false
	}
	if !isIdent(tokens[2]) || !hasWordAt(tokens, 3, "to") {
		return false
	}
	return len(tokens) > 4
}

func loadComplete(tokens []stmtToken) bool {
	if len(tokens) < 4 || !hasWordAt(tokens, 1, "data") {
		return false
	}
	i := 2
	if hasWordAt(tokens, i, "low_priority") || hasWordAt(tokens, i, "local") {
		i++
	}
	if hasWordAt(tokens, i, "local") && i > 2 {
		i++
	}
	return hasWordAt(tokens, i, "infile") && i+1 < len(tokens)
}

func renameComplete(tokens []stmtToken) bool {
	if len(tokens) < 5 || !hasWordAt(tokens, 1, "table") || !isIdent(tokens[2]) || !hasWordAt(tokens, 3, "to") || !isIdent(tokens[4]) {
		return false
	}
	return statementEnds(tokens, 5, nil, true)
}

func useComplete(tokens []stmtToken) bool {
	if len(tokens) < 2 || tokens[1].kind != stmtWord || !systemDatabases[tokens[1].lower] {
		return false
	}
	return statementEnds(tokens, 2, nil, false)
}

// waitforComplete reports whether a WAITFOR names its delay or time with a
// string, the forms SQL Server accepts.
func waitforComplete(tokens []stmtToken) bool {
	if !hasWordAt(tokens, 1, "delay") && !hasWordAt(tokens, 1, "time") {
		return false
	}
	if len(tokens) < 3 || tokens[2].kind != stmtString {
		return false
	}
	return statementEnds(tokens, 3, nil, false)
}

func shutdownComplete(text string, tokens []stmtToken) bool {
	if len(tokens) == 1 {
		return true
	}
	if hasWordAt(tokens, 1, "with") {
		return hasWordAt(tokens, 2, "nowait") && statementEnds(tokens, 3, nil, false)
	}
	if tokens[1].kind == stmtPunct && tokens[1].text == ";" {
		return true
	}
	rest := text[len(tokens[0].text):]
	return strings.ContainsAny(rest, "\r\n")
}

// isLevelOneStatementText reports whether text starts with one of the verbs
// rule 600151 covers.
func isLevelOneStatementText(text string) bool {
	word := strings.ToLower(nextWord.FindString(text))
	return levelOneVerbs[word]
}

func (t stmtToken) isWord(word string) bool {
	return t.kind == stmtWord && t.lower == word
}

func isPunct(t stmtToken, text string) bool {
	return t.kind == stmtPunct && t.text == text
}

// Statements of the verbs that are also ordinary words (issue #662): SET,
// REVOKE, RESTORE, BEGIN, COMMIT and LOCK. Each verb needs its own
// completeness rule so that an ordinary sentence such as "set it to 5" or
// "commit them after review" stays accepted while a complete statement
// behind a semicolon keeps its weight. A bare BEGIN or COMMIT is ordinary
// text and is a documented limit.

var (
	// setScopes are the optional scope words of a SET statement.
	setScopes = wordSet(`session global local persist persist_only`)
	// setToggleOptions are the SQL Server SET options that take ON or OFF.
	setToggleOptions = wordSet(`ansi_defaults ansi_null_dflt_off ansi_null_dflt_on ansi_nulls ansi_padding ansi_warnings arithabort arithignore concat_null_yields_null cursor_close_on_commit fips_flagger fmtonly forceplan implicit_transactions nocount noexec numeric_roundabort offsets parseonly quoted_identifier remote_proc_transactions showplan_all showplan_text showplan_xml xact_abort`)
	// setValueOptions are the SQL Server SET options that take one value.
	setValueOptions = wordSet(`context_info datefirst dateformat deadlock_priority language lock_timeout query_governor_cost_limit rowcount textsize`)
	// setToParameters are the PostgreSQL parameters whose SET accepts TO. A
	// dotted name is accepted as a custom parameter; any other name with TO is
	// ordinary English ("set it to 5").
	setToParameters = wordSet(`application_name archive_mode autovacuum bytea_output check_function_bodies client_encoding client_min_messages constraint_exclusion cpu_tuple_cost cursor_tuple_fraction datestyle default_table_access_method default_tablespace default_transaction_deferrable default_transaction_isolation default_transaction_read_only effective_cache_size enable_seqscan escape_string_warning exit_on_error extra_float_digits from_collapse_limit geqo gin_fuzzy_search_limit gin_pending_list_limit idle_in_transaction_session_timeout idle_session_timeout intervalstyle jit join_collapse_limit lc_messages lc_monetary lc_numeric lc_time listen_addresses lock_timeout log_destination log_min_duration_statement log_statement logging_collector maintenance_work_mem max_connections max_locks_per_transaction max_parallel_workers_per_gather max_pred_locks_per_transaction md5_password_warnings password_encryption plan_cache_mode port quote_all_identifiers random_page_cost recovery_target_timeline row_security search_path seed server_encoding session_preload_libraries session_replication_role shared_buffers shared_preload_libraries standard_conforming_strings statement_timeout ssl superuser_reserved_connections synchronous_commit temp_tablespaces timezone timezone_abbreviations track_activities track_counts transaction_isolation transaction_read_only transaction_timeout unix_socket_directories update_process_title vacuum_cost_limit wal_compression wal_level wal_sync_method work_mem xmloption`)
	// setValuePunct are the punctuation marks an assignment value can hold.
	setValuePunct = map[string]bool{`+`: true, `-`: true, `*`: true, `/`: true, `%`: true, `.`: true}
	// setTransactionWords begin the rest of a SET TRANSACTION statement.
	setTransactionWords = wordSet(`deferrable isolation not read snapshot write`)
	// beginKinds are the words that follow BEGIN in a transaction statement.
	beginKinds = wordSet(`deferred distributed exclusive immediate tran transaction work`)
	// restoreListOnly are the SQL Server RESTORE heads that take no name.
	restoreListOnly = wordSet(`backupcount fileheaderonly filelistonly headeronly labelonly verifyonly`)
	// restoreDeviceWords name a backup device behind RESTORE FROM.
	restoreDeviceWords = wordSet(`disk tape url`)
	// restoreOptionPunct are the punctuation marks a RESTORE WITH option holds.
	restoreOptionPunct = map[string]bool{`=`: true, `,`: true, `.`: true, `(`: true, `)`: true, `-`: true, `+`: true, `/`: true, `:`: true}
	// lockModeWords are the words a table alias in LOCK TABLES cannot be.
	lockModeWords = wordSet(`local low_priority nowait read write`)
)

// setKeywordParsers are the SET statements that begin with a keyword rather
// than an assignment.
var setKeywordParsers = map[string]func([]stmtToken, int) bool{
	"names":           setNamesComplete,
	"character":       setCharacterComplete,
	"transaction":     setTransactionComplete,
	"role":            setListEndComplete,
	"time":            setTimeZoneComplete,
	"schema":          setOperandEnd,
	"authorization":   setOperandEnd,
	"constraints":     setConstraintsComplete,
	"password":        setPasswordComplete,
	"default":         setDefaultRoleComplete,
	"characteristics": setCharacteristicsComplete,
	"statistics":      setStatisticsComplete,
	"identity_insert": setNamedToggleComplete,
}

// setComplete reports whether text that starts with SET is a complete SET
// statement.
func setComplete(tokens []stmtToken) bool {
	i := 1
	for i < len(tokens) && tokens[i].kind == stmtWord && setScopes[tokens[i].lower] {
		if hasWordAt(tokens, i+1, "authorization") {
			return setOperandEnd(tokens, i+2)
		}
		i++
	}
	if i >= len(tokens) || tokens[i].kind != stmtWord {
		return false
	}
	if setKeywordComplete(tokens, i) {
		return true
	}
	return setAssignmentComplete(tokens, i)
}

func setKeywordComplete(tokens []stmtToken, i int) bool {
	word := tokens[i].lower
	if parse := setKeywordParsers[word]; parse != nil {
		return parse(tokens, i+1)
	}
	if setToggleOptions[word] {
		return setToggleComplete(tokens, i+1)
	}
	if setValueOptions[word] {
		return setValueOperandEnd(tokens, i+1)
	}
	return false
}

func setToggleComplete(tokens []stmtToken, i int) bool {
	if !hasWordAt(tokens, i, "on") && !hasWordAt(tokens, i, "off") {
		return false
	}
	return statementEnds(tokens, i+1, nil, false)
}

func setNamedToggleComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return false
	}
	return setToggleComplete(tokens, i+1)
}

func setOperandAt(tokens []stmtToken, i int) bool {
	return i < len(tokens) && tokens[i].kind != stmtPunct
}

func setOperandEnd(tokens []stmtToken, i int) bool {
	if !setOperandAt(tokens, i) {
		return false
	}
	return statementEnds(tokens, i+1, nil, false)
}

func setValueOperandEnd(tokens []stmtToken, i int) bool {
	if i < len(tokens) && (isPunct(tokens[i], "-") || isPunct(tokens[i], "+")) {
		i++
	}
	return setOperandEnd(tokens, i)
}

func setNamesComplete(tokens []stmtToken, i int) bool {
	if !setOperandAt(tokens, i) {
		return false
	}
	i++
	if hasWordAt(tokens, i, "collate") {
		if !setOperandAt(tokens, i+1) {
			return false
		}
		i += 2
	}
	return statementEnds(tokens, i, nil, false)
}

func setCharacterComplete(tokens []stmtToken, i int) bool {
	return hasWordAt(tokens, i, "set") && setOperandEnd(tokens, i+1)
}

func setTransactionComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) || tokens[i].kind != stmtWord || !setTransactionWords[tokens[i].lower] {
		return false
	}
	return setWordTailComplete(tokens, i)
}

func setTimeZoneComplete(tokens []stmtToken, i int) bool {
	return hasWordAt(tokens, i, "zone") && setWordTailComplete(tokens, i+1)
}

func setDefaultRoleComplete(tokens []stmtToken, i int) bool {
	return hasWordAt(tokens, i, "role") && setWordTailComplete(tokens, i+1)
}

func setCharacteristicsComplete(tokens []stmtToken, i int) bool {
	return hasWordAt(tokens, i, "as") && hasWordAt(tokens, i+1, "transaction") && setWordTailComplete(tokens, i+2)
}

func setWordTailComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) {
		return false
	}
	for ; i < len(tokens); i++ {
		t := tokens[i]
		if t.kind == stmtPunct {
			if t.text == ";" {
				return true
			}
			if t.text != "," {
				return false
			}
		}
	}
	return true
}

func setOperandListEnd(tokens []stmtToken, i int) (int, bool) {
	if !setOperandAt(tokens, i) {
		return 0, false
	}
	i++
	for i < len(tokens) && isPunct(tokens[i], ",") {
		if !setOperandAt(tokens, i+1) {
			return 0, false
		}
		i += 2
	}
	return i, true
}

func setListEndComplete(tokens []stmtToken, i int) bool {
	end, ok := setOperandListEnd(tokens, i)
	if !ok {
		return false
	}
	return statementEnds(tokens, end, nil, false)
}

func setStatisticsComplete(tokens []stmtToken, i int) bool {
	if i+1 >= len(tokens) || tokens[i].kind != stmtWord || tokens[i+1].kind != stmtWord {
		return false
	}
	switch tokens[i].lower {
	case "io", "time", "xml", "profile":
	default:
		return false
	}
	return setToggleComplete(tokens, i+1)
}

func setConstraintsComplete(tokens []stmtToken, i int) bool {
	end := len(tokens)
	if end > i && isPunct(tokens[end-1], ";") {
		end--
	}
	if end-i < 2 {
		return false
	}
	last := tokens[end-1]
	if last.kind != stmtWord || last.lower != "deferred" && last.lower != "immediate" {
		return false
	}
	for _, t := range tokens[i : end-1] {
		if t.kind == stmtWord || isPunct(t, ",") {
			continue
		}
		return false
	}
	return true
}

func setPasswordComplete(tokens []stmtToken, i int) bool {
	if hasWordAt(tokens, i, "for") {
		i++
		for i < len(tokens) && !isPunct(tokens[i], "=") {
			if tokens[i].kind == stmtPunct && tokens[i].text != "." {
				return false
			}
			i++
		}
	}
	if i >= len(tokens) || !isPunct(tokens[i], "=") {
		return false
	}
	return setValueRunEnd(tokens, i+1)
}

func setAssignmentComplete(tokens []stmtToken, i int) bool {
	for {
		end, ok := setAssignmentAt(tokens, i)
		if !ok {
			return false
		}
		if end >= len(tokens) || isPunct(tokens[end], ";") {
			return true
		}
		if !isPunct(tokens[end], ",") {
			return false
		}
		if setAssignmentFollows(tokens, end+1) {
			i = end + 1
			continue
		}
		return setValueListComplete(tokens, end)
	}
}

func setAssignmentAt(tokens []stmtToken, i int) (int, bool) {
	nameEnd, name, ok := setAssignmentName(tokens, i)
	if !ok {
		return 0, false
	}
	valueStart, op, ok := setOperatorEnd(tokens, nameEnd)
	if !ok {
		return 0, false
	}
	if op == "to" && !setToNameAllowed(name) {
		return 0, false
	}
	return setValueEnd(tokens, valueStart)
}

func setAssignmentFollows(tokens []stmtToken, i int) bool {
	nameEnd, name, ok := setAssignmentName(tokens, i)
	if !ok {
		return false
	}
	_, op, ok := setOperatorEnd(tokens, nameEnd)
	if !ok {
		return false
	}
	return op != "to" || setToNameAllowed(name)
}

func setAssignmentName(tokens []stmtToken, i int) (int, string, bool) {
	if i >= len(tokens) || tokens[i].kind != stmtWord || !isIdent(tokens[i]) && !isVariable(tokens[i]) {
		return 0, "", false
	}
	name := tokens[i].lower
	i++
	for i+1 < len(tokens) && isPunct(tokens[i], ".") && isIdent(tokens[i+1]) {
		name += "." + tokens[i+1].lower
		i += 2
	}
	return i, name, true
}

func setOperatorEnd(tokens []stmtToken, i int) (int, string, bool) {
	switch {
	case i < len(tokens) && isPunct(tokens[i], "="):
		return i + 1, "=", true
	case i+1 < len(tokens) && isPunct(tokens[i], ":") && isPunct(tokens[i+1], "="):
		return i + 2, ":=", true
	case hasWordAt(tokens, i, "to"):
		return i + 1, "to", true
	}
	return 0, "", false
}

func setToNameAllowed(name string) bool {
	return strings.ContainsAny(name, "_.") || setToParameters[name]
}

func setValueEnd(tokens []stmtToken, i int) (int, bool) {
	start, depth := i, 0
	lastValue := false
	for i < len(tokens) {
		t := tokens[i]
		if setValueTerminator(t) && depth == 0 {
			break
		}
		if t.kind != stmtPunct {
			if depth == 0 && lastValue {
				return 0, false
			}
			lastValue = true
			i++
			continue
		}
		next, ok := setValuePunctStep(t.text, depth)
		if !ok {
			return 0, false
		}
		depth, lastValue = next, false
		i++
	}
	if depth != 0 || i == start {
		return 0, false
	}
	return i, true
}

func setValueTerminator(t stmtToken) bool {
	return t.kind == stmtPunct && (t.text == ";" || t.text == ",")
}

func setValuePunctStep(punct string, depth int) (int, bool) {
	switch punct {
	case "(":
		return depth + 1, true
	case ")":
		if depth == 0 {
			return 0, false
		}
		return depth - 1, true
	case ",":
		return depth, true
	}
	return depth, setValuePunct[punct]
}

func setValueRunEnd(tokens []stmtToken, i int) bool {
	end, ok := setValueEnd(tokens, i)
	if !ok {
		return false
	}
	return statementEnds(tokens, end, nil, false)
}

func setValueListComplete(tokens []stmtToken, i int) bool {
	for i < len(tokens) && isPunct(tokens[i], ",") {
		end, ok := setValueEnd(tokens, i+1)
		if !ok {
			return false
		}
		i = end
	}
	return statementEnds(tokens, i, nil, false)
}

// revokeComplete reports whether text that starts with REVOKE is a complete
// REVOKE statement: an optional GRANT or ADMIN OPTION FOR prefix, privileges,
// an optional ON object, and a FROM principal list with an optional suffix.
func revokeComplete(tokens []stmtToken) bool {
	i := 1
	if revokeOptionPrefix(tokens) {
		i = 4
	}
	end, ok := revokePrivilegesEnd(tokens, i)
	if !ok {
		return false
	}
	if hasWordAt(tokens, end, "on") {
		from := topLevelWord(tokens, end+1, "from")
		if from <= end+1 || from+1 >= len(tokens) {
			return false
		}
		end = from
	}
	if !hasWordAt(tokens, end, "from") {
		return false
	}
	return revokePrincipalsEnd(tokens, end+1)
}

func revokeOptionPrefix(tokens []stmtToken) bool {
	if !hasWordAt(tokens, 1, "grant") && !hasWordAt(tokens, 1, "admin") {
		return false
	}
	return hasWordAt(tokens, 2, "option") && hasWordAt(tokens, 3, "for")
}

func revokePrivilegesEnd(tokens []stmtToken, i int) (int, bool) {
	start := i
	for i < len(tokens) {
		next, ok := revokePrivilegeItemEnd(tokens, i)
		if !ok {
			break
		}
		i = next
		if i < len(tokens) && isPunct(tokens[i], ",") {
			i++
		}
	}
	if i == start || isPunct(tokens[i-1], ",") {
		return 0, false
	}
	return i, true
}

func revokePrivilegeItemEnd(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i, "grant") && hasWordAt(tokens, i+1, "option") {
		return i + 2, true
	}
	if i >= len(tokens) || tokens[i].kind != stmtWord || !midlineGrantPrivileges[tokens[i].lower] {
		return 0, false
	}
	i++
	if i < len(tokens) && isPunct(tokens[i], "(") {
		end, ok := skipParen(tokens, i)
		if !ok {
			return 0, false
		}
		return end, true
	}
	return i, true
}

func revokePrincipalsEnd(tokens []stmtToken, i int) bool {
	end, ok := principalListEnd(tokens, i)
	if !ok {
		return false
	}
	return revokeSuffixEnd(tokens, end)
}

func principalListEnd(tokens []stmtToken, i int) (int, bool) {
	end, ok := principalEnd(tokens, i)
	if !ok {
		return 0, false
	}
	for end < len(tokens) && isPunct(tokens[end], ",") {
		end, ok = principalEnd(tokens, end+1)
		if !ok {
			return 0, false
		}
	}
	return end, true
}

func principalEnd(tokens []stmtToken, i int) (int, bool) {
	if i >= len(tokens) {
		return 0, false
	}
	t := tokens[i]
	if t.kind != stmtString && !isIdent(t) {
		return 0, false
	}
	i++
	if hasWordAt(tokens, i, "@") {
		if i+1 >= len(tokens) || tokens[i+1].kind != stmtString && !isIdent(tokens[i+1]) {
			return 0, false
		}
		i += 2
	}
	return i, true
}

func revokeSuffixEnd(tokens []stmtToken, i int) bool {
	for i < len(tokens) {
		switch {
		case hasWordAt(tokens, i, "granted") && hasWordAt(tokens, i+1, "by"):
			next, ok := principalEnd(tokens, i+2)
			if !ok {
				return false
			}
			i = next
		case hasWordAt(tokens, i, "cascade") || hasWordAt(tokens, i, "restrict"):
			return statementEnds(tokens, i+1, nil, false)
		case isPunct(tokens[i], ";"):
			return true
		default:
			return false
		}
	}
	return true
}

// restoreComplete reports whether text that starts with RESTORE is a complete
// SQL Server RESTORE statement with a source behind FROM.
func restoreComplete(tokens []stmtToken) bool {
	if len(tokens) < 3 {
		return false
	}
	i, ok := restoreTargetEnd(tokens)
	if !ok || !hasWordAt(tokens, i, "from") {
		return false
	}
	end, ok := restoreSourceEnd(tokens, i+1)
	if !ok {
		return false
	}
	if end >= len(tokens) || isPunct(tokens[end], ";") {
		return true
	}
	return hasWordAt(tokens, end, "with") && restoreOptionTailComplete(tokens, end+1)
}

func restoreTargetEnd(tokens []stmtToken) (int, bool) {
	if hasWordAt(tokens, 1, "database") || hasWordAt(tokens, 1, "log") {
		if !isIdent(tokens[2]) && tokens[2].kind != stmtString {
			return 0, false
		}
		return 3, true
	}
	if tokens[1].kind == stmtWord && restoreListOnly[tokens[1].lower] {
		return 2, true
	}
	return 0, false
}

func restoreSourceEnd(tokens []stmtToken, i int) (int, bool) {
	for {
		next, ok := restoreSourceItemEnd(tokens, i)
		if !ok {
			return 0, false
		}
		i = next
		if i < len(tokens) && isPunct(tokens[i], ",") {
			i++
			continue
		}
		return i, true
	}
}

func restoreSourceItemEnd(tokens []stmtToken, i int) (int, bool) {
	if i >= len(tokens) {
		return 0, false
	}
	if tokens[i].kind == stmtWord && restoreDeviceWords[tokens[i].lower] {
		if i+2 >= len(tokens) || !isPunct(tokens[i+1], "=") || !restoreValueToken(tokens[i+2]) {
			return 0, false
		}
		return i + 3, true
	}
	if !restoreValueToken(tokens[i]) {
		return 0, false
	}
	return i + 1, true
}

func restoreValueToken(t stmtToken) bool {
	return t.kind == stmtWord || t.kind == stmtNumber || t.kind == stmtString
}

func restoreOptionTailComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) {
		return false
	}
	for ; i < len(tokens); i++ {
		t := tokens[i]
		if t.kind != stmtPunct {
			continue
		}
		if t.text == ";" {
			return true
		}
		if !restoreOptionPunct[t.text] {
			return false
		}
	}
	return true
}

// beginComplete reports whether text that starts with BEGIN is a complete
// transaction statement. A bare BEGIN is ordinary text and stays accepted.
func beginComplete(tokens []stmtToken) bool {
	end, ok := beginKindEnd(tokens)
	if !ok {
		return false
	}
	if hasWordAt(tokens, end, "with") {
		return beginWithMarkEnd(tokens, end+1)
	}
	if end < len(tokens) && (isIdent(tokens[end]) || isVariable(tokens[end])) {
		end++
	}
	if hasWordAt(tokens, end, "with") {
		return beginWithMarkEnd(tokens, end+1)
	}
	return statementEnds(tokens, end, nil, false)
}

func beginWithMarkEnd(tokens []stmtToken, i int) bool {
	if !hasWordAt(tokens, i, "mark") {
		return false
	}
	i++
	if i < len(tokens) && tokens[i].kind != stmtPunct {
		i++
	}
	return statementEnds(tokens, i, nil, false)
}

func beginKindEnd(tokens []stmtToken) (int, bool) {
	if len(tokens) < 2 || tokens[1].kind != stmtWord || !beginKinds[tokens[1].lower] {
		return 0, false
	}
	i := 2
	if hasWordAt(tokens, 1, "distributed") {
		if !hasWordAt(tokens, i, "transaction") {
			return 0, false
		}
		return i + 1, true
	}
	if hasWordAt(tokens, i, "transaction") || hasWordAt(tokens, i, "tran") {
		return i + 1, true
	}
	return i, true
}

// commitComplete reports whether text that starts with COMMIT is a complete
// transaction statement. A bare COMMIT is ordinary text and stays accepted.
func commitComplete(tokens []stmtToken) bool {
	if len(tokens) < 2 || tokens[1].kind != stmtWord {
		return false
	}
	switch tokens[1].lower {
	case "transaction", "tran":
		return commitNamedTail(tokens, 2)
	case "work":
		return commitTailEnd(tokens, 2)
	case "prepared":
		return len(tokens) > 2 && tokens[2].kind == stmtString && statementEnds(tokens, 3, nil, false)
	case "and":
		next, ok := commitChainEnd(tokens, 1)
		return ok && commitTailEnd(tokens, next)
	}
	return false
}

func commitNamedTail(tokens []stmtToken, i int) bool {
	if i < len(tokens) && commitNameAt(tokens, i) {
		i++
	}
	return commitTailEnd(tokens, i)
}

func commitNameAt(tokens []stmtToken, i int) bool {
	if !isIdent(tokens[i]) && !isVariable(tokens[i]) {
		return false
	}
	switch tokens[i].lower {
	case "and", "no", "release", "chain":
		return false
	}
	return true
}

func commitTailEnd(tokens []stmtToken, i int) bool {
	if hasWordAt(tokens, i, "and") {
		next, ok := commitChainEnd(tokens, i)
		if !ok {
			return false
		}
		i = next
	}
	if hasWordAt(tokens, i, "no") && hasWordAt(tokens, i+1, "release") {
		return statementEnds(tokens, i+2, nil, false)
	}
	if hasWordAt(tokens, i, "release") {
		return statementEnds(tokens, i+1, nil, false)
	}
	return statementEnds(tokens, i, nil, false)
}

func commitChainEnd(tokens []stmtToken, i int) (int, bool) {
	if !hasWordAt(tokens, i, "and") {
		return 0, false
	}
	i++
	if hasWordAt(tokens, i, "no") {
		i++
	}
	if !hasWordAt(tokens, i, "chain") {
		return 0, false
	}
	return i + 1, true
}

// lockComplete reports whether text that starts with LOCK is a complete
// LOCK TABLES or LOCK TABLE statement.
func lockComplete(tokens []stmtToken) bool {
	if len(tokens) < 3 || tokens[1].kind != stmtWord {
		return false
	}
	if tokens[1].isWord("tables") {
		return lockTablesComplete(tokens, 2)
	}
	if tokens[1].isWord("table") {
		return lockTableComplete(tokens, 2)
	}
	return lockShortComplete(tokens, 1)
}

func lockTablesComplete(tokens []stmtToken, i int) bool {
	for {
		end, ok := lockTableEntryEnd(tokens, i)
		if !ok {
			return false
		}
		i = end
		if hasWordAt(tokens, i, "nowait") {
			return statementEnds(tokens, i+1, nil, false)
		}
		if i < len(tokens) && isPunct(tokens[i], ",") {
			i++
			continue
		}
		return statementEnds(tokens, i, nil, false)
	}
}

func lockTableEntryEnd(tokens []stmtToken, i int) (int, bool) {
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return 0, false
	}
	i = lockAliasEnd(tokens, i+1)
	return lockModeEnd(tokens, i)
}

func lockAliasEnd(tokens []stmtToken, i int) int {
	if hasWordAt(tokens, i, "as") && i+1 < len(tokens) && isIdent(tokens[i+1]) {
		return i + 2
	}
	if i < len(tokens) && isIdent(tokens[i]) && !lockModeWords[tokens[i].lower] {
		return i + 1
	}
	return i
}

func lockModeEnd(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i, "low_priority") {
		if !hasWordAt(tokens, i+1, "write") {
			return 0, false
		}
		return i + 2, true
	}
	if hasWordAt(tokens, i, "read") {
		if hasWordAt(tokens, i+1, "local") {
			return i + 2, true
		}
		return i + 1, true
	}
	if hasWordAt(tokens, i, "write") {
		return i + 1, true
	}
	return 0, false
}

func lockTableComplete(tokens []stmtToken, i int) bool {
	end, ok := lockTableNamesEnd(tokens, i)
	if !ok {
		return false
	}
	if hasWordAt(tokens, end, "in") {
		end, ok = lockTableModeEnd(tokens, end+1)
		if !ok {
			return false
		}
	}
	if hasWordAt(tokens, end, "nowait") {
		end++
	}
	return statementEnds(tokens, end, nil, false)
}

func lockTableNamesEnd(tokens []stmtToken, i int) (int, bool) {
	start := i
	for {
		if hasWordAt(tokens, i, "only") {
			i++
		}
		if i >= len(tokens) || !isIdent(tokens[i]) {
			return 0, false
		}
		i++
		if i < len(tokens) && isPunct(tokens[i], "*") {
			i++
		}
		if i < len(tokens) && isPunct(tokens[i], ",") {
			i++
			continue
		}
		return i, i > start
	}
}

func lockTableModeEnd(tokens []stmtToken, i int) (int, bool) {
	if i >= len(tokens) || tokens[i].kind != stmtWord {
		return 0, false
	}
	for i < len(tokens) && tokens[i].kind == stmtWord {
		if tokens[i].lower == "mode" {
			return i + 1, true
		}
		i++
	}
	return 0, false
}

func lockShortComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return false
	}
	i++
	if !hasWordAt(tokens, i, "in") {
		return false
	}
	i, ok := lockTableModeEnd(tokens, i+1)
	if !ok {
		return false
	}
	if hasWordAt(tokens, i, "nowait") {
		i++
	}
	return statementEnds(tokens, i, nil, false)
}
