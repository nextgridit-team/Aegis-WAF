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
// A table name may be qualified, as in "db.members", and a select list of
// plain words counts when the clause behind it carries its operand or names
// a set (issue #777); a bare alias behind DELETE FROM, SELECT FROM or MERGE
// INTO counts only where a clause with its operand follows, so ordinary text
// such as "select a card from the deck where the ace is hidden" stays
// unread as a source with an alias.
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
	// midlineGrantPrivileges lists the privilege words a GRANT or REVOKE
	// statement accepts in its privilege list in the grammars of MySQL 8.4
	// and MariaDB, PostgreSQL 17 and SQL Server. A multi-word privilege is
	// read word by word, so every word of one is listed; the MySQL dynamic
	// privileges close the list. Rule 600151's grant alternation carries the
	// same words.
	midlineGrantPrivileges = wordSet(`
	access admin administer aggregate all allow_nonexistent_definer alter any application
	application_password_admin assembly asymmetric audit audit_abort_exempt audit_admin
	authenticate authentication_policy_admin availability backup backup_admin binding binlog
	binlog_admin binlog_encryption_admin bulk catalog certificate change checkpoint classification
	client clone_admin collection column configuration connect connection connection_admin
	contract control create create_spatial_reference_system credential data database databases
	dataspace ddl default definition delete drop encryption encryption_key_admin endpoint event
	exec execute external federated file firewall_admin firewall_exempt firewall_user
	flush_optimizer_costs flush_privileges flush_status flush_tables flush_user_resources format
	fulltext function governor grant group group_replication_admin group_replication_stream history
	impersonate index innodb_redo_log_archive innodb_redo_log_enable insert key kill library
	linked list lock log login maintain mask masking_dictionaries_admin master message monitor
	ndb_stored_user notification notifications only operations optimize_local_table option
	ownership password passwordless_user_admin performance persist_ro_variables_admin policy privilege
	privileges procedure process property proxy query queue read read_only receive references
	reload remote replay replica replication replication_applier replication_slave_admin resource
	resource_group_admin resource_group_user resources role role_admin route routine rule schema
	scoped script search securables security select send sensitive_variables_observer sensitivity
	sequence server service service_connection_admin session session_variables_admin set
	set_any_definer set_optimizer_costs set_user_id settings show show_routine showplan shutdown
	skip_query_rewrite slave source specification sql state stoplist subscribe super symmetric
	synonym system system_user system_variables_admin table table_encryption_admin tables
	tablespace take telemetry_log_admin temp temporary tp_connection_admin trace tracking transaction_gtid_tag trigger
	truncate type unmask unsafe update usage user version_token_admin view xa_recover_admin xml`)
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
// is a complete SQL statement under either reading of '#': a line comment, as
// MySQL reads it, or the start of a name, as SQL Server reads a temporary
// table. Either complete reading counts.
func completeStatement(text string) bool {
	for _, tokens := range statementTokenReadings(text) {
		if parseStatementTokens(text, tokens) {
			return true
		}
	}
	return false
}

// statementTokenReadings returns the token lists of a text under the comment
// reading and the name reading of '#', skipping a reading that cannot be
// tokenized.
func statementTokenReadings(text string) [][]stmtToken {
	readings := make([][]stmtToken, 0, 2)
	if tokens, ok := tokenizeStatement(text); ok {
		readings = append(readings, tokens)
	}
	if tokens, ok := tokenizeStatementHashNames(text); ok {
		readings = append(readings, tokens)
	}
	return readings
}

// parseStatementTokens reports whether tokens begin a complete SQL statement.
func parseStatementTokens(text string, tokens []stmtToken) bool {
	if len(tokens) == 0 || tokens[0].kind != stmtWord {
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
// the same line begins a complete statement. USE counts when it names a system
// database and SHUTDOWN only with WITH NOWAIT; a bare SHUTDOWN and DESC are not
// read mid-line: they only count at the start of a value.
func midlineCompleteStatement(text string) bool {
	word := strings.ToLower(nextWord.FindString(text))
	if word == "desc" {
		return false
	}
	if word == "shutdown" {
		return midlineShutdownNowaitComplete(text)
	}
	return completeStatement(text)
}

// midlineShutdownNowaitComplete reports whether SHUTDOWN behind words names
// WITH NOWAIT, the one form that cannot be an ordinary sentence.
func midlineShutdownNowaitComplete(text string) bool {
	for _, tokens := range statementTokenReadings(text) {
		if len(tokens) < 3 || !tokens[0].isWord("shutdown") || !hasWordAt(tokens, 1, "with") || !hasWordAt(tokens, 2, "nowait") {
			continue
		}
		if statementEnds(tokens, 3, nil, false) {
			return true
		}
	}
	return false
}

// statementTokenizer splits a text into statement tokens. hashNames selects
// the name reading of '#': when set, '#' begins a word, as SQL Server reads a
// temporary table named #t or ##t; otherwise '#' starts a line comment, as
// MySQL reads it.
type statementTokenizer struct {
	hashNames bool
}

// tokenizeStatement splits text into words, numbers, quoted strings and single
// punctuation marks, dropping whitespace and SQL comments. A '#' starts a line
// comment, as MySQL reads it.
func tokenizeStatement(text string) ([]stmtToken, bool) {
	return statementTokenizer{}.tokenize(text)
}

// tokenizeStatementHashNames tokenizes text with '#' kept as the first byte of
// a name, as SQL Server reads a temporary table named #t or ##t.
func tokenizeStatementHashNames(text string) ([]stmtToken, bool) {
	return statementTokenizer{hashNames: true}.tokenize(text)
}

func (t statementTokenizer) tokenize(text string) ([]stmtToken, bool) {
	var tokens []stmtToken
	gap := false
	for i := 0; i < len(text); {
		if isStatementSpace(text[i]) {
			gap = true
			i++
			continue
		}
		if end, ok := t.skipComment(text, i); ok {
			if end > len(text) {
				return nil, false
			}
			gap = true
			i = end
			continue
		}
		token, end, ok := t.nextToken(text, i)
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

func (t statementTokenizer) nextToken(text string, i int) (stmtToken, int, bool) {
	if t.hashNames && text[i] == '#' {
		end := scanHashName(text, i)
		return stmtToken{text: text[i:end], lower: strings.ToLower(text[i:end]), kind: stmtWord}, end, true
	}
	return nextStatementToken(text, i)
}

// scanHashName scans a name that begins with '#', such as #t or ##t.
func scanHashName(text string, i int) int {
	for i < len(text) && (isWordByte(text[i]) || text[i] == '#') {
		i++
	}
	return i
}

func isStatementSpace(b byte) bool {
	return b == ' ' || b == '	' || b == '\n' || b == '\r' || b == '\x0b' || b == '\f'
}

func (t statementTokenizer) skipComment(text string, i int) (int, bool) {
	if text[i] == '#' {
		if !t.hashNames {
			return skipToLineEnd(text, i), true
		}
		return i, false
	}
	switch text[i] {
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
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b == '@'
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

// isTableName reports whether a token can name a statement's table: an
// ordinary name or a table variable such as @temp.
func isTableName(t stmtToken) bool {
	return isIdent(t) || isVariable(t)
}

// tableNameEnd returns the index behind an optionally qualified name at i,
// such as members or db.members (issue #777), or -1 when no name is there.
func tableNameEnd(tokens []stmtToken, i int) int {
	if i >= len(tokens) || !isTableName(tokens[i]) {
		return -1
	}
	i++
	for i+1 < len(tokens) && isPunct(tokens[i], ".") && isTableName(tokens[i+1]) {
		i += 2
	}
	return i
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
	end := tableNameEnd(tokens, i)
	if end < 0 {
		return 0, "", false
	}
	return end, object, true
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
	i := tableNameEnd(tokens, 2)
	if i < 0 || i >= len(tokens) || tokens[i].kind != stmtWord || !alterActions[tokens[i].lower] {
		return false
	}
	return len(tokens) > i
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
	i = tableNameEnd(tokens, i)
	if i < 0 {
		return false
	}
	return statementEnds(tokens, i, dropClauses, true)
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
	if len(tokens) < 3 || !hasWordAt(tokens, 1, "table") {
		return false
	}
	i := tableNameEnd(tokens, 2)
	if i < 0 {
		return false
	}
	return statementEnds(tokens, i, nil, false)
}

func deleteComplete(tokens []stmtToken) bool {
	if len(tokens) < 3 || !hasWordAt(tokens, 1, "from") {
		return false
	}
	i := deleteSourceEnd(tokens, 2)
	if i < 0 {
		return false
	}
	if hasWordAt(tokens, i, "where") {
		return conditionComplete(tokens, i+1)
	}
	return statementEnds(tokens, i, deleteClauses, false)
}

// deleteSourceEnd returns the index behind the name behind FROM and its
// optional alias, or -1 when no name is there. A bare alias counts only in
// front of WHERE with a comparison operand (issue #777), so ordinary text
// such as "delete from the shelf where the label is missing" does not read
// as a table with an alias.
func deleteSourceEnd(tokens []stmtToken, i int) int {
	end := tableNameEnd(tokens, i)
	if end < 0 {
		return -1
	}
	if end+1 < len(tokens) && isIdent(tokens[end]) && hasWordAt(tokens, end+1, "where") && tailConditionComplete(tokens, end+2) {
		return end + 1
	}
	return end
}

// conditionComplete reports whether a WHERE or ON clause behind its keyword
// compares an operand. A clause word alone is not complete.
func conditionComplete(tokens []stmtToken, i int) bool {
	for ; i < len(tokens); i++ {
		t := tokens[i]
		if t.kind == stmtPunct {
			if comparisonOperatorEnd(tokens, i) >= 0 {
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

// comparisonOperatorEnd returns the index of the last token of the comparison
// operator at i, or -1 when tokens[i] does not begin one. A bare "!" is no
// operator; only "!=" is.
func comparisonOperatorEnd(tokens []stmtToken, i int) int {
	t := tokens[i]
	if t.kind != stmtPunct {
		return -1
	}
	switch t.text {
	case "=", "<", ">":
		return i
	case "!":
		if i+1 < len(tokens) && isPunct(tokens[i+1], "=") {
			return i + 1
		}
	}
	return -1
}

func insertComplete(tokens []stmtToken) bool {
	i := 1
	if hasWordAt(tokens, i, "into") {
		i++
	}
	i = tableNameEnd(tokens, i)
	if i < 0 {
		return false
	}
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
	if len(tokens) < 6 || !isTableName(tokens[1]) {
		return false
	}
	i := updateTargetEnd(tokens)
	if i < 0 || i+3 >= len(tokens) || !isIdent(tokens[i+1]) {
		return false
	}
	column := updateColumnEnd(tokens, i+1)
	if column < 0 || column+1 >= len(tokens) || !isPunct(tokens[column], "=") || !isValueToken(tokens[column+1]) {
		return false
	}
	i = column + 2
	if hasWordAt(tokens, i, "where") {
		return conditionComplete(tokens, i+1)
	}
	return statementEnds(tokens, i, updateClauses, true)
}

// updateTargetEnd returns the index of SET behind the table and its optional
// alias, or -1 when SET is missing. SQL accepts `table alias SET` and
// `table AS alias SET`, and the table name may be qualified (issue #777).
func updateTargetEnd(tokens []stmtToken) int {
	i := tableNameEnd(tokens, 1)
	if i < 0 {
		return -1
	}
	if hasWordAt(tokens, i, "set") {
		return i
	}
	if hasWordAt(tokens, i, "as") {
		i++
	}
	if i >= len(tokens) || !isIdent(tokens[i]) || !hasWordAt(tokens, i+1, "set") {
		return -1
	}
	return i + 1
}

// updateColumnEnd returns the index behind a column name, which may carry a
// table or alias prefix, or -1 when no name is there.
func updateColumnEnd(tokens []stmtToken, i int) int {
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return -1
	}
	i++
	for i+1 < len(tokens) && isPunct(tokens[i], ".") && isIdent(tokens[i+1]) {
		i += 2
	}
	return i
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
		return u > 0 && selectNoFromListPlain(list[:u]) && unionTailComplete(list[u:])
	}
	return selectNoFromListComplete(list)
}

// selectNoFromListComplete reports whether a select list without FROM is
// complete: comma-separated literals, variables, dotted names or function calls,
// with at least one item that marks the list as SQL rather than ordinary words,
// and a clause behind it only with its operand. A list of plain words also
// counts when the clause behind it carries a comparison operand or names a
// set clause (issue #777): the clause, not an item, then marks the text as
// SQL. A function call must have its parenthesis attached to the name, as a
// database reads a built-in function.
func selectNoFromListComplete(list []stmtToken) bool {
	ok, marked, end := selectNoFromListScan(list)
	if !ok {
		return false
	}
	if end == len(list) {
		return marked
	}
	if marked {
		return selectNoFromTailComplete(list, end)
	}
	return selectNoFromPlainTailComplete(list, end)
}

// selectPlainTailChecks validates the clause word behind a select list of
// plain words without FROM: only a clause that carries its operand or names
// a set counts. An AS alias or INTO tail does not, because those clauses
// read like ordinary sentences.
var selectPlainTailChecks map[string]func([]stmtToken, int) bool

func init() {
	selectPlainTailChecks = map[string]func([]stmtToken, int) bool{
		"where":     tailConditionAfter,
		"having":    tailConditionAfter,
		"order":     selectOrderByAfter,
		"group":     selectOrderByAfter,
		"limit":     selectLimitAfter,
		"offset":    selectLimitAfter,
		"for":       selectForAfter,
		"union":     selectSetAfter,
		"intersect": selectSetAfter,
		"except":    selectSetAfter,
	}
}

// selectNoFromPlainTailComplete reports whether the clause behind a select
// list of plain words carries its operand or names a set, so a clause word
// alone, an alias or an ordinary word behind the list does not count.
func selectNoFromPlainTailComplete(list []stmtToken, at int) bool {
	t := list[at]
	if t.kind != stmtWord {
		return false
	}
	check := selectPlainTailChecks[t.lower]
	return check != nil && check(list, at)
}

// selectNoFromListPlain reports whether a select list without FROM is valid
// when a set clause behind it, such as UNION, marks the query as SQL.
func selectNoFromListPlain(list []stmtToken) bool {
	ok, _, end := selectNoFromListScan(list)
	if !ok {
		return false
	}
	return end == len(list) || selectNoFromTailComplete(list, end)
}

// selectNoFromListScan validates the items of a select list without FROM up to
// the first clause behind it, returning whether every item is valid, whether
// one item is SQL-shaped, and the index where the list ends.
func selectNoFromListScan(list []stmtToken) (bool, bool, int) {
	if len(list) == 0 {
		return false, false, 0
	}
	marked := false
	end := topLevelSelectTail(list)
	for start := 0; start < end; {
		itemEnd := topLevelComma(list[:end], start)
		item := list[start:itemEnd]
		if !selectNoFromItemValid(item) {
			return false, false, 0
		}
		if selectNoFromItemMarked(item) {
			marked = true
		}
		start = itemEnd + 1
	}
	return true, marked, end
}

// selectForOperands are the words that can follow FOR in a select without
// FROM.
var selectForOperands = wordSet(`xml json browse update share`)

// selectIsOperands are the words that can follow IS in a select condition.
var selectIsOperands = wordSet(`null true false unknown not`)

// selectNoFromClauseChecks validates the clause word behind a select list
// without FROM and its operand.
var selectNoFromClauseChecks map[string]func([]stmtToken, int) bool

func init() {
	selectNoFromClauseChecks = map[string]func([]stmtToken, int) bool{
		"where":     tailConditionAfter,
		"having":    tailConditionAfter,
		"order":     selectOrderByAfter,
		"group":     selectOrderByAfter,
		"limit":     selectLimitAfter,
		"offset":    selectLimitAfter,
		"for":       selectForAfter,
		"as":        selectAsAfter,
		"into":      selectIntoAfter,
		"union":     selectSetAfter,
		"intersect": selectSetAfter,
		"except":    selectSetAfter,
	}
}

// selectNoFromTailComplete reports whether the clause behind a select list
// without FROM carries its own operand, so a clause word alone or an ordinary
// word behind it does not complete the statement.
func selectNoFromTailComplete(list []stmtToken, at int) bool {
	t := list[at]
	if t.kind == stmtPunct {
		return t.text == ";"
	}
	if t.kind != stmtWord {
		return false
	}
	check := selectNoFromClauseChecks[t.lower]
	return check != nil && check(list, at)
}

// tailConditionAfter validates the condition behind WHERE or HAVING.
func tailConditionAfter(list []stmtToken, at int) bool {
	return tailConditionComplete(list, at+1)
}

// selectOrderByAfter requires ORDER BY or GROUP BY with a column behind it.
func selectOrderByAfter(list []stmtToken, at int) bool {
	return hasWordAt(list, at+1, "by") && at+2 < len(list)
}

// selectLimitAfter requires LIMIT or OFFSET with a number or variable behind
// it.
func selectLimitAfter(list []stmtToken, at int) bool {
	return at+1 < len(list) && (list[at+1].kind == stmtNumber || isVariable(list[at+1]) || list[at+1].isWord("all"))
}

// selectForAfter requires FOR with a locking or format word behind it.
func selectForAfter(list []stmtToken, at int) bool {
	return at+1 < len(list) && list[at+1].kind == stmtWord && selectForOperands[list[at+1].lower]
}

// selectAsAfter validates an AS alias tail.
func selectAsAfter(list []stmtToken, at int) bool {
	return selectAliasTailComplete(list, at+1)
}

// selectIntoAfter validates an INTO tail.
func selectIntoAfter(list []stmtToken, at int) bool {
	return selectIntoTailComplete(list, at+1)
}

// selectSetAfter validates a UNION, INTERSECT or EXCEPT tail.
func selectSetAfter(list []stmtToken, at int) bool {
	return unionTailComplete(list[at:])
}

// selectAliasTailComplete reports whether AS names one alias that ends the
// text, as an aliased select item does.
func selectAliasTailComplete(list []stmtToken, i int) bool {
	if i >= len(list) || !isIdent(list[i]) {
		return false
	}
	i++
	return i == len(list) || isPunct(list[i], ";") && i+1 == len(list)
}

// selectIntoTailComplete reports whether INTO carries a variable list, an
// OUTFILE or DUMPFILE string, or one table name that ends the text.
func selectIntoTailComplete(list []stmtToken, i int) bool {
	if i >= len(list) {
		return false
	}
	t := list[i]
	if t.isWord("outfile") || t.isWord("dumpfile") {
		return i+2 == len(list) && list[i+1].kind == stmtString
	}
	if isVariable(t) {
		return selectIntoTailVars(list, i)
	}
	return isIdent(t) && i+1 == len(list)
}

// selectIntoTailVars reports whether the tail is a comma-separated list of
// variables.
func selectIntoTailVars(list []stmtToken, i int) bool {
	for i < len(list) {
		if !isVariable(list[i]) {
			return false
		}
		i++
		if i == len(list) {
			return true
		}
		if !isPunct(list[i], ",") {
			return false
		}
		i++
	}
	return false
}

// tailConditionComplete reports whether a condition behind WHERE or HAVING
// compares an operand, so ordinary words behind the clause word do not count.
func tailConditionComplete(list []stmtToken, at int) bool {
	for j := at; j < len(list); j++ {
		if tailComparisonAt(list, at, j) {
			return true
		}
	}
	return false
}

// tailComparisonAt reports whether the token at j compares an operand in a
// condition that began at at.
func tailComparisonAt(list []stmtToken, at, j int) bool {
	t := list[j]
	if t.kind == stmtPunct {
		end := comparisonOperatorEnd(list, j)
		return j > at && end >= 0 && end+1 < len(list)
	}
	return t.kind == stmtWord && j > at && comparisonWords[t.lower] && tailComparisonOperand(list, j)
}

// tailComparisonOperand reports whether a comparison word has the operand SQL
// requires behind it.
func tailComparisonOperand(list []stmtToken, i int) bool {
	if i+1 >= len(list) {
		return false
	}
	next := list[i+1]
	switch list[i].lower {
	case "is":
		return next.kind == stmtWord && selectIsOperands[next.lower]
	case "in", "like", "regexp", "rlike", "similar":
		return next.kind == stmtWord || next.kind == stmtNumber || next.kind == stmtString || next.kind == stmtPunct
	case "between":
		return tailBetweenOperand(list, i+1)
	case "exists":
		return isPunct(next, "(")
	}
	return false
}

// tailBetweenOperand reports whether BETWEEN is followed by a value, AND and a
// second value.
func tailBetweenOperand(list []stmtToken, i int) bool {
	for j := i + 1; j+1 < len(list); j++ {
		if hasWordAt(list, j, "and") {
			return true
		}
	}
	return false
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
		return singleNoFromSelectToken(item[0])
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
	end := selectSourceEnd(tokens, i)
	if end < 0 {
		return false
	}
	if hasWordAt(tokens, end, "where") {
		return conditionComplete(tokens, end+1)
	}
	return statementEnds(tokens, end, selectClauses, false)
}

// selectSourceEnd returns the index behind the source name behind FROM and
// its optional alias, or -1 when no name is there. A bare alias counts only
// in front of WHERE with a comparison operand (issue #777), so ordinary text
// such as "select a card from the deck where the ace is hidden" does not
// read as a source with an alias.
func selectSourceEnd(tokens []stmtToken, i int) int {
	end := tableNameEnd(tokens, i)
	if end < 0 {
		return -1
	}
	if end+1 < len(tokens) && isIdent(tokens[end]) && hasWordAt(tokens, end+1, "where") && tailConditionComplete(tokens, end+2) {
		return end + 1
	}
	return end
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

// singleNoFromSelectToken is a select item without FROM. A star needs a FROM
// clause, so it does not mark a select list without one as complete.
func singleNoFromSelectToken(t stmtToken) bool {
	return t.kind == stmtWord || t.kind == stmtNumber || t.kind == stmtString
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
			return selectNoFromListPlain(list)
		}
		if u == 0 || !selectNoFromListPlain(list[:u]) {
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
		end, ok := grantGranteeListEnd(tokens, i+1)
		return ok && grantClauseEnds(tokens, end)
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
	end, ok := grantGranteeListEnd(tokens, to+1)
	if !ok {
		return false
	}
	return grantClauseEnds(tokens, end)
}

// grantGranteeListEnd returns the end of the grantees behind TO: one or more
// comma-separated names or quoted names, each optionally host-qualified as
// 'user'@'host' or user@host, and each optionally followed by the IDENTIFIED
// clause MySQL and MariaDB document for a grantee.
func grantGranteeListEnd(tokens []stmtToken, i int) (int, bool) {
	end, ok := grantGranteeEnd(tokens, i)
	if !ok {
		return 0, false
	}
	for end < len(tokens) {
		if hasWordAt(tokens, end, "identified") {
			if end, ok = grantIdentifiedEnd(tokens, end); !ok {
				return 0, false
			}
		}
		if end >= len(tokens) || !isPunct(tokens[end], ",") {
			break
		}
		if end, ok = grantGranteeEnd(tokens, end+1); !ok {
			return 0, false
		}
	}
	return end, true
}

// grantGranteeEnd returns the end of one grantee: the GROUP keyword of a
// role specification before a name or quoted name, or a name or quoted name
// alone, optionally followed by @ and a second name or quoted name.
func grantGranteeEnd(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i, "group") && i+1 < len(tokens) && isIdent(tokens[i+1]) {
		i++ // the group keyword of a role specification before the name
	}
	if i >= len(tokens) || tokens[i].kind != stmtString && !isIdent(tokens[i]) {
		return 0, false
	}
	name := tokens[i]
	i++
	if name.kind == stmtWord && strings.HasSuffix(name.text, "@") {
		// an unquoted user part carries its host separator; its host follows
		if !isGranteeHost(tokens, i) {
			return 0, false
		}
		return i + 1, true
	}
	return grantGranteeHostEnd(tokens, i)
}

// isGranteeHost reports whether tokens[i] can be the host of a grantee: a
// name, a quoted name or the any-host sign %.
func isGranteeHost(tokens []stmtToken, i int) bool {
	if i >= len(tokens) {
		return false
	}
	t := tokens[i]
	return t.kind == stmtString || isIdent(t) || isPunct(t, "%")
}

// grantGranteeHostEnd returns the end of one grantee behind its name: the
// name's end, or the end of a host behind @, written as 'user'@'host' or
// user@host.
func grantGranteeHostEnd(tokens []stmtToken, i int) (int, bool) {
	if i >= len(tokens) || tokens[i].kind != stmtWord || !strings.HasPrefix(tokens[i].text, "@") {
		return i, true
	}
	if tokens[i].text != "@" {
		return i + 1, true
	}
	if !isGranteeHost(tokens, i+1) {
		return 0, false
	}
	return i + 2, true
}

// grantClauseEnds reports whether only a clause the supported databases
// document behind the grantees, a semicolon or the end of the value follows
// the statement. Every clause reads its own operand, so an ordinary
// continuation behind the grantees does not read as a clause and the text
// keeps the sentence confirmation.
func grantClauseEnds(tokens []stmtToken, i int) bool {
	for i < len(tokens) {
		if isPunct(tokens[i], ";") {
			return true
		}
		end, ok := grantClauseEnd(tokens, i)
		if !ok {
			return false
		}
		i = end
	}
	return true
}

// grantClauseEnd returns the end of one clause behind the grantees: the
// options behind WITH, the grantor clause behind AS, the grantor clause
// behind GRANTED BY, or the tls options behind REQUIRE.
func grantClauseEnd(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i, "with") {
		return grantWithEnd(tokens, i)
	}
	if hasWordAt(tokens, i, "as") {
		return grantGrantorEnd(tokens, i)
	}
	if hasWordAt(tokens, i, "granted") {
		return grantGrantedByEnd(tokens, i)
	}
	if hasWordAt(tokens, i, "require") {
		return grantRequireEnd(tokens, i)
	}
	return 0, false
}

// grantResourceOptions are the resource options MySQL and MariaDB document
// behind WITH, each naming a number.
var grantResourceOptions = wordSet(`max_queries_per_hour max_updates_per_hour max_connections_per_hour max_user_connections max_statement_time`)

// grantWithEnd returns the end of the options behind WITH: the grant option,
// the role-admin option of MariaDB role grants, or the resource options, one
// or more of them behind one WITH as MySQL and MariaDB read them, and the
// role membership options of PostgreSQL role grants as a comma-separated
// list behind one WITH as its grammar reads them.
func grantWithEnd(tokens []stmtToken, i int) (int, bool) {
	i++ // behind with
	read := 0
	for i < len(tokens) {
		next, ok := grantWithOptionEnd(tokens, i)
		if !ok {
			break
		}
		i = next
		read++
		if i < len(tokens) && isPunct(tokens[i], ",") {
			if _, ok := grantWithOptionEnd(tokens, i+1); !ok {
				break // a trailing comma joins no further option
			}
			i++
		}
	}
	if read == 0 {
		return 0, false
	}
	return i, true
}

// grantWithOptionEnd returns the end of one option behind WITH: the grant
// option, a role option of a role grant with its fixed value word (the
// admin, inherit and set options), or one resource option with its number.
func grantWithOptionEnd(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i, "grant") && hasWordAt(tokens, i+1, "option") {
		return i + 2, true
	}
	for _, word := range []string{"admin", "inherit", "set"} {
		if hasWordAt(tokens, i, word) && roleOptionValueAt(tokens, i+1) {
			return i + 2, true
		}
	}
	if i < len(tokens) && tokens[i].kind == stmtWord && grantResourceOptions[tokens[i].lower] {
		if i+1 >= len(tokens) || tokens[i+1].kind != stmtNumber {
			return 0, false
		}
		return i + 2, true
	}
	return 0, false
}

// roleOptionValueAt reports whether tokens[i] is one of the fixed value
// words a role option of a role grant carries.
func roleOptionValueAt(tokens []stmtToken, i int) bool {
	for _, word := range []string{"option", "true", "false"} {
		if hasWordAt(tokens, i, word) {
			return true
		}
	}
	return false
}

// grantGrantorEnd returns the end of the grantor clause behind AS: one name
// or quoted name, a bracketed name as SQL Server writes it, or a name with
// domain parts, and the role list MySQL 8 reads behind WITH ROLE.
func grantGrantorEnd(tokens []stmtToken, i int) (int, bool) {
	i++
	if i >= len(tokens) {
		return 0, false
	}
	if isPunct(tokens[i], "[") {
		end := i + 1
		for end < len(tokens) && !isPunct(tokens[end], "]") {
			end++
		}
		if end == i+1 || end >= len(tokens) {
			return 0, false
		}
		i = end + 1
	} else {
		if !isIdent(tokens[i]) {
			return 0, false
		}
		i = grantDomainNameEnd(tokens, i+1)
	}
	if hasWordAt(tokens, i, "with") && hasWordAt(tokens, i+1, "role") {
		return grantRoleListEnd(tokens, i+2)
	}
	return i, true
}

// grantDomainNameEnd returns the end of a name with domain parts, as a
// grantor such as domain\user is written.
func grantDomainNameEnd(tokens []stmtToken, i int) int {
	for i+1 < len(tokens) && isPunct(tokens[i], "\\") && isIdent(tokens[i+1]) {
		i += 2
	}
	return i
}

// grantGrantedByEnd returns the end of the grantor clause behind GRANTED BY:
// one name or quoted name in the spellings the grantee reader accepts, the
// same principal reader the REVOKE grammar carries behind FROM.
func grantGrantedByEnd(tokens []stmtToken, i int) (int, bool) {
	if !hasWordAt(tokens, i+1, "by") {
		return 0, false
	}
	return grantGranteeEnd(tokens, i+2)
}

// grantRequireEnd returns the end of the tls options behind REQUIRE: NONE
// alone, or one or more of the option words, each reading its own operand,
// joined by AND as MySQL and MariaDB read them.
func grantRequireEnd(tokens []stmtToken, i int) (int, bool) {
	i++ // behind require
	if hasWordAt(tokens, i, "none") {
		return i + 1, true
	}
	read := 0
	for i < len(tokens) {
		next, ok := grantRequireOptionEnd(tokens, i)
		if !ok {
			break
		}
		i = next
		read++
		if hasWordAt(tokens, i, "and") {
			if _, ok := grantRequireOptionEnd(tokens, i+1); !ok {
				break // a trailing and joins no further option
			}
			i++
		}
	}
	if read == 0 {
		return 0, false
	}
	return i, true
}

// grantRequireOptionEnd returns the end of one tls option behind REQUIRE:
// one of the fixed words, or ISSUER, SUBJECT or CIPHER with its string.
func grantRequireOptionEnd(tokens []stmtToken, i int) (int, bool) {
	for _, word := range []string{"ssl", "x509"} {
		if hasWordAt(tokens, i, word) {
			return i + 1, true
		}
	}
	for _, word := range []string{"issuer", "subject", "cipher"} {
		if hasWordAt(tokens, i, word) {
			if i+1 >= len(tokens) || tokens[i+1].kind != stmtString {
				return 0, false
			}
			return i + 2, true
		}
	}
	return 0, false
}

// grantRoleListEnd returns the end of the role list behind WITH ROLE: one of
// the fixed words DEFAULT, NONE and ALL, ALL EXCEPT a list of names, or a
// list of names.
func grantRoleListEnd(tokens []stmtToken, i int) (int, bool) {
	for _, word := range []string{"default", "none", "all"} {
		if hasWordAt(tokens, i, word) {
			i++
			if word == "all" && hasWordAt(tokens, i, "except") {
				return grantNameListEnd(tokens, i+1)
			}
			return i, true
		}
	}
	return grantNameListEnd(tokens, i)
}

// grantNameListEnd returns the end of a comma-separated list of names.
func grantNameListEnd(tokens []stmtToken, i int) (int, bool) {
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return 0, false
	}
	i++
	for i < len(tokens) && isPunct(tokens[i], ",") {
		if i+1 >= len(tokens) || !isIdent(tokens[i+1]) {
			return 0, false
		}
		i += 2
	}
	return i, true
}

// grantIdentifiedEnd returns the end of the IDENTIFIED clause a grantee can
// carry: IDENTIFIED BY one string, with the password-hash word MariaDB
// documents, or IDENTIFIED VIA or WITH the authentication rules MariaDB
// documents, each naming a plugin with its optional argument.
func grantIdentifiedEnd(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i+1, "by") {
		return grantIdentifiedByEnd(tokens, i)
	}
	if !hasWordAt(tokens, i+1, "via") && !hasWordAt(tokens, i+1, "with") {
		return 0, false
	}
	return grantAuthRulesEnd(tokens, i+2)
}

// grantIdentifiedByEnd returns the end of IDENTIFIED BY: the optional
// password-hash word MariaDB documents and one string.
func grantIdentifiedByEnd(tokens []stmtToken, i int) (int, bool) {
	i += 2
	if hasWordAt(tokens, i, "password") {
		i++
	}
	if i >= len(tokens) || tokens[i].kind != stmtString {
		return 0, false
	}
	return i + 1, true
}

// grantAuthRulesEnd returns the end of the authentication rules behind
// IDENTIFIED VIA or WITH: one or more rules joined by OR, each naming a
// plugin with its optional argument.
func grantAuthRulesEnd(tokens []stmtToken, i int) (int, bool) {
	for {
		if i >= len(tokens) || !isIdent(tokens[i]) {
			return 0, false
		}
		i++
		if hasWordAt(tokens, i, "by") || hasWordAt(tokens, i, "as") || hasWordAt(tokens, i, "using") {
			var ok bool
			if i, ok = grantPluginArgumentEnd(tokens, i+1); !ok {
				return 0, false
			}
		}
		if !hasWordAt(tokens, i, "or") {
			return i, true
		}
		i++
	}
}

// grantPluginArgumentEnd returns the end of an authentication plugin's
// argument: one string, or the parenthesised password form MariaDB documents.
func grantPluginArgumentEnd(tokens []stmtToken, i int) (int, bool) {
	if i < len(tokens) && tokens[i].kind == stmtString {
		return i + 1, true
	}
	if hasWordAt(tokens, i, "password") && i+3 < len(tokens) &&
		isPunct(tokens[i+1], "(") && tokens[i+2].kind == stmtString && isPunct(tokens[i+3], ")") {
		return i + 4, true
	}
	return 0, false
}

func execComplete(tokens []stmtToken) bool {
	i := 1
	if i < len(tokens) && isPunct(tokens[i], "(") {
		end, ok := skipParen(tokens, i)
		if !ok {
			return false
		}
		if !execTargetComplete(tokens[i+1 : end-1]) {
			return false
		}
		return statementEnds(tokens, end, nil, false)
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

// execTargetComplete reports whether a parenthesised EXEC target is a string,
// a variable, a system procedure or a qualified name.
func execTargetComplete(tokens []stmtToken) bool {
	if len(tokens) == 0 {
		return false
	}
	t := tokens[0]
	if t.kind == stmtString {
		return execStringEnds(tokens, 1)
	}
	if isVariable(t) {
		return true
	}
	if t.kind != stmtWord {
		return false
	}
	return execSystemName(t.lower) || execQualified(tokens, 0)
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
	i = mergeTargetEnd(tokens, i)
	if i < 0 || !hasWordAt(tokens, i, "using") || i+2 >= len(tokens) {
		return false
	}
	on := topLevelWord(tokens, i+2, "on")
	return on > i+1 && on+1 < len(tokens) && conditionComplete(tokens, on+1)
}

// mergeTargetEnd returns the index behind the MERGE target and its optional
// alias, or -1 when no name is there. A bare alias counts only in front of
// USING (issue #777), so ordinary text such as "merge into lane 2 using
// your mirrors" does not read as a target with an alias.
func mergeTargetEnd(tokens []stmtToken, i int) int {
	end := tableNameEnd(tokens, i)
	if end < 0 {
		return -1
	}
	if hasWordAt(tokens, end, "as") && end+1 < len(tokens) && isIdent(tokens[end+1]) {
		return end + 2
	}
	if end+1 < len(tokens) && isIdent(tokens[end]) && hasWordAt(tokens, end+1, "using") {
		return end + 1
	}
	return end
}

func backupComplete(tokens []stmtToken) bool {
	if len(tokens) < 5 || !hasWordAt(tokens, 1, "database") && !hasWordAt(tokens, 1, "log") {
		return false
	}
	i := tableNameEnd(tokens, 2)
	if i < 0 || !hasWordAt(tokens, i, "to") {
		return false
	}
	return len(tokens) > i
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
	if len(tokens) < 5 || !hasWordAt(tokens, 1, "table") {
		return false
	}
	from := tableNameEnd(tokens, 2)
	if from < 0 || !hasWordAt(tokens, from, "to") {
		return false
	}
	to := tableNameEnd(tokens, from+1)
	if to < 0 {
		return false
	}
	return statementEnds(tokens, to, nil, true)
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
