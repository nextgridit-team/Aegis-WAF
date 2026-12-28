package app

import (
	"strings"
)

// Statements of the verbs that are also ordinary words (issue #662): SET,
// REVOKE, RESTORE, BEGIN, COMMIT and LOCK. Each verb needs its own
// completeness rule so that an ordinary sentence such as "set it to 5" or
// "commit them after review" stays accepted while a complete statement
// behind a semicolon keeps its weight. A bare BEGIN or COMMIT, and a bare
// LOCK of a table name with no mode word, are ordinary text and are
// documented limits.

var (
	// setScopes are the optional scope words of a SET statement.
	setScopes = wordSet(`session global local persist persist_only`)
	// setToggleOptions are the SQL Server SET options that take ON or OFF.
	setToggleOptions = wordSet(`ansi_defaults ansi_null_dflt_off ansi_null_dflt_on ansi_nulls ansi_padding ansi_warnings arithabort arithignore concat_null_yields_null cursor_close_on_commit fmtonly forceplan implicit_transactions nocount noexec numeric_roundabort parseonly quoted_identifier remote_proc_transactions showplan_all showplan_text showplan_xml xact_abort`)
	// setValueOptions are the SQL Server SET options that take one value.
	setValueOptions = wordSet(`context_info datefirst dateformat deadlock_priority language lock_timeout query_governor_cost_limit rowcount textsize`)
	// setToParameters are the PostgreSQL parameters whose SET accepts TO. A
	// dotted name is accepted as a custom parameter; any other name with TO is
	// ordinary English ("set it to 5").
	setToParameters = wordSet(`application_name archive_mode autovacuum bytea_output check_function_bodies client_encoding client_min_messages constraint_exclusion cpu_tuple_cost cursor_tuple_fraction datestyle default_table_access_method default_tablespace default_transaction_deferrable default_transaction_isolation default_transaction_read_only effective_cache_size enable_seqscan escape_string_warning exit_on_error extra_float_digits from_collapse_limit geqo gin_fuzzy_search_limit gin_pending_list_limit idle_in_transaction_session_timeout idle_session_timeout intervalstyle jit join_collapse_limit lc_messages lc_monetary lc_numeric lc_time listen_addresses lock_timeout log_destination log_min_duration_statement log_statement logging_collector maintenance_work_mem max_connections max_locks_per_transaction max_parallel_workers_per_gather max_pred_locks_per_transaction md5_password_warnings password_encryption plan_cache_mode port quote_all_identifiers random_page_cost recovery_target_timeline row_security search_path seed server_encoding session_preload_libraries session_replication_role shared_buffers shared_preload_libraries standard_conforming_strings statement_timeout ssl superuser_reserved_connections synchronous_commit temp_tablespaces timezone timezone_abbreviations track_activities track_counts transaction_isolation transaction_read_only transaction_timeout unix_socket_directories update_process_title vacuum_cost_limit wal_compression wal_level wal_sync_method work_mem xmloption`)
	// setValuePunct are the punctuation marks an assignment value can hold.
	setValuePunct = map[string]bool{`+`: true, `-`: true, `*`: true, `/`: true, `%`: true, `.`: true}
	// setOffsetWords are the keywords SQL Server SET OFFSETS accepts.
	setOffsetWords = wordSet(`select from order compute table procedure statement param execute`)
	// setFipsLevels are the levels SQL Server SET FIPS_FLAGGER accepts.
	setFipsLevels = wordSet(`entry intermediate full off`)
)

// setKeywordParsers are the SET statements that begin with a keyword rather
// than an assignment.
var setKeywordParsers = map[string]func([]stmtToken, int) bool{
	"names":           setNamesComplete,
	"charset":         setOperandEnd,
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
	"offsets":         setOffsetsComplete,
	"fips_flagger":    setFipsFlaggerComplete,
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

// setOffsetsComplete reads SET OFFSETS keyword_list { ON | OFF }.
func setOffsetsComplete(tokens []stmtToken, i int) bool {
	start := i
	for i < len(tokens) {
		if i > start && isPunct(tokens[i], ",") {
			i++
			continue
		}
		if tokens[i].kind == stmtWord && setOffsetWords[tokens[i].lower] {
			i++
			continue
		}
		break
	}
	if i == start {
		return false
	}
	return setToggleComplete(tokens, i)
}

// setFipsFlaggerComplete reads SET FIPS_FLAGGER { level | OFF }.
func setFipsFlaggerComplete(tokens []stmtToken, i int) bool {
	if i >= len(tokens) {
		return false
	}
	t := tokens[i]
	level := t.lower
	if t.kind == stmtString {
		level = strings.Trim(t.lower, "'\"")
	}
	if t.kind != stmtWord && t.kind != stmtString {
		return false
	}
	if !setFipsLevels[level] {
		return false
	}
	return statementEnds(tokens, i+1, nil, false)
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
	if hasWordAt(tokens, i, "snapshot") {
		if i+1 >= len(tokens) || tokens[i+1].kind != stmtString {
			return false
		}
		return statementEnds(tokens, i+2, nil, false)
	}
	end, ok := transactionModesEnd(tokens, i)
	if !ok {
		return false
	}
	return statementEnds(tokens, end, nil, false)
}

func setTimeZoneComplete(tokens []stmtToken, i int) bool {
	if !hasWordAt(tokens, i, "zone") {
		return false
	}
	i++
	if hasWordAt(tokens, i, "local") || hasWordAt(tokens, i, "default") {
		return statementEnds(tokens, i+1, nil, false)
	}
	if end, ok := setTimeZoneValueEnd(tokens, i); ok {
		return statementEnds(tokens, end, nil, false)
	}
	return false
}

func setTimeZoneValueEnd(tokens []stmtToken, i int) (int, bool) {
	if i >= len(tokens) {
		return 0, false
	}
	if tokens[i].kind == stmtString || tokens[i].kind == stmtNumber {
		return i + 1, true
	}
	return setTimeZoneOtherEnd(tokens, i)
}

func setTimeZoneOtherEnd(tokens []stmtToken, i int) (int, bool) {
	if (isPunct(tokens[i], "-") || isPunct(tokens[i], "+")) && i+1 < len(tokens) && tokens[i+1].kind == stmtNumber {
		return i + 2, true
	}
	if hasWordAt(tokens, i, "interval") && i+1 < len(tokens) && tokens[i+1].kind == stmtString {
		return setTimeZoneIntervalEnd(tokens, i+2), true
	}
	return 0, false
}

func setTimeZoneIntervalEnd(tokens []stmtToken, i int) int {
	if hasWordAt(tokens, i, "hour") && hasWordAt(tokens, i+1, "to") && hasWordAt(tokens, i+2, "minute") {
		return i + 3
	}
	return i
}

// setDefaultRoleComplete reads the MySQL SET DEFAULT ROLE statement: NONE, ALL
// or a role list, then TO a user list.
func setDefaultRoleComplete(tokens []stmtToken, i int) bool {
	if !hasWordAt(tokens, i, "role") {
		return false
	}
	i++
	if hasWordAt(tokens, i, "none") || hasWordAt(tokens, i, "all") {
		i++
	} else {
		end, ok := setOperandListEnd(tokens, i)
		if !ok {
			return false
		}
		i = end
	}
	if !hasWordAt(tokens, i, "to") {
		return false
	}
	end, ok := setOperandListEnd(tokens, i+1)
	if !ok {
		return false
	}
	return statementEnds(tokens, end, nil, false)
}

func setCharacteristicsComplete(tokens []stmtToken, i int) bool {
	if !hasWordAt(tokens, i, "as") || !hasWordAt(tokens, i+1, "transaction") {
		return false
	}
	end, ok := transactionModesEnd(tokens, i+2)
	if !ok {
		return false
	}
	return statementEnds(tokens, end, nil, false)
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
