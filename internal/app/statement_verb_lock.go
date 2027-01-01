package app

var (
	// lockModeWords are the words a table alias in LOCK TABLES cannot be.
	lockModeWords = wordSet(`local low_priority nowait read write`)
)

// lockComplete reports whether text that starts with LOCK is a complete
// LOCK TABLES or LOCK TABLE statement. A quoted name behind LOCK names a
// target of the short form.
func lockComplete(tokens []stmtToken) bool {
	if len(tokens) < 3 {
		return false
	}
	if tokens[1].kind == stmtString {
		return lockShortComplete(tokens, 1)
	}
	if tokens[1].kind != stmtWord {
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

// lockNameEnd returns the index behind one lock target at i, such as t,
// schema.t or db.schema.t, where every part may be a quoted name, or -1
// when no name is there.
func lockNameEnd(tokens []stmtToken, i int) int {
	if i >= len(tokens) || !isIdent(tokens[i]) {
		return -1
	}
	i++
	for i+1 < len(tokens) && isPunct(tokens[i], ".") && isIdent(tokens[i+1]) {
		i += 2
	}
	return i
}

func lockTableEntryEnd(tokens []stmtToken, i int) (int, bool) {
	end := lockNameEnd(tokens, i)
	if end < 0 {
		return 0, false
	}
	i = lockAliasEnd(tokens, end)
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
		end := lockNameEnd(tokens, i)
		if end < 0 {
			return 0, false
		}
		i = end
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

// lockShortNamed reports whether a short LOCK without its mode clause spells
// a shape a single bare table name cannot form: a comma-separated name list,
// the ONLY marker, a star marker or a NOWAIT tail. A bare single-name LOCK
// with no mode word stays a documented limit.
func lockShortNamed(tokens []stmtToken, i, end int) bool {
	for j := i; j < end; j++ {
		if isPunct(tokens[j], ",") || isPunct(tokens[j], "*") || hasWordAt(tokens, j, "only") {
			return true
		}
	}
	return hasWordAt(tokens, end, "nowait")
}

func lockShortComplete(tokens []stmtToken, i int) bool {
	end, ok := lockTableNamesEnd(tokens, i)
	if !ok {
		return false
	}
	if hasWordAt(tokens, end, "in") {
		end, ok = lockTableModeEnd(tokens, end+1)
		if !ok {
			return false
		}
	} else if !lockShortNamed(tokens, i, end) {
		return false
	}
	if hasWordAt(tokens, end, "nowait") {
		end++
	}
	return statementEnds(tokens, end, nil, false)
}
