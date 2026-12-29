package app

var (
	// beginKinds are the words that follow BEGIN as a transaction kind.
	beginKinds = wordSet(`deferred distributed exclusive immediate tran transaction work`)
)

// transactionModesEnd reads a comma-separated list of transaction modes:
// isolation level with its level, read only or read write, and deferrable or
// not deferrable.
func transactionModesEnd(tokens []stmtToken, i int) (int, bool) {
	end, ok := transactionModeEnd(tokens, i)
	if !ok {
		return 0, false
	}
	for end < len(tokens) && isPunct(tokens[end], ",") {
		end, ok = transactionModeEnd(tokens, end+1)
		if !ok {
			return 0, false
		}
	}
	return end, true
}

func transactionModeEnd(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i, "isolation") && hasWordAt(tokens, i+1, "level") {
		return isolationLevelEnd(tokens, i+2)
	}
	if hasWordAt(tokens, i, "read") {
		return readModeEnd(tokens, i)
	}
	if hasWordAt(tokens, i, "deferrable") {
		return i + 1, true
	}
	if hasWordAt(tokens, i, "not") && hasWordAt(tokens, i+1, "deferrable") {
		return i + 2, true
	}
	return 0, false
}

func isolationLevelEnd(tokens []stmtToken, i int) (int, bool) {
	switch {
	case hasWordAt(tokens, i, "serializable"):
		return i + 1, true
	case hasWordAt(tokens, i, "repeatable") && hasWordAt(tokens, i+1, "read"):
		return i + 2, true
	case hasWordAt(tokens, i, "read") && (hasWordAt(tokens, i+1, "committed") || hasWordAt(tokens, i+1, "uncommitted")):
		return i + 2, true
	}
	return 0, false
}

func readModeEnd(tokens []stmtToken, i int) (int, bool) {
	if hasWordAt(tokens, i+1, "only") || hasWordAt(tokens, i+1, "write") {
		return i + 2, true
	}
	return 0, false
}

// beginComplete reports whether text that starts with BEGIN is a complete
// transaction statement. A bare BEGIN is ordinary text and stays accepted.
func beginComplete(tokens []stmtToken) bool {
	i, hasKind, ok := beginKindStart(tokens)
	if !ok {
		return false
	}
	if hasKind && hasWordAt(tokens, i, "with") {
		return beginWithMarkEnd(tokens, i+1)
	}
	if end, ok := transactionModesEnd(tokens, i); ok {
		return statementEnds(tokens, end, nil, false)
	}
	if !hasKind {
		return false
	}
	return beginNamedTailEnd(tokens, beginNameEnd(tokens, i))
}

// beginKindStart returns the index behind the transaction kind words, or 1
// when a transaction mode follows BEGIN directly. hasKind is false for the
// mode form, so a word that is neither a kind nor a mode start stays ordinary.
func beginKindStart(tokens []stmtToken) (index int, hasKind bool, ok bool) {
	if len(tokens) < 2 || tokens[1].kind != stmtWord {
		return 0, false, false
	}
	if hasWordAt(tokens, 1, "distributed") {
		if hasWordAt(tokens, 2, "tran") || hasWordAt(tokens, 2, "transaction") {
			return 3, true, true
		}
		return 0, false, false
	}
	if beginKinds[tokens[1].lower] {
		return 2, true, true
	}
	if beginModeStart(tokens[1].lower) {
		return 1, false, true
	}
	return 0, false, false
}

func beginModeStart(word string) bool {
	return word == "isolation" || word == "read" || word == "deferrable" || word == "not"
}

// beginNameEnd consumes an optional transaction name behind the kind.
func beginNameEnd(tokens []stmtToken, i int) int {
	if i < len(tokens) && (isIdent(tokens[i]) || isVariable(tokens[i])) {
		return i + 1
	}
	return i
}

func beginNamedTailEnd(tokens []stmtToken, i int) bool {
	if hasWordAt(tokens, i, "with") {
		return beginWithMarkEnd(tokens, i+1)
	}
	if end, ok := transactionModesEnd(tokens, i); ok {
		return statementEnds(tokens, end, nil, false)
	}
	return statementEnds(tokens, i, nil, false)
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
