package app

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
	case "release":
		return statementEnds(tokens, 2, nil, false)
	case "no":
		return hasWordAt(tokens, 2, "release") && statementEnds(tokens, 3, nil, false)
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
