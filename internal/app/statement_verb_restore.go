package app

var (
	// restoreListOnly are the SQL Server RESTORE heads that take no name.
	restoreListOnly = wordSet(`backupcount fileheaderonly filelistonly headeronly labelonly verifyonly`)
	// restoreDeviceWords name a backup device behind RESTORE FROM.
	restoreDeviceWords = wordSet(`disk tape url`)
	// restoreOptionPunct are the punctuation marks a RESTORE WITH option holds.
	restoreOptionPunct = map[string]bool{`=`: true, `,`: true, `.`: true, `(`: true, `)`: true, `-`: true, `+`: true, `/`: true, `:`: true}
)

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
