package app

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
