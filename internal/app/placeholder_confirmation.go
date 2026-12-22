package app

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Placeholder confirmation (issue #305). Notification templates, translation
// tools and mail-merge fields send text like "Hi ${name}" or "took
// ${duration.seconds} s". CRS reads the ${...} as a UNIX shell expression
// (932130) and as a PHP variable (933135), so every such template was refused.
//
// With the option on, the weight of those two rules is not counted when every
// ${...} in every value of the argument holds one plain or dotted name of
// bounded length, no name is one a shell or runtime gives a meaning to, and
// the text around the placeholders is inert document text. Operators
// (${x:-y}), calls, nested interpolation and lookups (${jndi:...}) fail the
// name check; a placeholder hiding part of a command (cat${x}/etc/passwd)
// fails the text check, and their weight counts as before. The value is at
// most 4 KiB and the scan is one pass, so the check stays bounded.

// placeholderMaxBytes bounds the value the waiver reads.
const placeholderMaxBytes = 4096

// placeholderNameMax bounds one placeholder's name.
const placeholderNameMax = 64

// placeholderRules are the two the waiver owns: the UNIX shell expression
// (932130) and the PHP variable (933135) rules.
var placeholderRules = map[int]bool{932130: true, 933135: true}

// placeholderNameOK reports whether a placeholder holds one plain or
// dotted name: segments of a letter followed by letters, digits and
// underscores, joined by single dots. It replaces a regular expression so
// the whole check stays a single bounded pass (see BenchmarkPlaceholderScan).
func placeholderNameOK(name string) bool {
	if name == "" {
		return false
	}
	atSegmentStart := true // each segment must begin with a letter
	for i := 0; i < len(name); i++ {
		ok, next := placeholderNameStep(name[i], atSegmentStart)
		if !ok {
			return false
		}
		atSegmentStart = next
	}
	return !atSegmentStart // the name must not end on a dot
}

// placeholderNameStep classifies one byte of a placeholder name. ok reports
// whether the byte is legal there; startsSegment reports whether the next
// byte must begin a new dotted segment with a letter.
func placeholderNameStep(b byte, atSegmentStart bool) (ok, startsSegment bool) {
	switch {
	case b == '.':
		return !atSegmentStart, true // a leading dot or an empty segment
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z':
		return true, false
	case b >= '0' && b <= '9', b == '_':
		return !atSegmentStart, atSegmentStart
	}
	return false, false
}

// placeholderTextBytes accepts the ASCII bytes that may surround
// placeholders: words, numbers, whitespace and document punctuation.
// Everything a shell, a runtime or a file path reads — ; | & < > ' " ` / \ =
// $ ~ ^ — is outside the class, so a placeholder cannot hide part of a
// command, a path or a second variable behind inert text. Bytes outside
// ASCII are checked per rune against the letter and number tables.
var placeholderTextBytes = func() (t [256]bool) {
	for _, b := range []byte(" \t\n\v\f\r,.!?:()-_#{}[]%*+@") {
		t[b] = true
	}
	for b := byte('0'); b <= '9'; b++ {
		t[b] = true
	}
	for b := byte('A'); b <= 'Z'; b++ {
		t[b] = true
	}
	for b := byte('a'); b <= 'z'; b++ {
		t[b] = true
	}
	return t
}()

// isPlaceholderTextByte reports whether a byte may appear in the inert
// text around placeholders; anything else fails the value.
func isPlaceholderTextByte(b byte) bool { return placeholderTextBytes[b] }

// placeholderTextOK reports whether text between placeholders is inert:
// only the bytes of isPlaceholderTextByte and non-ASCII letters or numbers
// (第${n}条 is a template; © is not).
func placeholderTextOK(s string) bool {
	for i := 0; i < len(s); {
		if b := s[i]; b < utf8.RuneSelf {
			if !isPlaceholderTextByte(b) {
				return false
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
			return false
		}
		i += size
	}
	return true
}

// placeholderBlockedName lists, case-sensitively, the names shells and
// runtimes give a meaning to: ${IFS} splits words, ${PATH}, ${HOME}, ${PWD},
// ${SHELL}, ${ENV} and ${BASH} are runtime state, ${class} reaches Java
// class loading, ${LD_PRELOAD} and ${LD_LIBRARY_PATH} load native code.
// A switch keeps the per-name check allocation-free in the hot path.
func placeholderBlockedName(segment string) bool {
	switch segment {
	case "IFS", "PATH", "HOME", "PWD", "SHELL", "ENV", "BASH",
		"class", "CLASS", "LD_PRELOAD", "LD_LIBRARY_PATH":
		return true
	}
	return false
}

// placeholderRule reports whether a rule is one of the two the waiver
// owns: the UNIX shell expression (932130) and the PHP variable (933135).
func placeholderRule(id int) bool { return placeholderRules[id] }

// isPlaceholderText reports whether a value is template text: it holds at
// least one ${...}, every ${...} holds one plain or dotted name within the
// bounds, and the text around them is inert. Anything it does not fully
// understand fails closed and keeps its weight.
func isPlaceholderText(value string) bool {
	if len(value) == 0 || len(value) > placeholderMaxBytes {
		return false
	}
	rest, seen := value, false
	for {
		dollar := strings.IndexByte(rest, '$')
		if dollar < 0 {
			break
		}
		if !placeholderTextOK(rest[:dollar]) {
			return false
		}
		next, ok := placeholderAt(rest, dollar)
		if !ok {
			return false
		}
		seen, rest = true, rest[next:]
	}
	return seen && placeholderTextOK(rest)
}

// placeholderAt validates the ${...} that starts at rest[dollar] and
// returns the offset just past its closing brace.
func placeholderAt(rest string, dollar int) (next int, ok bool) {
	// A placeholder glued inside an ASCII word (cat${x}, ${x}sh,
	// echo${x} pwned) is how one hides part of a command; words in other
	// scripts commonly touch their placeholders (第${n}条) and stay eligible.
	if dollar > 0 && isASCIIWordByte(rest[dollar-1]) {
		return 0, false
	}
	if !strings.HasPrefix(rest[dollar:], "${") {
		return 0, false // a $ outside ${...} is content the rules must judge
	}
	end := strings.IndexByte(rest[dollar+2:], '}')
	if end < 0 {
		return 0, false // unterminated
	}
	if !placeholderNameOKAt(rest, dollar, end) {
		return 0, false
	}
	if dollar+2+end+1 < len(rest) && isASCIIWordByte(rest[dollar+2+end+1]) {
		return 0, false
	}
	return dollar + 2 + end + 1, true
}

// placeholderNameOKAt reports whether the name between the braces at
// rest[dollar+2 : dollar+2+end] is a bounded plain or dotted name that
// shells and runtimes do not give a meaning to.
func placeholderNameOKAt(rest string, dollar, end int) bool {
	name := rest[dollar+2 : dollar+2+end]
	return len(name) > 0 && len(name) <= placeholderNameMax &&
		placeholderNameOK(name) && !placeholderBlockedPath(name)
}

// placeholderBlockedPath reports whether any segment of the dotted name is
// a name shells or runtimes give a meaning to.
func placeholderBlockedPath(name string) bool {
	for start, i := 0, 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if placeholderBlockedName(name[start:i]) {
				return true
			}
			start = i + 1
		}
	}
	return false
}

// isASCIIWordByte reports whether a byte continues an ASCII word: a letter,
// a digit. Placeholders may not sit inside such a word.
func isASCIIWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// placeholderArguments remembers, per request, whether all values of an
// argument are placeholder text, so each value is scanned once however many
// rules matched it.
type placeholderArguments map[string]bool

// confirmed reports whether every value of the matched argument is
// placeholder text. Headers and path segments that Aegis inspects as
// arguments never are.
func (m placeholderArguments) confirmed(state plugintypes.TransactionState, data types.MatchData) bool {
	name, key := data.Variable().Name(), data.Key()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return false
	}
	if strings.HasPrefix(key, headerArgumentPrefix) || strings.HasPrefix(key, pathArgumentPrefix) {
		return false
	}
	id := name + ":" + key
	verdict, known := m[id]
	if !known {
		keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
		verdict = ok && allPlaceholderText(keyed.Get(key))
		m[id] = verdict
	}
	return verdict
}

func allPlaceholderText(values []string) bool {
	for _, value := range values {
		if !isPlaceholderText(value) {
			return false
		}
	}
	return len(values) > 0
}

// waivePlaceholder removes the weight of one matched value when placeholder
// confirmation claims it, and reports whether it did.
func (w *waiverContext) waivePlaceholder(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.placeholders || !placeholderRule(id) || !w.placeholders.confirmed(state, data) {
		return false
	}
	w.removed += weight
	w.placeholder.add(id)
	return true
}

// normalizePlaceholderConfirmation defaults the option to on and rejects
// values other than on and off.
func normalizePlaceholderConfirmation(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, invalid("placeholder confirmation must be on or off")
}
