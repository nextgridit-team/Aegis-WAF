package app

import (
	"regexp"
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Placeholder confirmation (issue #305). Notification templates, mail merges
// and translation tools let administrators type a value with `${name}`
// placeholders. CRS reads those as shell (932130) and PHP variables (933135),
// so saving such text was refused.
//
// With the option on, the weight of those two rules is not counted on a
// request argument when every value of the argument holds only placeholders
// that name something: `${name}` or `${a.b}`, a plain name or a dotted path
// of names, with nothing else in the braces and every `$` in the value
// belonging to one. What a rule finds in such a value is the placeholder
// itself, and a name cannot run.

// placeholderRules are the two rules that read `${...}` as code.
var placeholderRules = map[int]bool{932130: true, 933135: true}

// placeholderName is a plain name or a dotted path of names.
var placeholderName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)*$`)

const (
	// placeholderMaxName is the longest placeholder content, in bytes.
	placeholderMaxName = 64
	// placeholderMaxCount bounds the placeholders in one value.
	placeholderMaxCount = 32
	// placeholderMaxValue is the longest value confirmed, in bytes.
	placeholderMaxValue = 4096
)

// placeholderReserved are the names that a shell or a runtime fills with a
// meaning of their own; a placeholder holding one is not confirmed.
var placeholderReserved = []string{
	"IFS", "PATH", "HOME", "SHELL", "PWD", "UID", "GID", "PPID",
	"ENV", "BASH_ENV", "SHELLOPTS", "PS4", "class", "this",
}

// placeholderValue reports whether every `$` in a value belongs to a
// placeholder that names something. A `$` before a letter outside a
// placeholder is what the rules themselves read as a variable, so it fails.
func placeholderValue(value string) bool {
	if len(value) > placeholderMaxValue {
		return false
	}
	rest, count := value, 0
	for {
		dollar := strings.IndexByte(rest, '$')
		if dollar < 0 {
			return true
		}
		after := rest[dollar+1:]
		if !strings.HasPrefix(after, "{") {
			// A bare $ before a letter reads as a variable (933135); before
			// anything else it is an amount or a stray sign.
			if after != "" && isLetterByte(after[0]) {
				return false
			}
			rest = after
			continue
		}
		end, ok := placeholderEnd(after)
		if !ok || count == placeholderMaxCount {
			return false
		}
		count++
		rest = after[end+1:]
	}
}

// placeholderEnd checks the `${` at the start of after: the index of its
// closing brace, and whether its content is one plain or dotted name that no
// shell or runtime fills with a meaning.
func placeholderEnd(after string) (end int, ok bool) {
	end = strings.IndexByte(after, '}')
	if end < 0 || end-1 > placeholderMaxName {
		return end, false
	}
	name := after[1:end]
	return end, placeholderName.MatchString(name) && !slices.Contains(placeholderReserved, name)
}

// isLetterByte reports whether c opens a word a rule could read as a name.
func isLetterByte(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// placeholderArguments remembers the verdict per argument.
type placeholderArguments struct{ verdicts map[string]bool }

// confirmed reports whether every value of the matched argument holds only
// naming placeholders. Names of arguments and header and path arguments are
// never confirmed.
func (p *placeholderArguments) confirmed(state plugintypes.TransactionState, data types.MatchData) bool {
	switch data.Variable().Name() {
	case "ARGS", "ARGS_GET", "ARGS_POST":
	default:
		return false
	}
	key := data.Key()
	if strings.HasPrefix(key, headerArgumentPrefix) || strings.HasPrefix(key, pathArgumentPrefix) {
		return false
	}
	if p.verdicts == nil {
		p.verdicts = map[string]bool{}
	}
	verdict, known := p.verdicts[key]
	if !known {
		keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
		verdict = ok && len(keyed.Get(key)) > 0
		for _, value := range keyed.Get(key) {
			verdict = placeholderValue(value) && verdict
		}
		p.verdicts[key] = verdict
	}
	return verdict
}

// waivePlaceholder removes the weight of one matched value when placeholder
// confirmation claims it, and reports whether it did.
func (w *waiverContext) waivePlaceholder(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.placeholders || !placeholderRules[id] || !w.placeholders.confirmed(state, data) {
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
