package app

import (
	"regexp"
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Template confirmation (issue #305). Notification templates, mail merges
// and translation tools let administrators type a value with `${name}`
// placeholders. CRS reads those as shell (932130) and PHP variables (933135),
// so saving such text was refused.
//
// With the option on, the weight of those two rules is not counted on a
// request argument when every value of the argument holds at least one
// placeholder that names something, and nothing else that a rule reads:
// `${name}` or `${a.b}`, a plain name or a dotted path of names, with nothing
// else in the braces and every `$` in the value belonging to one. A value
// with no placeholder at all never qualifies; rules such as 932130 read
// other shapes in it (#424). What a rule finds in a confirmed value is the
// placeholder itself, and a name cannot run.

// templateRules are the two rules that read `${...}` as code.
var templateRules = map[int]bool{932130: true, 933135: true}

// templateName is a plain name or a dotted path of names.
var templateName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)*$`)

const (
	// templateMaxName is the longest placeholder content, in bytes.
	templateMaxName = 64
	// templateMaxCount bounds the placeholders in one value.
	templateMaxCount = 32
	// templateMaxValue is the longest value confirmed, in bytes.
	templateMaxValue = 4096
)

// templateReserved are the names that a shell or a runtime fills with a
// meaning of their own; a placeholder holding one is not confirmed.
var templateReserved = []string{
	"IFS", "PATH", "HOME", "SHELL", "PWD", "UID", "GID", "PPID",
	"ENV", "BASH_ENV", "SHELLOPTS", "PS4", "class", "this",
}

// templateValue reports whether the value holds at least one placeholder and
// every `$` in it belongs to one that names something. A value with no `$`
// at all is not template text: rules such as 932130 read other shapes in it,
// and a waiver here would carry those hits too (#424). A `$` before a letter
// outside a placeholder is what the rules themselves read as a variable, so
// it fails.
func templateValue(value string) bool {
	if len(value) > templateMaxValue {
		return false
	}
	rest, count := value, 0
	for {
		dollar := strings.IndexByte(rest, '$')
		if dollar < 0 {
			return count > 0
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
		end, ok := templateEnd(after)
		if !ok || count == templateMaxCount {
			return false
		}
		count++
		rest = after[end+1:]
	}
}

// templateEnd checks the `${` at the start of after: the index of its
// closing brace, and whether its content is one plain or dotted name that no
// shell or runtime fills with a meaning.
func templateEnd(after string) (end int, ok bool) {
	end = strings.IndexByte(after, '}')
	if end < 0 || end-1 > templateMaxName {
		return end, false
	}
	name := after[1:end]
	return end, templateName.MatchString(name) && !slices.Contains(templateReserved, name)
}

// isLetterByte reports whether c opens a word a rule could read as a name.
func isLetterByte(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// templateArguments remembers the verdict per argument.
type templateArguments struct{ verdicts map[string]bool }

// confirmed reports whether every value of the matched argument holds only
// naming placeholders. Names of arguments and header and path arguments are
// never confirmed.
func (p *templateArguments) confirmed(state plugintypes.TransactionState, data types.MatchData) bool {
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
		var values []string
		if ok {
			values = literalArgumentValues(keyed, key)
		}
		verdict = len(values) > 0
		for _, value := range values {
			verdict = templateValue(value) && verdict
		}
		p.verdicts[key] = verdict
	}
	return verdict
}

// waiveTemplate removes the weight of one matched value when placeholder
// confirmation claims it, and reports whether it did.
func (w *waiverContext) waiveTemplate(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.templates || !templateRules[id] || !w.templates.confirmed(state, data) {
		return false
	}
	w.removed += weight
	w.template.add(id)
	return true
}

// normalizeTemplateConfirmation defaults the option to on and rejects
// values other than on and off.
func normalizeTemplateConfirmation(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, refused("template confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.template_confirmation", Received: value, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
}

// template confirmation options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeTemplateOptions(o *managedSignatureOptions) error {
	v, e := normalizeTemplateConfirmation(o.TemplateConfirmation)
	if e != nil {
		return e
	}
	o.TemplateConfirmation = v
	return nil
}

func init() { registerOptionNormaliser(normalizeTemplateOptions) }
