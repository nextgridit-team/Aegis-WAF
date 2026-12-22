package app

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
)

// Rich-text field declarations (issue #192). Rich-text editors legitimately
// submit markup and code blocks, which is exactly what the HTML-tag XSS rule
// (941160), the code-block command rules (932235, 932370) and libinjection's
// detector (941100, which fires on ordinary element markup such as
// <section style=…><h2>…</h2></section>) score. An operator declares the
// path-scoped argument names that carry such content — a CMS body field.
// On those fields ONLY, the weight of 941100, 941160, 932235 and 932370 is
// not counted toward the inbound threshold; the hits stay in the rule IDs
// and are listed in rich_text_waived_rule_ids with the rich_text_waived
// signal. Every other rule still counts on the declared fields — the
// script-tag (941110), event-handler (941120) and URL-scheme (941170,
// 941210) XSS classes keep a payload in a declared field blocked — and all
// rules count everywhere else. Off by default: the baseline is unchanged
// until fields are declared.

type richTextField struct {
	PathPrefix    string   `json:"path_prefix"`
	ArgumentNames []string `json:"argument_names"`
}

// richTextWaivedRules is the fixed waiver set on declared fields. The
// dangerous classes are never in it: a script-tag, event-handler or
// URL-scheme payload in a declared field keeps its own critical rules.
var richTextWaivedRules = map[int]bool{941100: true, 941160: true, 932235: true, 932370: true}

// richTextKeys is the complete allowlist of JSON keys a rich-text field
// declaration accepts. Unknown keys are rejected by name so a misspelled
// entry cannot silently drop the path scope or the argument names.
var richTextKeys = map[string]bool{"path_prefix": true, "argument_names": true}

// richTextDeclarations extracts the raw declarations from a policy-save
// body. ok is false when the body is not valid JSON — malformed JSON is
// left to the strict decode step, which reports it.
func richTextDeclarations(body []byte) (entries []map[string]json.RawMessage, ok bool) {
	var probe struct {
		Spec struct {
			ManagedSignatures struct {
				RichTextFields []map[string]json.RawMessage `json:"rich_text_fields"`
			} `json:"managed_signatures"`
		} `json:"spec"`
	}
	if e := json.Unmarshal(body, &probe); e != nil {
		return nil, false
	}
	return probe.Spec.ManagedSignatures.RichTextFields, true
}

// rejectUnknownRichTextFieldKeys scans a raw policy-save request body for
// rich-text field declarations carrying keys outside the allowlist. It runs
// before the strict request decode for the same reason as the scoped
// exclusion and endpoint rate rejections: the error names the offending
// key and the declaration's 1-based index.
func rejectUnknownRichTextFieldKeys(body []byte) error {
	entries, ok := richTextDeclarations(body)
	if !ok {
		return nil
	}
	for n, entry := range entries {
		keys := make([]string, 0, len(entry))
		for key := range entry {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if !richTextKeys[key] {
				return invalid(fmt.Sprintf("rich-text field %d has unknown key %q; allowed keys are path_prefix and argument_names", n+1, key))
			}
		}
	}
	return nil
}

// richTextFieldLess orders declarations by path prefix, then argument
// names, so identical declarations sort adjacent and deduplicate.
func richTextFieldLess(a, b richTextField) bool {
	if a.PathPrefix != b.PathPrefix {
		return a.PathPrefix < b.PathPrefix
	}
	return strings.Join(a.ArgumentNames, "\x00") < strings.Join(b.ArgumentNames, "\x00")
}

// normalizeRichTextField validates and canonicalizes one declaration:
// the argument names are deduplicated and sorted.
func normalizeRichTextField(v richTextField) (richTextField, error) {
	if v.PathPrefix == "" || len(v.PathPrefix) > 1024 || !strings.HasPrefix(v.PathPrefix, "/") {
		return v, invalid("rich-text field declarations require a path prefix starting with / that fits 1024 bytes")
	}
	if len(v.ArgumentNames) == 0 || len(v.ArgumentNames) > 16 {
		return v, invalid("rich-text field declarations require 1–16 argument names")
	}
	names := make([]string, 0, len(v.ArgumentNames))
	for _, name := range v.ArgumentNames {
		if !exceptionParameter.MatchString(name) {
			return v, invalid("rich-text argument names must contain 1–64 letters, digits, dots, underscores or hyphens")
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	v.ArgumentNames = names
	return v, nil
}

// dedupeRichTextFields drops consecutive duplicates from a sorted list.
func dedupeRichTextFields(sorted []richTextField) []richTextField {
	deduped := sorted[:0]
	for n, v := range sorted {
		if n > 0 && !richTextFieldLess(v, sorted[n-1]) && !richTextFieldLess(sorted[n-1], v) {
			continue
		}
		deduped = append(deduped, v)
	}
	return deduped
}

// normalizeRichTextFields validates and canonicalizes the declarations:
// names are deduplicated and sorted, entries sorted, so two policies
// declaring the same fields compile one engine.
func normalizeRichTextFields(values []richTextField) ([]richTextField, error) {
	if len(values) > 32 {
		return nil, invalid("at most 32 rich-text field declarations")
	}
	out := make([]richTextField, 0, len(values))
	for _, value := range values {
		normalized, e := normalizeRichTextField(value)
		if e != nil {
			return nil, e
		}
		out = append(out, normalized)
	}
	sort.Slice(out, func(i, j int) bool { return richTextFieldLess(out[i], out[j]) })
	deduped := dedupeRichTextFields(out)
	if len(deduped) == 0 {
		return nil, nil
	}
	return deduped, nil
}

// richTextWaivedNames returns the argument names whose hits are waived for
// this request path. Matching uses the normalized spelling every
// operator-configured path-prefix surface uses (matchPath, #63), so a
// declaration cannot be dodged by dot segments or duplicate slashes.
func richTextWaivedNames(fields []richTextField, path string) map[string]bool {
	if len(fields) == 0 {
		return nil
	}
	match := matchPath(path)
	names := map[string]bool{}
	for _, field := range fields {
		if strings.HasPrefix(match, matchPath(field.PathPrefix)) {
			for _, name := range field.ArgumentNames {
				names[name] = true
			}
		}
	}
	return names
}

// richTextArgument reports whether a matched value is a request argument
// whose name is declared rich text for this request. Header inspection
// arguments (header.<name>) and JSON dotted names are arguments too and can
// be declared.
func richTextArgument(waived map[string]bool, data types.MatchData) bool {
	name := data.Variable().Name()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return false
	}
	return waived[data.Key()]
}
