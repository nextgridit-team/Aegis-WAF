package app

import (
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
)

// Path inspection (issue #194). At PL1 CRS runs its injection detectors
// (SQLi, XSS, RCE, template injection, ...) on arguments, cookies and a few
// named headers, but only a few traversal and protocol rules on the URL path.
// REST routes bind path segments to handler parameters (/users/{name},
// /files/{key}), so a payload in a segment reaches SQL, templates and shells
// like a parameter does, while the same payload as ?q= blocks. Each segment
// that carries syntax is added to the main signature transaction as an
// argument named path.<n> (n = its index in the "/"-split escaped path, so
// 1-based for an origin-form path and 0 for a target such as "*"), so
// the same detectors, threshold, prose confirmation and exclusions apply (a
// scoped exclusion's parameters can name path.<n>), at no extra transaction.
// CRS rules that already read the path count once per rule, not twice
// (path_duplicate_confirmation.go).
const (
	pathArgumentPrefix         = "path."
	pathInspectMaxSegments     = 32
	pathInspectMaxSegmentBytes = 4 << 10
)

type pathArgument struct {
	name  string // argument name: path.<n>
	value string // the percent-decoded segment
}

// pathArguments returns the path segments to inspect, in order. The escaped
// path is split on "/" before decoding, so an encoded slash (%2F) stays inside
// its segment, the way a router binds it. Empty and syntax-free segments
// (slugs, ids, dates, file names of letters, digits and "_.:-") are skipped:
// every injection technique needs syntax beyond that, so CRS's per-value
// regex cost is spent only on segments that can carry a payload. limit is
// true when more than pathInspectMaxSegments segments need inspection or one
// exceeds pathInspectMaxSegmentBytes; the caller fails closed.
func pathArguments(escapedPath string) (out []pathArgument, limit bool) {
	n := -1
	for raw := range strings.SplitSeq(escapedPath, "/") {
		n++
		if raw == "" {
			continue
		}
		value, err := url.PathUnescape(raw)
		if err != nil {
			// A malformed escape is inspected as sent, never dropped.
			value = raw
		}
		if strings.TrimSpace(value) == "" || syntaxFree(value) {
			continue
		}
		if len(out) >= pathInspectMaxSegments || len(value) > pathInspectMaxSegmentBytes {
			return out, true
		}
		out = append(out, pathArgument{name: pathArgumentPrefix + strconv.Itoa(n), value: value})
	}
	return out, false
}

// addPathArguments adds the segments pathArguments selects to tx as GET
// arguments and returns their names, which the caller owns and clears. limit
// is pathArguments' bound result; the segments within the bound are still
// added, so Observe mode inspects them. The segment values may carry personal
// data, so the temporary list is cleared before returning.
func addPathArguments(tx types.Transaction, escapedPath string) (added map[string]bool, limit bool) {
	arguments, limit := pathArguments(escapedPath)
	defer clear(arguments)
	if len(arguments) == 0 {
		return nil, limit
	}
	added = make(map[string]bool, len(arguments))
	for _, argument := range arguments {
		tx.AddGetRequestArgument(argument.name, argument.value)
		added[argument.name] = true
	}
	return added, limit
}

// collectPathFields names the path segments whose values matched a rule, as
// their argument names path.<n>; never the values.
func collectPathFields(tx types.Transaction, added map[string]bool, result *managedSignatureResult) {
	if len(added) == 0 {
		return
	}
	seen := map[string]bool{}
	for _, match := range tx.MatchedRules() {
		for _, data := range match.MatchedDatas() {
			switch data.Variable().Name() {
			case "ARGS", "ARGS_GET":
			default:
				continue
			}
			key := data.Key()
			if added[key] && !seen[key] {
				seen[key] = true
				result.PathFields = append(result.PathFields, key)
			}
		}
	}
	sort.Strings(result.PathFields)
}

// path-segment inspection options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizePathInspectionOptions(o *managedSignatureOptions) error {
	if o.PathInspection == "" {
		o.PathInspection = "on"
	}
	if o.PathInspection != "on" && o.PathInspection != "off" {
		return refused("path inspection must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures." + "path_inspection", Received: o.PathInspection, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return nil
}

func init() { registerOptionNormaliser(normalizePathInspectionOptions) }
