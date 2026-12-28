package app

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// OData confirmation (issue #297). CRS 942290 reads the query options $filter,
// $top and $count as MongoDB operators, and other SQL rules read function names
// and comparisons in a filter as SQL, so OData clients were refused.
//
// With the option on, the weight of the SQL injection rules (942) is not
// counted on
//   - a query-string parameter that is named exactly like an option, when all
//     its values are valid for that option (odata_expression.go);
//   - the "url" of a request in an OData JSON batch, when its whole query
//     string consists of such options;
//   - the path segment "$count" (942290 only).
//
// String literals in confirmed values are then inspected on their own.

const odataOperatorRule = 942290

var (
	odataBatchKey  = regexp.MustCompile(`^json\.requests\.\d+\.url$`)
	odataBatchPath = regexp.MustCompile(`^[A-Za-z0-9_./-]*$`)
)

// odataArguments remembers the verdict per argument, and the string literals of
// all confirmed ones.
type odataArguments struct {
	// limit bounds the literals, because the engine ignores arguments beyond
	// the policy's argument limit.
	limit    int
	verdicts map[string]bool
	literals []decodeCandidate
}

func sqlInjectionRule(id int) bool { return id >= 942000 && id < 943000 }

// confirmed reports whether the matched name or value belongs to a confirmed
// argument.
func (o *odataArguments) confirmed(state plugintypes.TransactionState, id int, data types.MatchData) bool {
	key := data.Key()
	switch data.Variable().Name() {
	case "ARGS_NAMES", "ARGS_GET_NAMES":
		key = data.Value()
	case "ARGS", "ARGS_GET", "ARGS_POST", "ARGS_PATH":
		if strings.HasPrefix(key, pathArgumentPrefix) {
			return id == odataOperatorRule && data.Value() == "$count"
		}
	default:
		return false
	}
	verdict, known := o.verdicts[key]
	if !known {
		verdict = o.confirm(state, key)
		o.verdicts[key] = verdict
	}
	return verdict
}

// confirm checks an argument and keeps its string literals for the detectors.
func (o *odataArguments) confirm(state plugintypes.TransactionState, key string) bool {
	literals, valid := odataArgument(state, key)
	if !valid || len(o.literals)+len(literals) > o.limit {
		return false
	}
	// A neutral name, because the rules would match the option name.
	name := "odata_string_" + strconv.Itoa(len(o.verdicts))
	for _, literal := range literals {
		if strings.TrimSpace(literal) != "" {
			o.literals = append(o.literals, decodeCandidate{name: name, field: "ARGS:" + key, chain: []string{"odata_string"}, value: literal})
		}
	}
	return true
}

// odataArgument checks all values of an argument. An option must stand in the
// query string only, and a batch URL in the body only.
func odataArgument(state plugintypes.TransactionState, key string) (literals []string, valid bool) {
	query, body := literalArgumentValues(state.Variables().ArgsGet(), key), literalArgumentValues(state.Variables().ArgsPost(), key)
	parse := func(value string) ([]string, bool) { return parseODataOption(key, value) }
	if odataBatchKey.MatchString(key) {
		query, body, parse = body, query, parseODataURL
	}
	if len(query) == 0 || len(body) > 0 {
		return nil, false
	}
	for _, value := range query {
		found, ok := parse(value)
		if !ok {
			return nil, false
		}
		literals = append(literals, found...)
	}
	return literals, true
}

// parseODataURL reads a relative URL whose query string has only options.
func parseODataURL(value string) (literals []string, valid bool) {
	path, query, found := strings.Cut(value, "?")
	if !found || len(value) > odataMaxBytes || !odataBatchPath.MatchString(path) {
		return nil, false
	}
	for option := range strings.SplitSeq(query, "&") {
		name, encoded, _ := strings.Cut(option, "=")
		decoded, e := url.QueryUnescape(encoded)
		if e != nil {
			return nil, false
		}
		more, ok := parseODataOption(name, decoded)
		if !ok {
			return nil, false
		}
		literals = append(literals, more...)
	}
	return literals, true
}

// odataLiteralLimit is how many string literals may be confirmed per request;
// 0 turns OData confirmation off.
func (o managedSignatureOptions) odataLiteralLimit() int {
	if o.ODataConfirmation != "on" {
		return 0
	}
	return min(odataLiterals, o.ArgumentLimit)
}

// waiveOData removes the weight of one matched value when OData confirmation
// claims it, and reports whether it did.
func (w *waiverContext) waiveOData(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if w.modes.odata == 0 || !sqlInjectionRule(id) || !w.odata.confirmed(state, id, data) {
		return false
	}
	w.removed += weight
	w.odataRules.add(id)
	return true
}

// normalizeODataConfirmation defaults the option to on and rejects values
// other than on and off.
func normalizeODataConfirmation(value string) (string, error) {
	if value == "" {
		return "on", nil
	}
	if !slices.Contains([]string{"on", "off"}, value) {
		return value, refused("OData confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.odata_confirmation", Received: value, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return value, nil
}

// OData confirmation options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeODataOptions(o *managedSignatureOptions) error {
	v, e := normalizeODataConfirmation(o.ODataConfirmation)
	if e != nil {
		return e
	}
	o.ODataConfirmation = v
	return nil
}

func init() { registerOptionNormaliser(normalizeODataOptions) }
