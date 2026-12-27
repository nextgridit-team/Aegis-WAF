package app

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Placeholder confirmation (issue #308), part of prose confirmation. CRS 942550
// looks for JSON and array constants in SQL: a quote, a bracketed group, a
// quote. Message templates and translations hold the same shape when a
// placeholder is quoted: href="{{url}}" or "{name}".
//
// PostgreSQL reads '{name}' as an array, so the shape alone proves nothing. The
// rule's weight on an argument is not counted when everything the rule matches
// there is a quoted placeholder that is the whole value of an HTML attribute, or
// stands in text without operators and not inside parentheses. An array
// constant without an operator or a function does no more than any other
// string, which the other rules judge.

// jsonSQLRule is CRS's rule for JSON-based SQL injection.
const jsonSQLRule = 942550

// placeholderMaxBytes bounds the values considered; longer ones always count.
const placeholderMaxBytes = 64 << 10

// jsonSQLPattern is the expression of rule 942550 in CRS v4.32.0. A test
// compares it with the bundled rule set.
const jsonSQLPattern = "(?i)[\"'`][\\[\\{][^#\\]\\}]*[\\]\\}]+[\"'`]|(?:[\\-@]>?|<@|@[\\?@]|\\?[&\\|]?|#(?:>>?|-)|->>|[<>])[\"'`](?:[\\[\\{][^#\\]\\}]*[\\]\\}]+[\"'`]|\\$[\\.\\[])|\\bjson_extract\\b[^\\(]*\\([^\\)]*\\)"

// jsonSQLPatternLegacy is the v4.30.0 expression, kept for stored sets that
// still carry that rule.
const jsonSQLPatternLegacy = "(?i)[\"'`][\\[\\{][^#\\]\\}]*[\\]\\}]+[\"'`]|(?:[\\-@]>?|<@|@[\\?@]|\\?(?:(?:)|&|\\|#>)|#(?:>>|-)|->>|[<>])[\"'`](?:[\\[\\{][^#\\]\\}]*[\\]\\}]+[\"'`]|\\$[\\.\\[])|\\bjson_extract\\b[^\\(]*\\([^\\)]*\\)"

const (
	placeholderName = `[$@]?[\p{L}\p{N}_][\p{L}\p{N}_.\-]*`
	// placeholderForm is {name}, {{name}} or {{{name}}}, with up to four
	// filters without arguments.
	placeholderForm = `\{{1,3}\s*` + placeholderName + `(?:\s*\|\s*\w+){0,4}\s*\}{1,3}`
	quotedForm      = `"\s*` + placeholderForm + `\s*"|'\s*` + placeholderForm + `\s*'|` + "`\\s*" + placeholderForm + "\\s*`"
	// attributeForm needs a quoted value and a name without "--", which would
	// start a comment in SQL.
	attributeForm = `[A-Za-z][\w:.]*(?:-[\w:.]+)*\s*=\s*(?:"[^"<>]*"|'[^'<>]*')`
)

var (
	jsonSQL           = regexp.MustCompile(jsonSQLPattern)
	jsonSQLLegacy     = regexp.MustCompile(jsonSQLPatternLegacy)
	placeholder       = regexp.MustCompile(placeholderForm)
	quotedPlaceholder = regexp.MustCompile(quotedForm)
	wholePlaceholder  = regexp.MustCompile(`^(?:` + quotedForm + `)$`)
	templateAttribute = regexp.MustCompile(attributeForm)
	templateTag       = regexp.MustCompile(`(?i)</?[a-z][a-z0-9\-]*(?:\s+` + attributeForm + `)*\s*/?>`)
	percentEscape     = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	// sqlOperator finds what SQL needs to use an array or JSON constant.
	sqlOperator = regexp.MustCompile(`[=<>|~]|&&|::|@@|@\?|#-|\?&|\?\s*["'` + "`" + `]|/\*`)
	// sqlContinuation finds a number or a string that is followed by a
	// condition or another statement, as an injection begins.
	sqlContinuation = regexp.MustCompile(`(?i)[\d"'` + "`" + `]\s*\)*\s*(?:(?:x?or|and|union|having)\b|;\s*select\b)`)
)

// jsonSQLPatternForSet selects the rule expression stored in the set: the
// v4.30.0 expression for an old stored set, the bundled v4.32.0 expression
// otherwise. It reads only the .conf files and only the block of rule 942550
// inside them, in file name order, so marker text in another file or another
// rule cannot flip the choice.
func jsonSQLPatternForSet(files signatureFS) *regexp.Regexp {
	names := make([]string, 0, len(files))
	for name := range files {
		if strings.HasSuffix(name, ".conf") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		block, ok := ruleBlockForID(string(files[name]), jsonSQLRule)
		if !ok {
			continue
		}
		if strings.Contains(block, "(?:(?:)|&|") {
			return jsonSQLLegacy
		}
		return jsonSQL
	}
	return jsonSQL
}

// decodePercent decodes percent escapes once, as the rule does. A plus sign
// stays, because it is an operator if the application does not decode it. The
// %u form is not supported.
func decodePercent(value string) (string, bool) {
	if strings.Contains(strings.ToLower(value), "%u") {
		return "", false
	}
	return percentEscape.ReplaceAllStringFunc(value, func(escape string) string {
		code, e := strconv.ParseUint(escape[1:], 16, 8)
		if e != nil {
			return escape
		}
		return string([]byte{byte(code)})
	}), true
}

// matchesJSONSQL applies the bundled rule 942550 expression to a decoded
// value, which it reads without white space.
func matchesJSONSQL(decoded string) bool {
	return matchesJSONSQLWith(decoded, jsonSQL)
}

func matchesJSONSQLWith(decoded string, pattern *regexp.Regexp) bool {
	if pattern == nil {
		pattern = jsonSQL
	}
	return pattern.MatchString(strings.Map(func(r rune) rune {
		if r == '+' || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, decoded))
}

// neutralTag replaces the attribute values of a tag that are placeholders.
func neutralTag(tag string) string {
	return templateAttribute.ReplaceAllStringFunc(tag, func(attribute string) string {
		name, value, _ := strings.Cut(attribute, "=")
		if !wholePlaceholder.MatchString(strings.TrimSpace(value)) {
			return attribute
		}
		return name + `="x"`
	})
}

// usableInSQL reports whether the text outside tags could be SQL that uses an
// array constant. It could if it holds an operator, also without a quoted
// placeholder of its own, because the constant may end outside the value. It
// also could if an opening parenthesis stands before a quoted placeholder and
// is closed after it or not at all.
func usableInSQL(text string) bool {
	if sqlOperator.MatchString(placeholder.ReplaceAllString(text, "x")) ||
		sqlContinuation.MatchString(quotedPlaceholder.ReplaceAllString(text, "x")) {
		return true
	}
	lastClose, open, end := strings.LastIndex(text, ")"), 0, 0
	seen := false
	for _, at := range quotedPlaceholder.FindAllStringIndex(text, -1) {
		part := text[end:at[0]]
		seen = seen || strings.Contains(part, "(")
		open += strings.Count(part, "(") - strings.Count(part, ")")
		if seen && (lastClose > at[0] || open > 0) {
			return true
		}
		end = at[0]
	}
	return false
}

// onlyPlaceholders reports whether rule 942550 matches nothing in a decoded
// value except quoted placeholders.
func onlyPlaceholders(decoded string) bool {
	return onlyPlaceholdersWith(decoded, jsonSQL)
}

func onlyPlaceholdersWith(decoded string, pattern *regexp.Regexp) bool {
	var text, neutral strings.Builder
	addText := func(part string) {
		text.WriteString(part)
		text.WriteByte(' ')
		neutral.WriteString(quotedPlaceholder.ReplaceAllString(part, `"x"`))
	}
	end := 0
	for _, at := range templateTag.FindAllStringIndex(decoded, -1) {
		addText(decoded[end:at[0]])
		neutral.WriteString(neutralTag(decoded[at[0]:at[1]]))
		end = at[1]
	}
	addText(decoded[end:])
	return !usableInSQL(text.String()) && !matchesJSONSQLWith(neutral.String(), pattern)
}

// allPlaceholders reports whether rule 942550 matches at least one of the
// values, and nothing but quoted placeholders in any of them.
func allPlaceholders(values []string) bool {
	return allPlaceholdersWith(values, jsonSQL)
}

func allPlaceholdersWith(values []string, pattern *regexp.Regexp) bool {
	found := false
	for _, value := range values {
		if len(value) > placeholderMaxBytes {
			return false
		}
		decoded, ok := decodePercent(value)
		if !ok {
			return false
		}
		if !matchesJSONSQLWith(decoded, pattern) {
			continue
		}
		if !onlyPlaceholdersWith(decoded, pattern) {
			return false
		}
		found = true
	}
	return found
}

// argumentValues returns all values of the request argument a rule matched.
// Headers and path segments that Aegis inspects as arguments have none.
func argumentValues(state plugintypes.TransactionState, data types.MatchData) []string {
	name, key := data.Variable().Name(), data.Key()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return nil
	}
	if strings.HasPrefix(key, headerArgumentPrefix) || strings.HasPrefix(key, pathArgumentPrefix) {
		return nil
	}
	keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
	if !ok {
		return nil
	}
	return literalArgumentValues(keyed, key)
}

// placeholderArguments remembers, per request, whether an argument is
// confirmed. A repeated parameter has one match per value, and each value must
// not be checked again for every match.
type placeholderArguments map[string]bool

func (m placeholderArguments) confirmed(state plugintypes.TransactionState, data types.MatchData, pattern *regexp.Regexp) bool {
	id := data.Variable().Name() + ":" + data.Key()
	verdict, known := m[id]
	if !known {
		verdict = allPlaceholdersWith(argumentValues(state, data), pattern)
		m[id] = verdict
	}
	return verdict
}

// waivePlaceholder removes the weight of one matched value when placeholder
// confirmation claims it, and reports whether it did.
func (w *waiverContext) waivePlaceholder(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.prose || id != jsonSQLRule || !w.quotedArgs.confirmed(state, data, w.modes.jsonSQL) {
		return false
	}
	w.removed += weight
	w.quoted.add(id)
	return true
}
