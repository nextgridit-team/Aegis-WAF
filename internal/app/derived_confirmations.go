package app

import (
	"html"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Derived element text gets the confirmations the source request value gets.
// The joined element text of an XML document, the element text and attribute
// values a document contributes, and the values the decode pass unwraps are
// derived from a request value: their source is that value, and a rule match
// on them is confirmed when the source value is confirmed for the rule and
// the derived text itself carries no active content. A split attack the
// joined text reveals therefore still counts, because its derived text is
// checked as well.

// derivedMatchData is the match view of a source argument value: the
// confirmation families read the source argument's values from the main
// transaction by this key.
type derivedMatchData struct {
	key   string
	value string
}

func (derivedMatchData) Variable() variables.RuleVariable { return variables.Args }
func (m derivedMatchData) Key() string                    { return m.key }
func (m derivedMatchData) Value() string                  { return m.value }
func (derivedMatchData) Message() string                  { return "" }
func (derivedMatchData) Data() string                     { return "" }
func (derivedMatchData) ChainLevel() int                  { return 0 }

// derivedConfirmer holds the confirmation state for derived values of one
// request, reading the source values from the main transaction.
type derivedConfirmer struct {
	modes waiverModes
	ctx   waiverContext
	state plugintypes.TransactionState
	keyed collection.Keyed
}

// newDerivedConfirmer prepares derived-value confirmation against the main
// transaction's argument values.
func newDerivedConfirmer(main types.Transaction, modes waiverModes) *derivedConfirmer {
	state, ok := main.(plugintypes.TransactionState)
	if !ok {
		return nil
	}
	keyed, ok := state.Collection(variables.Args).(collection.Keyed)
	if !ok {
		return nil
	}
	return &derivedConfirmer{modes: modes, ctx: newWaiverContext(modes), state: state, keyed: keyed}
}

// confirms reports whether a match of id on candidate is confirmed by the
// source value's own confirmations. It returns true only when the derived
// text itself is inert under the rule family, in the value read and in the
// text the rule matched after its transformations, and every source value
// confirms.
func (c *derivedConfirmer) confirms(id int, candidate decodeCandidate, matched string, weight int) bool {
	if c == nil || candidate.saml {
		return false
	}
	key, ok := strings.CutPrefix(candidate.field, "ARGS:")
	if !ok || key == "" || !derivedCandidateSafe(c.modes, id, candidate.value) || !derivedCandidateSafe(c.modes, id, matched) {
		return false
	}
	source := literalArgumentValues(c.keyed, key)
	if len(source) == 0 {
		return false
	}
	for _, value := range source {
		data := derivedMatchData{key: key, value: value}
		if !c.sourceClaims(id, data, weight) {
			return false
		}
	}
	return true
}

// sourceClaims reports whether a confirmation family claims a match of id on
// the source argument value. It follows the same order as the main decision.
func (c *derivedConfirmer) sourceClaims(id int, data types.MatchData, weight int) bool {
	w := &c.ctx
	if w.waiveMatch(c.state, id, data, weight) {
		return true
	}
	// A source value proven inert markup cannot carry an event handler
	// attribute, so an XSS regex hit on derived text of it is ordinary text.
	if w.modes.markup && id >= 941000 && id < 942000 && w.arguments.inert(c.state, data) {
		w.removed += weight
		w.markup.add(id)
		return true
	}
	return false
}

// derivedCandidateSafe reports whether a derived value itself carries nothing
// active under the rule family that matched it. Command rules keep the
// sentence check; every other family requires inert text.
func derivedCandidateSafe(modes waiverModes, id int, value string) bool {
	if modes.unixCommands[id] != nil {
		return derivedSentenceSafe(modes, id, value)
	}
	if modes.windowsCommands[id] != nil {
		return false
	}
	if id == scriptCallRule {
		return derivedTextCommonInert(value) && onlyScriptWords(modes.files)(value)
	}
	return derivedTextInert(value)
}

// derivedTextInert reports whether a derived text value holds no way out of
// text: no markup angle bracket, no quote with an equals sign, no DOM name,
// no script URL scheme, nothing libinjection classifies as SQLi or XSS, and
// no other active script or markup syntax.
func derivedTextInert(value string) bool {
	if !derivedTextCommonInert(value) {
		return false
	}
	if strings.ContainsAny(value, "\"'`\\()[]{}<;\x00") {
		return false
	}
	if strings.Contains(strings.ToLower(value), "+adw-") || strings.Contains(strings.ToLower(value), "+ad4-") {
		return false
	}
	return !derivedActiveSyntax.MatchString(value)
}

// derivedTextCommonInert reports whether a derived text value holds no markup
// delimiter, DOM name, libinjection attack class or active URL scheme.
func derivedTextCommonInert(value string) bool {
	return utf8.ValidString(value) && derivedTextControlsValid(value) && !markupScript.MatchString(value) && markupText(value) && !injectionConfirmed(value) && !derivedTextActiveScheme(value)
}

// derivedTextControlsValid reports whether a derived text value holds no
// control character other than tab and line breaks.
func derivedTextControlsValid(value string) bool {
	for _, r := range value {
		if r < ' ' && r != '	' && r != '\n' && r != '\r' || r == 0x7f {
			return false
		}
	}
	return true
}

// derivedTextActiveScheme reports whether a derived text value carries a
// script or active document URL scheme, in plain or escaped spelling with
// white space between its letters.
func derivedTextActiveScheme(value string) bool {
	flat := derivedFlatText(value)
	for _, scheme := range []string{"javascript:", "vbscript:", "livescript:", "mocha:"} {
		if containsScheme(flat, scheme) {
			return true
		}
	}
	return derivedDataSchemeActive(flat)
}

// derivedFlatText returns value folded to lower case with HTML references
// decoded and white space and control characters removed.
func derivedFlatText(value string) string {
	text := value
	for i := 0; i < 2; i++ {
		if unescaped := html.UnescapeString(text); unescaped != text {
			text = unescaped
		}
	}
	var folded strings.Builder
	for _, r := range strings.ToLower(text) {
		if r <= ' ' || r == 0x7f {
			continue
		}
		folded.WriteRune(r)
	}
	return folded.String()
}

// derivedDataSchemeActive reports whether flat holds an active data URL.
func derivedDataSchemeActive(flat string) bool {
	for at := 0; at < len(flat); {
		next := strings.Index(flat[at:], "data:")
		if next < 0 {
			return false
		}
		pos := at + next
		if pos == 0 || !isSchemeLetter(flat[pos-1]) {
			if derivedDataURLActive(flat[pos+5:]) {
				return true
			}
		}
		at = pos + 5
	}
	return false
}

// derivedDataURLActive reports whether the part behind a data scheme names an
// active document or an encoded payload.
func derivedDataURLActive(rest string) bool {
	for _, mark := range []string{"text/html", "image/svg", "application/xhtml", "text/javascript", ";base64"} {
		if strings.Contains(rest, mark) {
			return true
		}
	}
	return strings.ContainsAny(rest, ",;")
}

// containsScheme reports whether flat holds scheme as a scheme, not inside a
// longer word.
func containsScheme(flat, scheme string) bool {
	at := strings.Index(flat, scheme)
	return at >= 0 && (at == 0 || !isSchemeLetter(flat[at-1]))
}

// isSchemeLetter reports whether c can stand in a word that ends in a scheme.
func isSchemeLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// derivedActiveSyntax finds active markup and script syntax that libinjection
// does not report on plain text: attribute assignments, global object access,
// CSS and template constructs, and the remaining deny-list keywords.
var derivedActiveSyntax = regexp.MustCompile(`(?i)(?:xlink:href|\bxmlns\b|\bxhtml\b|!entity\b|@import|;base64\b|pattern[ 	]*=|formaction\b|\b(?:style|src|href)\b[^=\n]{0,20}=|\b(?:self|document|this|top|window)[ 	]*(?:/\*|[)\[])|![!+ ]\[\]|\{\{.*?\}\})`)

// derivedThreshold reports whether a decode or literal batch still reaches
// the policy threshold after the confirmations of the source values remove
// the weight of the matches they confirm.
func (d *managedInspection) derivedThreshold(tx types.Transaction, confirmer *derivedConfirmer, candidates []decodeCandidate) bool {
	if !matchedInboundThreshold(tx) {
		return false
	}
	if confirmer == nil || !d.runtime.HasBlockingRule {
		return true
	}
	score, ok := inboundAnomalyScore(tx)
	if !ok {
		return true
	}
	byName := map[string][]decodeCandidate{}
	for _, candidate := range candidates {
		byName[candidate.name] = append(byName[candidate.name], candidate)
	}
	removed := derivedRemovedWeight(tx, confirmer, byName)
	return score-removed >= d.options.Threshold
}

// derivedRemovedWeight sums the severity weights of the batch's matches that
// the derived-value confirmations claim. The engine adds a rule's weight once
// per matched value of the rule that carries the weight action, so only the
// starter rule's own matched values count; a chain link's matched value does
// not carry the starter's weight again.
func derivedRemovedWeight(tx types.Transaction, confirmer *derivedConfirmer, byName map[string][]decodeCandidate) int {
	removed := 0
	for _, match := range tx.MatchedRules() {
		weight := proseSeverityWeight[strings.ToLower(match.Rule().Severity().String())]
		if weight == 0 {
			continue
		}
		id := match.Rule().ID()
		for _, data := range match.MatchedDatas() {
			if data.ChainLevel() != 0 {
				continue
			}
			candidate, found := matchCandidate(byName[data.Key()], data.Value())
			if found && confirmer.confirms(id, candidate, data.Value(), weight) {
				removed += weight
			}
		}
	}
	return removed
}

// matchCandidate picks the candidate whose value the rule matched. An exact
// value match is preferred; when the rule matched a transformed form of the
// value, the candidate is known only if one candidate carries that name, and
// an ambiguous choice is not confirmed.
func matchCandidate(named []decodeCandidate, value string) (decodeCandidate, bool) {
	if len(named) == 0 {
		return decodeCandidate{}, false
	}
	for _, candidate := range named {
		if candidate.value == value {
			return candidate, true
		}
	}
	if len(named) == 1 {
		return named[0], true
	}
	return decodeCandidate{}, false
}

// mergeDerivedWaivers folds the rule ids the derived-value confirmations
// waived into the result's evidence lists.
func (d *managedInspection) mergeDerivedWaivers(c *derivedConfirmer) {
	w := &c.ctx
	d.result.ProseWaived = mergeInts(d.result.ProseWaived, w.prose.ids)
	d.result.SearchWaived = mergeInts(d.result.SearchWaived, w.search.ids)
	d.result.PlaceholderWaived = mergeInts(d.result.PlaceholderWaived, w.quoted.ids)
	d.result.GraphQLWaived = mergeInts(d.result.GraphQLWaived, w.graphql.ids)
	d.result.RichTextWaived = mergeInts(d.result.RichTextWaived, w.richText.ids)
	d.result.MarkupWaived = mergeInts(d.result.MarkupWaived, w.markup.ids)
	d.result.XMLDocumentWaived = mergeInts(d.result.XMLDocumentWaived, w.xmlDocument.ids)
	d.result.ImageWaived = mergeInts(d.result.ImageWaived, w.image.ids)
	d.result.ODataWaived = mergeInts(d.result.ODataWaived, w.odataRules.ids)
	d.result.DomainWaived = mergeInts(d.result.DomainWaived, w.domain.ids)
	d.result.TemplateWaived = mergeInts(d.result.TemplateWaived, w.template.ids)
}

// mergeInts adds the ids of extra to existing, sorted with no duplicates.
func mergeInts(existing, extra []int) []int {
	if len(extra) == 0 {
		return existing
	}
	merged := append(append([]int{}, existing...), extra...)
	sort.Ints(merged)
	return slices.Compact(merged)
}

// derivedSentenceSafe reports whether a derived value matched a command rule
// only in an ordinary sentence reading: under the strict sentence check the
// main path applies, or where every remaining match is an ordinary word
// standing behind a clause separator whose clause reads as a sentence, with a
// plain rest.
func derivedSentenceSafe(modes waiverModes, id int, value string) bool {
	pattern := modes.unixCommands[id]
	if pattern == nil || value == "" || len(value) > sentenceMaxBytes || !utf8.ValidString(value) {
		return false
	}
	if onlySentencesFor(id, pattern, modes.files, []string{value}) {
		return true
	}
	set := sentenceWordNameSet(pattern, modes.files)
	if set == nil {
		return false
	}
	neutral := neutralSentencesFor(id, pattern, modes.files, neutralClauses(neutralEntities(neutralLinks(value))))
	return !pattern.MatchString(derivedNeutralClauseWords(neutral, set, pattern))
}

// derivedClauseAllow are the only ordinary words the derived clause check
// sets aside behind a clause separator. A word belongs on the list only
// when a command of that name, called with plain-word arguments, does
// nothing harmful on common systems: no file created, changed or read,
// nothing sent, no program started, no change of the session.
//
//   - Arch: the util-linux command prints the machine hardware name and
//     takes no file argument.
//   - Echo: the shell builtin writes its arguments to standard output and
//     does nothing else.
//   - Post: no command of this name exists on a common default
//     installation; the mail tool of this name ships only with an
//     optional mail system, so with plain-word arguments nothing runs.
//   - Sleep: with plain-word arguments the command exits with a usage
//     error before doing anything.
const derivedClauseAllow = `Arch|Echo|Post|Sleep`

// derivedClauseAllowSet is derivedClauseAllow as a lookup table, in the
// folded form the words are read.
var derivedClauseAllowSet = derivedClauseAllowMap()

// derivedClauseAllowMap builds the lookup table of derivedClauseAllow.
func derivedClauseAllowMap() map[string]bool {
	allowed := map[string]bool{}
	for _, word := range strings.Split(derivedClauseAllow, "|") {
		allowed[sentenceTimeFolded(word)] = true
	}
	return allowed
}

// derivedNeutralClauseWords replaces the ordinary words of a derived value
// that stand behind a clause separator and whose clause and rest read as a
// sentence.
func derivedNeutralClauseWords(value string, set *sentenceTimeNameSet, pattern *regexp.Regexp) string {
	if value == "" || pattern == nil {
		return value
	}
	candidates := sentenceWordCandidates(value)
	if len(candidates) == 0 {
		return value
	}
	chosen := make([]bool, len(candidates))
	spans := make([]sentenceWordSpan, 0, len(candidates))
	for i := len(candidates) - 1; i >= 0; i-- {
		if !derivedClauseWordChosen(value, candidates[i], spans, set, pattern) {
			continue
		}
		chosen[i] = true
		spans = append(spans, sentenceWordSpan{start: candidates[i].start, end: candidates[i].end})
	}
	return sentenceReplaceSpans(value, candidates, chosen)
}

// derivedClauseWordChosen reports whether one ordinary word of a derived
// value stands behind a claimable clause separator with a plain rest of at
// least the minimum sentence length.
func derivedClauseWordChosen(value string, candidate sentenceWordCandidate, spans []sentenceWordSpan, set *sentenceTimeNameSet, pattern *regexp.Regexp) bool {
	if candidate.risk || candidate.place != sentenceWordClause || !sentenceClauseContext(value, candidate.sign) {
		return false
	}
	if !derivedClauseAllowSet[sentenceTimeFolded(value[candidate.start:candidate.end])] {
		return false
	}
	rest := sentenceTransformed(value, candidate.end, sentenceLineEnd(value, candidate.end), spans)
	safe, _, words := sentenceRestSafe(rest, set, pattern)
	return safe && words >= sentenceClauseMinRest
}
