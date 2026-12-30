package app

import (
	"html"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/types"
)

// Joined element text confirmation (issue #1101). A request value that is an
// XML or HTML document is also inspected as the element text a DOM reader
// joins for every element (issues #738, #747, #755, #756). A rule hit on that
// text is judged by the joined text itself: its weight is removed only when
// the text passes the confirmation the plain argument channel would apply to
// the same text. The one addition is the command-rule clause list below,
// which #1137 directs to hold words whose command cannot harm a common system.
//
// Only the joined-text walk's own values qualify. A value Aegis decoded from
// Base64 or another layer is never confirmed, and neither is a value from
// another derived pass.

const (
	// joinedTextClauseAllow are the only ordinary words the joined element
	// text clause check sets aside behind a clause separator. A word belongs
	// on the list only when a command of that name, called with plain-word
	// arguments, does nothing harmful on common systems: no file created,
	// changed or read, nothing sent, no program started, no change of the
	// session.
	//
	//   - Arch: the util-linux command prints the machine hardware name and
	//     takes no file or program argument.
	//   - Echo: the shell builtin writes its arguments to standard output and
	//     does nothing else.
	//   - Post: no command of this name exists on a common default
	//     installation; the mail tool of this name ships only with an
	//     optional mail system, so with plain-word arguments nothing runs.
	//   - Sleep: with numeric operands only it delays; any other plain word
	//     is a usage error. It creates, reads or changes no file, sends
	//     nothing, starts no program and changes no session.
	joinedTextClauseAllow = `Arch|Echo|Post|Sleep`
)

// joinedTextClauseAllowSet is joinedTextClauseAllow as a lookup table, in
// the folded form the words are read.
var joinedTextClauseAllowSet = joinedTextClauseAllowMap()

// joinedTextClauseAllowMap builds the lookup table of joinedTextClauseAllow.
func joinedTextClauseAllowMap() map[string]bool {
	allowed := map[string]bool{}
	for _, word := range strings.Split(joinedTextClauseAllow, "|") {
		allowed[sentenceTimeFolded(word)] = true
	}
	return allowed
}

// joinedTextCandidate reports whether a candidate is one of the joined-text
// walk's own values: its only chain step is the joined-text walk itself. A
// value the decode pass unwrapped carries its decode chain first, so it never
// qualifies.
func joinedTextCandidate(candidate decodeCandidate) bool {
	return len(candidate.chain) == 1 && candidate.chain[0] == xmlJoinedTextChain
}

// joinedTextThreshold reports whether a decode or literal batch still reaches
// the policy threshold after the joined element text confirmations remove the
// weight of the matches they confirm.
func (d *managedInspection) joinedTextThreshold(tx types.Transaction, candidates []decodeCandidate, modes waiverModes) bool {
	if !matchedInboundThreshold(tx) {
		return false
	}
	if !d.runtime.HasBlockingRule {
		return true
	}
	removed, ids := joinedTextRemovedWeight(tx, candidates, modes)
	if len(ids) > 0 {
		d.result.ProseWaived = mergeRuleIDs(d.result.ProseWaived, ids)
	}
	score, ok := inboundAnomalyScore(tx)
	if !ok {
		return true
	}
	if score-removed >= d.options.Threshold {
		return true
	}
	return false
}

// joinedTextRemovedWeight sums the severity weights of the batch's matches
// that the joined element text confirmations claim. The engine adds a rule's
// weight once per matched value of the rule that carries the weight action,
// so only the starter rule's own matched values count; a chain link's matched
// value does not carry the starter's weight again.
func joinedTextRemovedWeight(tx types.Transaction, candidates []decodeCandidate, modes waiverModes) (int, []int) {
	index := joinedTextCandidateIndex(candidates)
	if len(index.joined) == 0 {
		return 0, nil
	}
	removed := 0
	seen := map[int]bool{}
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if id == proseBlockingRule {
			continue
		}
		weight := proseSeverityWeight[strings.ToLower(match.Rule().Severity().String())]
		if weight == 0 {
			continue
		}
		for _, data := range match.MatchedDatas() {
			if data.ChainLevel() != 0 || !joinedTextMatchConfirmed(modes, id, index, data) {
				continue
			}
			removed += weight
			seen[id] = true
		}
	}
	return removed, sortedRuleIDs(seen)
}

// joinedTextIndex holds a batch's joined element text candidates by candidate
// name, the key the decode envelope uses, beside the count of every candidate
// under each name. A match is attributed to a joined candidate by name only
// when the name carries no other candidate the rule could have matched.
type joinedTextIndex struct {
	joined map[string][]decodeCandidate
	total  map[string]int
}

// joinedTextCandidateIndex groups a batch's candidates by candidate name and
// keeps the joined element text candidates of each name.
func joinedTextCandidateIndex(candidates []decodeCandidate) joinedTextIndex {
	index := joinedTextIndex{joined: map[string][]decodeCandidate{}, total: map[string]int{}}
	for _, candidate := range candidates {
		index.total[candidate.name]++
		if joinedTextCandidate(candidate) {
			index.joined[candidate.name] = append(index.joined[candidate.name], candidate)
		}
	}
	return index
}

// joinedTextMatchConfirmed reports whether one matched value of rule id on a
// joined element text candidate passes the confirmation on its own text.
func joinedTextMatchConfirmed(modes waiverModes, id int, index joinedTextIndex, data types.MatchData) bool {
	candidate, found := matchJoinedTextCandidate(index.joined[data.Key()], index.total[data.Key()], data.Value())
	return found && joinedTextValueConfirmed(modes, id, candidate.value) && joinedTextValueConfirmed(modes, id, data.Value())
}

// sortedRuleIDs returns the keys of seen as a sorted slice, or nil when none.
func sortedRuleIDs(seen map[int]bool) []int {
	if len(seen) == 0 {
		return nil
	}
	ids := make([]int, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}

// matchJoinedTextCandidate picks the joined-text candidate whose value the
// rule matched. An exact value match is preferred; when the rule matched a
// transformed form of the value, the candidate is known only if one joined
// candidate carries that name and no other candidate of the batch carries the
// name, since a sibling value such as a decoded layer's could have produced
// the match. An ambiguous choice is not confirmed.
func matchJoinedTextCandidate(named []decodeCandidate, total int, value string) (decodeCandidate, bool) {
	if len(named) == 0 {
		return decodeCandidate{}, false
	}
	for _, candidate := range named {
		if candidate.value == value {
			return candidate, true
		}
	}
	if len(named) == 1 && total == 1 {
		return named[0], true
	}
	return decodeCandidate{}, false
}

// joinedTextValueConfirmed reports whether a joined element text value passes
// the confirmation for a match of id: the sentence check for the Unix command
// rules, the script-word check for 941390, and plain prose for the regex SQLi
// and XSS rules. Everything else keeps its weight.
func joinedTextValueConfirmed(modes waiverModes, id int, value string) bool {
	if modes.unixCommands[id] != nil {
		return joinedTextSentenceSafe(modes, id, value)
	}
	if modes.windowsCommands[id] != nil {
		return false
	}
	if id == scriptCallRule {
		return modes.structured && joinedTextCommonInert(value) && onlyScriptWords(modes.files)(value)
	}
	if proseConfirmable(id) {
		return modes.prose && isElementProse(value) && joinedTextCommonInert(value)
	}
	return false
}

// joinedTextSentenceSafe reports whether a joined element text value matched
// a Unix command rule only in an ordinary sentence reading: under the strict
// sentence check the main path applies, or where every remaining match is a
// word of joinedTextClauseAllow standing behind a clause separator whose
// clause reads as a sentence, with a plain rest.
func joinedTextSentenceSafe(modes waiverModes, id int, value string) bool {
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
	return !pattern.MatchString(joinedTextNeutralClauseWords(neutral, set, pattern))
}

// joinedTextNeutralClauseWords replaces the allowed ordinary words of a
// joined element text value that stand behind a clause separator and whose
// clause and rest read as a sentence.
func joinedTextNeutralClauseWords(value string, set *sentenceTimeNameSet, pattern *regexp.Regexp) string {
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
		if !joinedTextClauseWordChosen(value, candidates[i], spans, set, pattern) {
			continue
		}
		chosen[i] = true
		spans = append(spans, sentenceWordSpan{start: candidates[i].start, end: candidates[i].end})
	}
	return sentenceReplaceSpans(value, candidates, chosen)
}

// joinedTextClauseWordChosen reports whether one ordinary word of a joined
// element text value is on the clause list and stands behind a claimable
// clause separator with a plain rest of at least the minimum sentence length.
func joinedTextClauseWordChosen(value string, candidate sentenceWordCandidate, spans []sentenceWordSpan, set *sentenceTimeNameSet, pattern *regexp.Regexp) bool {
	if candidate.risk || candidate.place != sentenceWordClause || !sentenceClauseContext(value, candidate.sign) {
		return false
	}
	if !joinedTextClauseAllowSet[sentenceTimeFolded(value[candidate.start:candidate.end])] {
		return false
	}
	rest := sentenceTransformed(value, candidate.end, sentenceLineEnd(value, candidate.end), spans)
	safe, _, words := sentenceRestSafe(rest, set, pattern)
	return safe && words >= sentenceClauseMinRest
}

// joinedTextCommonInert reports whether a joined element text value holds no
// markup delimiter, DOM name, libinjection attack class or active URL scheme.
func joinedTextCommonInert(value string) bool {
	return utf8.ValidString(value) && joinedTextControlsValid(value) && !markupScript.MatchString(value) && markupText(value) && !injectionConfirmed(value) && !joinedTextActiveScheme(value)
}

// joinedTextControlsValid reports whether a joined element text value holds
// no control character other than tab and line breaks.
func joinedTextControlsValid(value string) bool {
	for _, r := range value {
		if r < ' ' && r != '\t' && r != '\n' && r != '\r' || r == 0x7f {
			return false
		}
	}
	return true
}

// joinedTextActiveScheme reports whether a joined element text value carries
// a script or active document URL scheme, in plain or escaped spelling with
// white space between its letters.
func joinedTextActiveScheme(value string) bool {
	flat := joinedTextFlatText(value)
	for _, scheme := range []string{"javascript:", "vbscript:", "livescript:", "mocha:"} {
		if containsScheme(flat, scheme) {
			return true
		}
	}
	return joinedTextDataSchemeActive(flat)
}

// joinedTextFlatText returns value folded to lower case with HTML references
// decoded and white space and control characters removed.
func joinedTextFlatText(value string) string {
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

// joinedTextDataSchemeActive reports whether flat holds an active data URL.
func joinedTextDataSchemeActive(flat string) bool {
	for at := 0; at < len(flat); {
		next := strings.Index(flat[at:], "data:")
		if next < 0 {
			return false
		}
		pos := at + next
		if pos == 0 || !isSchemeLetter(flat[pos-1]) {
			if joinedTextDataURLActive(flat[pos+5:]) {
				return true
			}
		}
		at = pos + 5
	}
	return false
}

// joinedTextDataURLActive reports whether the part behind a data scheme names
// an active document or an encoded payload.
func joinedTextDataURLActive(rest string) bool {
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

// mergeRuleIDs adds the ids of extra to existing, sorted with no duplicates.
func mergeRuleIDs(existing, extra []int) []int {
	if len(extra) == 0 {
		return existing
	}
	merged := append(append([]int{}, existing...), extra...)
	sort.Ints(merged)
	return slices.Compact(merged)
}
