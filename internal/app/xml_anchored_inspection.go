package app

import (
	"net/http"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// xmlCarriedTextChain names the element texts a kept join carries in the
// decoded-value evidence: a match under this chain fired on such a text
// read as its own value.
const xmlCarriedTextChain = "xml_carried_element_text"

// inspectCarriedTexts runs the element texts a kept XML join carries
// through the anchored-rule engine. Every rule that matches in the middle
// of a value reads those texts inside the joined view the main pass
// inspects; the value-start-anchored rules do not, so they get the texts
// here as their own values, exactly as they read them before the joined
// view carried them. Matches fold into the result like the decode
// engine's, under the inbound blocking evaluation the anchored engine
// carries beside its rules.
func (d *managedInspection) inspectCarriedTexts(main types.Transaction) (bool, int) {
	if d.runtime.AnchoredTextWAF == nil {
		return false, 0
	}
	state, ok := main.(plugintypes.TransactionState)
	if !ok {
		// The collections cannot be read, so the carried texts cannot be
		// inspected: fail closed like the decode pass's candidate read
		// (decodeCandidates), which treats the same failed cast as a limit.
		d.result.Inspection = "xml_limit"
		if d.options.Mode == "block" {
			return true, http.StatusForbidden
		}
		return false, 0
	}
	// The body processor stashed the carried texts under a key no rule
	// reads (xml_media.go); nothing to do when no kept join carried any.
	texts := state.Variables().RequestXML().Get(xmlCarriedTextsKey)
	if len(texts) == 0 {
		return false, 0
	}
	tx, e := d.newDecodeTransaction(d.runtime.AnchoredTextWAF)
	if e != nil {
		d.result.Inspection = "error"
		return true, http.StatusServiceUnavailable
	}
	if !d.runAnchoredTexts(tx, texts) {
		closeDecodeTransaction(tx)
		return true, http.StatusServiceUnavailable
	}
	matched := d.collectAnchoredTextMatches(tx, texts)
	closeDecodeTransaction(tx)
	if matched && d.options.Mode == "block" {
		return true, http.StatusForbidden
	}
	return false, 0
}

// runAnchoredTexts feeds the carried texts to one anchored-rule
// transaction as the element content of its XML collection and runs its
// phases. One transaction carries every text: the body processor already
// capped the values at the argument limit, so no batching is needed. It
// reports whether the transaction ran without an engine failure.
func (d *managedInspection) runAnchoredTexts(tx types.Transaction, texts []string) bool {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		d.result.Inspection = "error"
		return false
	}
	state.Variables().RequestXML().Set("/*", texts)
	tx.ProcessURI("/", http.MethodGet, "HTTP/1.1")
	tx.AddRequestHeader("Host", requestHost(d.request.Host))
	if tx.ProcessRequestHeaders() != nil {
		return false
	}
	if _, e := tx.ProcessRequestBody(); e != nil {
		// The anchored transaction carries no body, so a failure here is
		// an engine failure, not evidence about the request: fail closed.
		d.result.Inspection = "error"
		return false
	}
	return true
}

// collectAnchoredTextMatches records the anchored transaction's reportable
// matches into the result, like the decode engine's, and reports whether
// they crossed the inbound blocking threshold. The threshold decision is
// the main pass's own: the confirmations judge every match on the carried
// texts — the values they read before the joined view carried them — so a
// text that is plain prose keeps the waiver it had as a main-pass value,
// the waived rule ids are recorded the same way, and the weight a
// confirmation removes does not count toward the threshold.
func (d *managedInspection) collectAnchoredTextMatches(tx types.Transaction, texts []string) bool {
	hadBlocking := containsInt(d.result.RuleIDs, proseBlockingRule)
	candidates := make([]decodeCandidate, len(texts))
	for i, text := range texts {
		// The match data of the anchored rules names the XML collection
		// key they read, so the candidates carry that key as their name;
		// the field of the evidence is the request body the texts came
		// from.
		candidates[i] = decodeCandidate{name: "/*", field: "REQUEST_BODY", chain: []string{xmlCarriedTextChain}, value: text}
	}
	d.collectDecodeMatches(tx, candidates)
	_, matched, outcome := proseDecision(tx, d.options.Threshold, d.waiverModes(nil))
	if len(outcome.waived) > 0 {
		d.result.ProseWaived = mergeRuleIDs(d.result.ProseWaived, outcome.waived)
	}
	if !matched && !hadBlocking {
		d.result.RuleIDs = withoutRuleID(d.result.RuleIDs, proseBlockingRule)
	}
	return matched
}

// inspectCarriedJoinedValues runs the joined values and element texts a
// kept join carries — the values the joined-text walk no longer hands to
// the decode engine beside the join that contains them — through the
// anchored-rule engine. Every rule whose pattern can match in the middle of
// a value finds their text inside that join; the value-start-anchored rules
// do not, so they get the carried values here as their own values, exactly
// as the decode engine read them before the join carried them. The
// threshold decision is the joined-text walk's own: the confirmations judge
// every match on the value it was made on, so a carried value that is plain
// prose keeps the waiver it had as a decode-engine value, and the weight a
// confirmation removes does not count toward the threshold. It returns
// whether the request must be rejected and the status to use.
func (d *managedInspection) inspectCarriedJoinedValues(carried []decodeCandidate) (bool, int) {
	texts := make([]string, len(carried))
	evidence := make([]decodeCandidate, len(carried))
	for i, candidate := range carried {
		texts[i] = candidate.value
		// The anchored transaction reads the values under the XML
		// collection key its rules target, so the match data carries that
		// key; the field and chain keep naming where the value came from.
		evidence[i] = decodeCandidate{name: "/*", field: candidate.field, chain: candidate.chain, value: candidate.value}
	}
	tx, e := d.newDecodeTransaction(d.runtime.AnchoredTextWAF)
	if e != nil {
		d.result.Inspection = "error"
		return true, http.StatusServiceUnavailable
	}
	if !d.runAnchoredTexts(tx, texts) {
		closeDecodeTransaction(tx)
		return true, http.StatusServiceUnavailable
	}
	hadBlocking := containsInt(d.result.RuleIDs, proseBlockingRule)
	d.collectDecodeMatches(tx, evidence)
	matched := d.joinedTextThreshold(tx, evidence, d.waiverModes(nil))
	if !matched && !hadBlocking {
		d.result.RuleIDs = withoutRuleID(d.result.RuleIDs, proseBlockingRule)
	}
	closeDecodeTransaction(tx)
	if matched && d.options.Mode == "block" {
		return true, http.StatusForbidden
	}
	return false, 0
}
