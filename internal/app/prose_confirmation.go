package app

import (
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	libinjection "github.com/corazawaf/libinjection-go"
)

// Prose confirmation (issue #148). CRS's SQLi (942) and XSS (941) regex rules
// score keywords such as "union ... select" or "javascript:" even in ordinary
// sentences, and one critical hit blocks at the default threshold. With prose
// confirmation on, CRS still scores and logs every hit, but the blocking
// decision (rule 949110) is taken here: the weight of a regex-only SQLi/XSS
// hit is not counted when every value it matched is plain prose — words and
// numbers separated by spaces and sentence punctuation, with no quote,
// operator, bracket or markup — and libinjection finds neither SQLi nor XSS in
// it. Request arguments and the element content of parsed XML documents
// (issue #165) qualify; XML attribute values never do. libinjection's own
// rules (941100, 941101, 942100) and every other family (RCE, LFI,
// protocol, ...) always count.

// proseBlockingRule is CRS's inbound anomaly evaluation; it runs as "pass" and
// Aegis applies the threshold after removing unconfirmed prose weight.
const proseBlockingRule = 949110

// proseMaxBytes bounds the values considered prose; longer values always count.
const proseMaxBytes = 4096

var proseValue = regexp.MustCompile(`^[\p{L}\p{N}]+(?:[ ,.!?:]+[\p{L}\p{N}]+)+[.!?]?$`)

var proseSeverityWeight = map[string]int{"critical": 5, "error": 4, "warning": 3, "notice": 2}

// proseConfirmable reports whether a rule is a regex-only SQLi or XSS rule.
func proseConfirmable(id int) bool {
	switch {
	case id == 941100 || id == 941101 || id == 942100:
		return false
	case id >= 941000 && id < 942000, id >= 942000 && id < 943000:
		return true
	}
	return false
}

// isProse reports whether a value is plain prose that libinjection does not
// classify as SQLi or XSS.
func isProse(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > proseMaxBytes || !proseValue.MatchString(value) {
		return false
	}
	if sqli, _ := libinjection.IsSQLi(value); sqli {
		return false
	}
	return !libinjection.IsXSS(value)
}

// proseOptions selects what prose confirmation accepts: confirm turns the
// waiver on; decoded also accepts argument values that are prose once
// percent-decoded (issue #217).
type proseOptions struct {
	confirm, decoded bool
}

// isDecodedProse reports whether a value that still carries percent or plus
// encoding (a multipart part, or a JSON string from a client that encoded the
// text) is plain prose after exactly one decoding. Query and urlencoded form
// values arrive decoded, but these do not, while CRS's urlDecodeUni
// transformation decodes them before its regex rules match the words. One
// decoding only: a value that still contains "%" afterwards (double encoding)
// or does not decode cleanly is not prose. isProse then applies the same
// shape, size and libinjection checks to the decoded text. The raw value is
// bounded by the same limit as prose itself.
func isDecodedProse(value string) bool {
	if len(value) > proseMaxBytes || !strings.ContainsAny(value, "%+") {
		return false
	}
	decoded, err := url.QueryUnescape(value)
	if err != nil || strings.Contains(decoded, "%") {
		return false
	}
	return isProse(decoded)
}

// proseArgument reports whether a matched variable is a request argument whose
// raw values (before CRS transformations) are all prose (or, with
// prose.decoded, prose after one percent-decoding), or an XML element
// content match (issue #165: parsed documents carry prose too, and the same
// regex-only SQLi/XSS families score it). XML content values share one
// collection key, so the waiver is per matched value; a document whose other
// elements are not prose keeps their weight. Attribute values are never
// waived.
func proseArgument(state plugintypes.TransactionState, data types.MatchData, prose proseOptions) bool {
	name := data.Variable().Name()
	if name == "REQUEST_XML" {
		// Element content only: the matched value itself must be plain
		// prose. isProse includes the libinjection checks, so a
		// transformation that happens to reveal prose-looking text from a
		// SQLi or XSS payload still counts.
		return data.Key() == "/*" && isProse(data.Value())
	}
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return false
	}
	keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
	if !ok {
		return false
	}
	return allProse(keyed.Get(data.Key()), prose)
}

// allProse reports whether there is at least one value and every value is
// prose, raw or (with prose.decoded) after one percent-decoding.
func allProse(values []string, prose proseOptions) bool {
	if len(values) == 0 {
		return false
	}
	for _, value := range values {
		if !isProse(value) && (!prose.decoded || !isDecodedProse(value)) {
			return false
		}
	}
	return true
}

// confirmation selects which unconfirmed weight proseDecision removes: prose
// SQLi/XSS weight (prose, and with decoded also percent-encoded prose, issue
// #217) and GraphQL grammar weight (graphql, issue #166).
type confirmation struct {
	prose, decoded, graphql bool
}

// proseDecision applies the anomaly threshold with unconfirmed weight removed:
// prose weight when c.prose is set, and grammar weight on the arguments that
// parse as GraphQL documents when c.graphql is set (issue #166; parsed only
// once the threshold was reached, and returned for the literal pass).
// evaluated reports that CRS found the threshold reached (949110 matched);
// block reports that it is still reached; waived and graphqlWaived list the
// rule ids whose weight was not counted. Anything it cannot read fails closed
// (block).
func proseDecision(tx types.Transaction, threshold int, c confirmation) (evaluated, block bool, waived, graphqlWaived []int, documents map[string]*graphqlDocument) {
	if !thresholdEvaluated(tx) {
		return false, false, nil, nil, nil
	}
	state, score, ok := inboundScore(tx)
	if !ok {
		return true, true, nil, nil, nil
	}
	if c.graphql {
		documents = graphqlArguments(tx)
	}
	w := waiver{state: state, prose: proseOptions{confirm: c.prose, decoded: c.decoded}, documents: documents}
	for _, match := range tx.MatchedRules() {
		w.add(match)
	}
	sort.Ints(w.waived)
	sort.Ints(w.graphqlWaived)
	return true, score-w.removed >= threshold, w.waived, w.graphqlWaived, documents
}

// thresholdEvaluated reports whether CRS's inbound evaluation (949110)
// matched, that is, CRS found the threshold reached.
func thresholdEvaluated(tx types.Transaction) bool {
	for _, match := range tx.MatchedRules() {
		if match.Rule().ID() == proseBlockingRule {
			return true
		}
	}
	return false
}

// inboundScore reads CRS's blocking inbound anomaly score; ok is false when
// the transaction state or the score cannot be read (the caller fails closed).
func inboundScore(tx types.Transaction) (state plugintypes.TransactionState, score int, ok bool) {
	state, ok = tx.(plugintypes.TransactionState)
	if !ok {
		return nil, 0, false
	}
	score, e := strconv.Atoi(strings.Join(state.Variables().TX().Get("blocking_inbound_anomaly_score"), ""))
	if e != nil {
		return nil, 0, false
	}
	return state, score, true
}

// waiver accumulates the weight proseDecision removes. CRS adds a rule's
// weight once per matched value, so the weight is removed per waived value;
// any other value of the same rule still counts. waived and graphqlWaived
// list each rule id once.
type waiver struct {
	state                 plugintypes.TransactionState
	prose                 proseOptions
	documents             map[string]*graphqlDocument
	removed               int
	waived, graphqlWaived []int
}

// rules reports whether a rule's weight may be waived as prose or as GraphQL
// grammar.
func (w *waiver) rules(id int) (prose, graphql bool) {
	return w.prose.confirm && proseConfirmable(id), len(w.documents) > 0 && graphqlConfirmable(id)
}

// add removes the weight of one matched rule's waivable values.
func (w *waiver) add(match types.MatchedRule) {
	id := match.Rule().ID()
	proseRule, graphqlRule := w.rules(id)
	weight := proseSeverityWeight[strings.ToLower(match.Rule().Severity().String())]
	if (!proseRule && !graphqlRule) || weight == 0 {
		return
	}
	for _, data := range match.MatchedDatas() {
		switch {
		case graphqlRule && graphqlArgument(w.documents, data):
			w.removed += weight
			w.graphqlWaived = appendOnce(w.graphqlWaived, id)
		case proseRule && proseArgument(w.state, data, w.prose):
			w.removed += weight
			w.waived = appendOnce(w.waived, id)
		}
	}
}

// appendOnce appends id unless ids already holds it.
func appendOnce(ids []int, id int) []int {
	if slices.Contains(ids, id) {
		return ids
	}
	return append(ids, id)
}
