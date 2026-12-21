package app

import (
	"regexp"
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

// proseArgument reports whether a matched variable is a request argument whose
// raw values (before CRS transformations) are all prose, or an XML element
// content match (issue #165: parsed documents carry prose too, and the same
// regex-only SQLi/XSS families score it). XML content values share one
// collection key, so the waiver is per matched value; a document whose other
// elements are not prose keeps their weight. Attribute values are never
// waived.
func proseArgument(state plugintypes.TransactionState, data types.MatchData) bool {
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
	raw := keyed.Get(data.Key())
	if len(raw) == 0 {
		return false
	}
	for _, value := range raw {
		if !isProse(value) {
			return false
		}
	}
	return true
}

// proseDecision applies the anomaly threshold with unconfirmed weight removed:
// prose weight when prose is set, and grammar weight on the arguments that
// parse as GraphQL documents when graphql is set (issue #166; parsed only
// once the threshold was reached, and returned for the literal pass).
// evaluated reports that CRS found the threshold reached (949110 matched);
// block reports that it is still reached; waived and graphqlWaived list the
// rule ids whose weight was not counted. Anything it cannot read fails closed
// (block).
func proseDecision(tx types.Transaction, threshold int, prose, graphql bool) (evaluated, block bool, waived, graphqlWaived []int, documents map[string]*graphqlDocument) {
	for _, match := range tx.MatchedRules() {
		if match.Rule().ID() == proseBlockingRule {
			evaluated = true
		}
	}
	if !evaluated {
		return false, false, nil, nil, nil
	}
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return true, true, nil, nil, nil
	}
	score, e := strconv.Atoi(strings.Join(state.Variables().TX().Get("blocking_inbound_anomaly_score"), ""))
	if e != nil {
		return true, true, nil, nil, nil
	}
	if graphql {
		documents = graphqlArguments(tx)
	}
	// CRS adds a rule's weight once per matched value, so the weight is
	// removed per waived value; any other value of the same rule still counts.
	removed := 0
	seen, seenGraphQL := map[int]bool{}, map[int]bool{}
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		proseRule, graphqlRule := prose && proseConfirmable(id), len(documents) > 0 && graphqlConfirmable(id)
		if !proseRule && !graphqlRule {
			continue
		}
		weight := proseSeverityWeight[strings.ToLower(match.Rule().Severity().String())]
		if weight == 0 {
			continue
		}
		for _, data := range match.MatchedDatas() {
			switch {
			case graphqlRule && graphqlArgument(documents, data):
				removed += weight
				if !seenGraphQL[id] {
					seenGraphQL[id] = true
					graphqlWaived = append(graphqlWaived, id)
				}
			case proseRule && proseArgument(state, data):
				removed += weight
				if !seen[id] {
					seen[id] = true
					waived = append(waived, id)
				}
			}
		}
	}
	sort.Ints(waived)
	sort.Ints(graphqlWaived)
	return true, score-removed >= threshold, waived, graphqlWaived, documents
}
