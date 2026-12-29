package app

import (
	"errors"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Joined element text of request values (issue #738). A value that is one
// XML document is read by an application behind the gateway either as the
// raw string or through a DOM, and a DOM reader concatenates, for each
// element, every descendant text run. The signature engine inspects the raw
// string; this layer adds the joined text the DOM reader sees, as values of
// their own for the decode engine's detectors, with evidence in the decoded
// list under the chain name below. It follows the decode-inspection switch:
// the joined text is a derived value, like a Base64 layer, and a policy that
// turns the derived-value inspection off restores the previous behavior.

// xmlJoinedTextChain names the transformation from a raw request value to
// its joined element text in the decoded evidence.
const xmlJoinedTextChain = "xml_joined_text"

// xmlTextMaxDepth bounds the nesting of one request value parsed for its
// joined element text, the same order of magnitude as the engine's JSON body
// recursion limit. A document nested past it is not one the inspection can
// read completely: the request is recorded as inspection "xml_limit" and
// Block mode refuses it, as the XML structure inspection does over its bounds.
const xmlTextMaxDepth = 1024

// xmlTextCandidate reports whether a value can be an XML document: markup
// begins with "<" after leading white space. The parse itself decides; this
// only keeps the common non-markup value out of it.
func xmlTextCandidate(value string) bool {
	trimmed := strings.TrimLeft(value, " \t\r\n")
	return strings.HasPrefix(trimmed, "<")
}

// xmlTextWalk accumulates the joined-text candidates of one request: the
// candidates found so far, the values already walked and whether a bound was
// hit before a value could be read completely.
type xmlTextWalk struct {
	out   []decodeCandidate
	seen  map[string]bool
	limit bool
	chain []string
}

// newXMLTextWalk starts a walk over the plain request values.
func newXMLTextWalk() *xmlTextWalk {
	return &xmlTextWalk{seen: map[string]bool{}, chain: []string{xmlJoinedTextChain}}
}

// value walks one request value under the plain joined-text chain.
func (w *xmlTextWalk) value(name, field, value string) {
	w.document(name, field, value, w.chain)
}

// document parses one request value as an XML document and appends the
// joined element text it yields as decode-engine candidates under name and
// field, reached through chain, recording whether a bound was hit before the
// value could be read completely.
func (w *xmlTextWalk) document(name, field, value string, chain []string) {
	if !xmlTextCandidate(value) {
		return
	}
	read, err := readAegisXML(strings.NewReader(value), aegisXMLLimits{maxDepth: xmlTextMaxDepth})
	if err != nil {
		if errors.Is(err, errAegisXMLDepth) {
			w.limit = true
			return
		}
		// A read that still produced values stands beside an error; a read
		// that produced nothing cannot be joined and is left to the raw
		// value's own inspection.
		if len(read.joined) == 0 {
			return
		}
	}
	for _, text := range read.joined {
		key := name + "\x00" + text
		if w.seen[key] {
			continue
		}
		w.seen[key] = true
		w.out = append(w.out, decodeCandidate{name: name, field: field, chain: chain, value: text})
	}
}

// xmlTextCandidates returns the joined element text of every request
// argument value that parses as an XML document, as decode-engine candidates.
// limit is true when a bound was hit before the values could be read
// completely.
func xmlTextCandidates(tx types.Transaction) (out []decodeCandidate, limit bool) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil, true
	}
	w := newXMLTextWalk()
	for _, match := range state.Variables().Args().FindAll() {
		w.value(match.Key(), "ARGS:"+match.Key(), match.Value())
	}
	return w.out, w.limit
}
