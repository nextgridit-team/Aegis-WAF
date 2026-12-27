package app

import (
	"errors"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Joined element text of argument values (issue #738). A value that is one
// XML document is read by an application behind the gateway either as the raw
// string or through a DOM, and a DOM reader concatenates, for each element,
// every descendant text run. The signature engine inspects the raw string;
// this layer adds the joined text the DOM reader sees, as values of their own
// for the decode engine's detectors, with evidence in the decoded list under
// the chain name below. It follows the decode-inspection switch: the joined
// text is a derived value, like a Base64 layer, and a policy that turns the
// derived-value inspection off restores the previous behavior.

// xmlJoinedTextChain names the transformation from a raw argument value to
// its joined element text in the decoded evidence.
const xmlJoinedTextChain = "xml_joined_text"

// xmlTextMaxDepth bounds the nesting of one argument value parsed for its
// joined element text, the same order of magnitude as the engine's XML body
// recursion limit. A document nested past it is not one the inspection can
// read completely: the request is recorded as inspection "xml_limit" and
// Block mode refuses it, as the XML structure inspection does over its bounds.
const xmlTextMaxDepth = 1024

// xmlTextCandidate reports whether a value can be an XML document: after a
// byte-order mark and UTF-16 transcoding, markup begins with "<" after
// leading white space. The parse itself decides; this only keeps the common
// non-markup value out of it.
func xmlTextCandidate(value string) bool {
	data := utf8Text([]byte(value))
	trimmed := strings.TrimLeft(string(data), " \t\r\n")
	return strings.HasPrefix(trimmed, "<")
}

// xmlTextCandidates returns the joined element text of every argument value
// that parses as an XML document, as decode-engine candidates. limit is true
// when a bound was hit before the values could be read completely.
func xmlTextCandidates(tx types.Transaction) (out []decodeCandidate, limit bool) {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil, true
	}
	seen := map[string]bool{}
	for _, match := range state.Variables().Args().FindAll() {
		name, value := match.Key(), match.Value()
		if !xmlTextCandidate(value) {
			continue
		}
		read, err := readAegisXML(strings.NewReader(value), aegisXMLLimits{maxDepth: xmlTextMaxDepth})
		if err != nil {
			if errors.Is(err, errAegisXMLDepth) {
				return out, true
			}
			// A read that still produced joined element text stands beside a
			// policy error, most often an entity reference beyond the XML 1.0
			// set: the decoder reads it the way a lenient DOM reader does, so
			// that text is what the application joins and it is kept. A read
			// that produced nothing cannot be joined and is left to the raw
			// value's own inspection.
			if !errors.Is(err, errAegisXMLNotDocument) && len(read.joined) == 0 {
				continue
			}
		}
		for _, joined := range read.joined {
			key := name + "\x00" + joined
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, decodeCandidate{name: name, field: "ARGS:" + name, chain: []string{xmlJoinedTextChain}, value: joined})
		}
	}
	return out, false
}
