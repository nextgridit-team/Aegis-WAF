package app

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

// Element texts a kept join carries are read by the anchored-rule engine as
// their own values (issue #1291): the rules whose patterns anchor at a value
// start keep matching them, while every other rule reads them inside the
// joined view. The bodies below place each anchored shape at a covered
// element-text start, after text the shape's own boundary alternative
// rejects, so only the anchored pass can catch it.

// xmlAnchoredShapes lists an anchored shape at a covered element-text start
// per rule family: the preceding text ends in a character the rule's
// boundary alternative does not accept, so the joined view hides the match.
var xmlAnchoredShapes = map[string]string{
	"header injection": `<r><a>x2</a><b>abcd)(a=</b></r>`,
	"path traversal":   `<r><a>x2</a><b>../etc</b></r>`,
	"remote file url":  `<r><a>x2</a><b>https://203.0.113.7/ping</b></r>`,
	"command word":     `<r><a>x2</a><b>powershell x</b></r>`,
	"tilde expansion":  `<r><a>x2</a><b>~+5</b></r>`,
	"data url":         `<r><a>x2</a><b>data:text/html,x</b></r>`,
	"css javascript":   `<r><a>ab</a><b>color=x:url(javascript:y</b></r>`,
	"sql magic number": `<r><a>x2</a><b>4294967295</b></r>`,
	"sql quote prefix": `<r><a>x2</a><b>abc';</b></r>`,
}

// TestXMLAnchoredTextsBlockAtCoveredStarts runs every anchored shape
// through the whole inspection: the carried element texts reach the
// anchored-rule engine and the request is refused.
func TestXMLAnchoredTextsBlockAtCoveredStarts(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, body := range xmlAnchoredShapes {
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/xml", body)
		if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); !blocked {
			t.Fatalf("%s: request not refused (ids %v)", name, result.RuleIDs)
		} else if len(result.RuleIDs) == 0 {
			t.Fatalf("%s: refusal without matched rules", name)
		}
	}
}

// TestXMLAnchoredTextsRecordCarriedEvidence checks a carried-text match
// shows in the decoded evidence under the carried-text chain.
func TestXMLAnchoredTextsRecordCarriedEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	r := advisoryRequest(http.MethodPost, "/api/feed", "application/xml", xmlAnchoredShapes["remote file url"])
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked {
		t.Fatalf("request not refused (ids %v)", result.RuleIDs)
	}
	for _, decoded := range result.Decoded {
		if decoded.Field == "REQUEST_BODY" && len(decoded.Chain) == 1 && decoded.Chain[0] == xmlCarriedTextChain {
			return
		}
	}
	t.Fatalf("carried-text match missing from decoded evidence: %+v", result.Decoded)
}

// xmlLinkedDocument builds an ordinary document made of short links and
// plain notes, the shape whose carried texts are the scheme-shaped ones.
func xmlLinkedDocument(links int) string {
	var b strings.Builder
	b.WriteString(`<rss version="2.0"><channel>`)
	for i := 0; i < links; i++ {
		fmt.Fprintf(&b, `<item><title>Item %d</title><link>https://example.com/news/%d</link><description>Item %d delivery note</description></item>`, i, i, i)
	}
	b.WriteString(`</channel></rss>`)
	return b.String()
}

// TestXMLLinkedDocumentStaysAllowed runs a document made only of short
// links through the whole inspection: the carried texts reach the anchored
// rules as values and nothing matches, so the request stays allowed.
func TestXMLLinkedDocumentStaysAllowed(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	r := advisoryRequest(http.MethodPost, "/api/feed", "application/xml", xmlLinkedDocument(250))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if blocked {
		t.Fatalf("linked document refused (ids %v)", result.RuleIDs)
	}
	if len(result.RuleIDs) > 0 || len(result.Decoded) > 0 {
		t.Fatalf("linked document recorded matches: ids %v decoded %+v", result.RuleIDs, result.Decoded)
	}
	if result.AnomalyScoreKnown && result.AnomalyScore > 0 {
		t.Fatalf("linked document anomaly score = %d, want 0", result.AnomalyScore)
	}
}
