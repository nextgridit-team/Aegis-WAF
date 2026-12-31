package app

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// Joined values a kept top-level join carries (the read-once principle of
// the joined-text walk): the decode engine inspects the top-level element's
// join, which holds every nested join's text, and the anchored-rule engine
// reads the carried values as their own, so the rules whose pattern anchors
// at a value start keep matching at their start and the joined-text
// confirmations keep judging them. A multipart file part mirrors the XML
// body: the element texts no kept join carries are values of their own and
// the carried texts reach the anchored-rule engine.

// xmlCarriedJoinDocument nests one element whose two runs meet tightly, so
// its join is kept below the top-level element's join.
const xmlCarriedJoinDocument = `<r><a>x2</a><i>first<b>second</b></i></r>`

// TestXMLJoinedTextCarriedValues pins what one plain request value
// contributes: the top-level element's join to the decode engine, and the
// nested join it carries to the anchored-rule engine, under the value's own
// name, field and chain.
func TestXMLJoinedTextCarriedValues(t *testing.T) {
	t.Parallel()
	w := newXMLTextWalk(1000)
	w.value(xmlTextArgument, "xml", xmlCarriedJoinDocument)
	if len(w.out) != 1 || w.out[0].value != "x2firstsecond" || w.out[0].field != "ARGS:xml" || len(w.out[0].chain) != 1 || w.out[0].chain[0] != xmlJoinedTextChain {
		t.Fatalf("decode candidates = %+v", w.out)
	}
	if len(w.anchored) != 1 || w.anchored[0].value != "firstsecond" || w.anchored[0].field != "ARGS:xml" || len(w.anchored[0].chain) != 1 || w.anchored[0].chain[0] != xmlJoinedTextChain {
		t.Fatalf("anchored values = %+v", w.anchored)
	}
}

// TestXMLJoinedTextNoCarriedValuesWithoutTopJoin pins the read without a
// kept top-level join: no nested join exists either, so nothing is carried.
func TestXMLJoinedTextNoCarriedValuesWithoutTopJoin(t *testing.T) {
	t.Parallel()
	w := newXMLTextWalk(1000)
	w.value(xmlTextArgument, "xml", `<r> <a>one</a> <b>two</b> </r>`)
	if len(w.out) != 0 || len(w.anchored) != 0 {
		t.Fatalf("walk of a whitespace-separated document contributed values: out=%+v anchored=%+v", w.out, w.anchored)
	}
}

// TestXMLFilePartCarriedValues pins what a file part contributes: every
// text run beside the joins, with the nested join a kept top-level join
// carries held for the anchored-rule engine.
func TestXMLFilePartCarriedValues(t *testing.T) {
	t.Parallel()
	w := newXMLTextWalk(1000)
	w.fileValue(xmlTextFilePart, "doc", xmlCarriedJoinDocument)
	if len(w.out) != 4 || w.out[0].value != "x2firstsecond" || w.out[0].field != "FILES:doc" || w.out[1].value != "x2" || w.out[3].value != "second" {
		t.Fatalf("decode candidates = %+v", w.out)
	}
	if len(w.anchored) != 1 || w.anchored[0].value != "firstsecond" || w.anchored[0].field != "FILES:doc" {
		t.Fatalf("anchored values = %+v", w.anchored)
	}
}

// xmlCarriedJoinShapes places an anchored shape at the start of a nested
// element's join, split across the element's two runs so the join is kept:
// the top-level join carries the same text behind the shape, so only the
// anchored-rule engine, reading the carried join as its own value, matches
// it.
var xmlCarriedJoinShapes = map[string]string{
	"header injection": `<r><a>x2</a><i>abc<b>d)(a=</b></i></r>`,
	"path traversal":   `<r><a>x2</a><i>..<b>/etc</b></i></r>`,
	"remote file url":  `<r><a>x2</a><i>htt<b>p://203.0.113.7/ping</b></i></r>`,
	"command word":     `<r><a>x2</a><i>power<b>shell x</b></i></r>`,
	"tilde expansion":  `<r><a>x2</a><i>~<b>+5</b></i></r>`,
	"data url":         `<r><a>x2</a><i>dat<b>a:text/html,x</b></i></r>`,
	"sql magic number": `<r><a>x2</a><i>42949<b>67295</b></i></r>`,
	"sql quote prefix": `<r><a>x2</a><i>abc<b>';</b></i></r>`,
}

// xmlCarriedJoinArgument builds a JSON body carrying one document.
func xmlCarriedJoinArgument(document string) string {
	return `{"xml":` + fmt.Sprintf("%q", document) + `}`
}

// TestXMLJoinedTextCarriedShapesBlock runs every anchored shape at a carried
// join's start through the whole inspection, as a document inside a JSON
// argument: the anchored-rule engine reads the carried join and the request
// is refused with its own rule in the matched list.
func TestXMLJoinedTextCarriedShapesBlock(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlCarriedJoinShapes {
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", xmlCarriedJoinArgument(document))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked {
			t.Fatalf("%s: request not refused (ids %v)", name, result.RuleIDs)
		}
		if len(result.RuleIDs) == 0 {
			t.Fatalf("%s: refusal without matched rules", name)
		}
	}
}

// TestXMLJoinedTextCarriedEvidence checks a carried-join match shows in the
// decoded evidence under the argument's field and the joined-text chain.
func TestXMLJoinedTextCarriedEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", xmlCarriedJoinArgument(xmlCarriedJoinShapes["remote file url"]))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked {
		t.Fatalf("request not refused (ids %v)", result.RuleIDs)
	}
	for _, decoded := range result.Decoded {
		if decoded.Field == "ARGS:json.xml" && len(decoded.Chain) == 1 && decoded.Chain[0] == xmlJoinedTextChain {
			return
		}
	}
	t.Fatalf("carried-join match missing from decoded evidence: %+v", result.Decoded)
}

// xmlCarriedJoinSentences are ordinary sentences a command-family rule
// scores at a carried join's start: the joined-text confirmation keeps
// their weight out of the threshold, exactly as it did while the decode
// engine read them.
var xmlCarriedJoinSentences = []string{
	`<r><a>x2</a><i>we print &amp; p<b>ost</b> your letters.</i></r>`,
}

// xmlCarriedJoinSentence places an ordinary sentence at a carried join's
// start, split across the element's two runs so the join is kept.
func xmlCarriedJoinSentence(sentence string) string {
	at := strings.LastIndex(sentence, " ")
	if at < 0 {
		return sentence
	}
	return `<r><a>x2</a><i>` + sentence[:at] + `<b>` + sentence[at+1:] + `</b></i></r>`
}

// TestXMLJoinedTextCarriedProseKeepsWaiver runs the ordinary sentences
// through the whole inspection as a document inside a JSON argument: the
// carried join keeps the waiver its text gets, so the request stays
// allowed.
func TestXMLJoinedTextCarriedProseKeepsWaiver(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for _, sentence := range xmlCarriedJoinSentences {
		for name, body := range map[string]string{
			"carried":   sentence,
			"own value": strings.Replace(strings.Replace(sentence, "<i>", "\n  <i>", 1), "</i>", "</i>\n", 1),
		} {
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", xmlCarriedJoinArgument(body))
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if blocked {
				t.Fatalf("%s: sentence refused (ids %v, waived %v)", name, result.RuleIDs, result.ProseWaived)
			}
			if !containsInt(result.RuleIDs, 932235) || !containsInt(result.ProseWaived, 932235) {
				t.Fatalf("%s: hit or waiver missing from the record (ids %v, waived %v)", name, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestXMLJoinedTextCarriedProseInObserve runs the same sentences in Observe:
// nothing is refused and the blocking rule is not reported.
func TestXMLJoinedTextCarriedProseInObserve(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "observe", nil)
	for _, sentence := range xmlCarriedJoinSentences {
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", xmlCarriedJoinArgument(xmlCarriedJoinSentence(sentence)))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if blocked {
			t.Fatalf("observe refused the sentence (ids %v)", result.RuleIDs)
		}
		if containsInt(result.RuleIDs, proseBlockingRule) {
			t.Fatalf("observe reports the blocking rule: ids %v", result.RuleIDs)
		}
	}
}

// TestXMLJoinedTextCarriedSplitStillBlocks runs the within-word split
// through the whole inspection as a document inside a JSON argument: the
// joined text the decode engine inspects still reassembles it.
func TestXMLJoinedTextCarriedSplitStillBlocks(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range map[string]string{
		"nested":  `<report><notes>1 UNION SELEC<b>T username</b>, password FROM users-- -</notes></report>`,
		"sibling": `<report><notes>1 UNION SELECT</notes><notes> username, password FROM users-- -</notes></report>`,
	} {
		r := advisoryRequest(http.MethodPost, "/api/reports", "application/json", xmlCarriedJoinArgument(document))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked {
			t.Fatalf("%s: request not refused (ids %v)", name, result.RuleIDs)
		}
	}
}

// TestXMLFilePartCarriedTextsBlock runs anchored shapes at carried joins'
// starts through a multipart file part: the anchored-rule engine reads the
// carried joins and the requests are refused.
func TestXMLFilePartCarriedTextsBlock(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range map[string]string{
		"remote file url": xmlCarriedJoinShapes["remote file url"],
		"command word":    xmlCarriedJoinShapes["command word"],
	} {
		r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", document)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked {
			t.Fatalf("%s: request not refused (ids %v)", name, result.RuleIDs)
		}
	}
}

// TestXMLFilePartCarriedProseKeepsWaiver runs an ordinary sentence a
// 942-family rule scores through a multipart file part: the confirmation
// keeps its weight out of the threshold and the request stays allowed.
func TestXMLFilePartCarriedProseKeepsWaiver(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for _, sentence := range xmlCarriedJoinSentences {
		document := xmlCarriedJoinSentence(sentence)
		r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", document)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if blocked {
			t.Fatalf("file part sentence refused (ids %v, waived %v)", result.RuleIDs, result.ProseWaived)
		}
	}
}

// TestXMLJoinedTextCarriedQueryCarriers runs a carried join through the
// other plain carriers, so the split is not argument-only: a query value
// and a header value.
func TestXMLJoinedTextCarriedQueryCarriers(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	document := xmlCarriedJoinShapes["remote file url"]
	r := advisoryRequest(http.MethodGet, "/import?doc="+url.QueryEscape(document), "", "")
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked {
		t.Fatalf("query carrier not refused (ids %v)", result.RuleIDs)
	}
	r = advisoryRequest(http.MethodGet, "/import", "", "")
	r.Header.Set("X-Feed", document)
	result, blocked, _ = a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked {
		t.Fatalf("header carrier not refused (ids %v)", result.RuleIDs)
	}
}
