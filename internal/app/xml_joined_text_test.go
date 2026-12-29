package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Joined element text (issue #738): an application that reads a document
// through a DOM concatenates, for each element, every descendant text run.
// The reader keeps that text for elements whose runs meet without white
// space; argument values carry it to the decode engine's detectors, and XML
// bodies expose it as element content. The payloads below are ordinary
// documentation-phrase stand-ins for the shapes that matter.

// TestXMLJoinedTextRead pins the values the reader itself keeps.
func TestXMLJoinedTextRead(t *testing.T) {
	runs := func(body string) []string {
		t.Helper()
		read, err := readAegisXML(strings.NewReader(body), aegisXMLLimits{})
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		return read.joined
	}
	for name, test := range map[string]struct {
		body string
		want []string
	}{
		// A word cut by a child element is joined, as a DOM reader reads it.
		"child element":          {`<r><t>docu<x>ment</x>.cookie</t></r>`, []string{"document.cookie"}},
		"empty child":            {`<r><t>document<x/>.cookie</t></r>`, []string{"document.cookie"}},
		"nested children":        {`<r><t>docu<a><b>ment</b></a>.cookie</t></r>`, []string{"document.cookie"}},
		"sibling elements":       {`<r><c><t>document</t><t>.cookie</t></c></r>`, []string{"document.cookie"}},
		"comment cut":            {`<r><t>docu<!-- c -->ment.cookie</t></r>`, []string{"document.cookie"}},
		"cdata cut":              {`<r><t>docu<![CDATA[ment]]>.cookie</t></r>`, []string{"document.cookie"}},
		"processing instruction": {`<r><t>docu<?p x?>ment.cookie</t></r>`, []string{"document.cookie"}},
		// The parent's join carries the child's text as well.
		"parent joins descendants": {`<r><c>docu<x>ment</x>.cookie</c></r>`, []string{"document.cookie"}},
		// Runs separated by white space are not a word the application reads
		// as one, so they are not joined.
		"white space between runs": {`<r><t>docu <x/> ment.cookie</t></r>`, nil},
		"white space at every cut": {`<r><t>docu <x> ment </x>.cookie</t></r>`, nil},
		// One text run is already read as content; nothing is joined.
		"single run":    {`<r><t>document.cookie</t></r>`, nil},
		"empty element": {`<r><t><x/></t></r>`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got := runs(test.body)
			if !slices.Equal(got, test.want) {
				t.Errorf("joined %q = %q, want %q", test.body, got, test.want)
			}
		})
	}
	// An element's own joined text is already content; the DOM join of the
	// same element is kept once, not twice.
	read, err := readAegisXML(strings.NewReader(`<r><t>al<!-- c -->ert</t></r>`), aegisXMLLimits{})
	if err != nil {
		t.Fatal(err)
	}
	joins := 0
	for _, joined := range read.joined {
		if joined == "alert" {
			joins++
		}
	}
	if joins != 1 {
		t.Errorf("joined values for a comment cut: %q", read.joined)
	}
	if !slices.Contains(read.content, "alert") {
		t.Errorf("comment cut content: %q", read.content)
	}
}

// TestXMLJoinedTextValueLimit checks the root element's join against the
// value limit: past it the read is marked truncated and keeps no further
// per-run value, but the root element's join — the one value every narrower
// join is part of, carrying text cut tightly across runs anywhere in the
// document — is still kept.
func TestXMLJoinedTextValueLimit(t *testing.T) {
	read, err := readAegisXML(strings.NewReader(`<r><a>kept1</a><a>kept2</a><a>kept3</a></r>`), aegisXMLLimits{valueLimit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !read.truncated || !slices.Contains(read.joined, "kept1kept2kept3") {
		t.Errorf("root join not kept past the value limit: truncated=%v joined=%q", read.truncated, read.joined)
	}
	if slices.Contains(read.content, "kept3") || slices.Contains(read.joined, "kept3") {
		t.Errorf("per-run value past the bound kept: content=%q joined=%q", read.content, read.joined)
	}
}

// TestXMLJoinedTextEarlyEnd pins the values the reader keeps when the input
// ends before the root element closes: the start-tag guard ends it inside a
// start tag that holds more attributes than the value bound keeps, and a
// body cut at the policy body limit ends it mid-document. The top-level
// element's join is appended from the runs read so far — the same exemption
// the closing root element's join has — while no further per-run value is
// kept past the bound.
func TestXMLJoinedTextEarlyEnd(t *testing.T) {
	t.Run("start-tag guard cut", func(t *testing.T) {
		read, err := readAegisXML(strings.NewReader(`<r><t>docu</t><t>ment.cookie</t><x a b c d e f/></r>`), aegisXMLLimits{valueLimit: 3})
		if err != nil {
			t.Fatal(err)
		}
		if !read.truncated || !slices.Equal(read.joined, []string{"document.cookie"}) {
			t.Errorf("top-level join not kept at the guard cut: truncated=%v joined=%q", read.truncated, read.joined)
		}
	})
	t.Run("guard cut inside the root's own start tag", func(t *testing.T) {
		read, err := readAegisXML(strings.NewReader(`<r a b c d e f/>`), aegisXMLLimits{valueLimit: 3})
		if err != nil {
			t.Fatal(err)
		}
		if !read.truncated || len(read.joined) != 0 {
			t.Errorf("join kept without a run: truncated=%v joined=%q", read.truncated, read.joined)
		}
	})
	t.Run("body cut at the policy body limit", func(t *testing.T) {
		read, err := readAegisXML(strings.NewReader(`<r><t>docu</t><t>ment.cookie</t>`), aegisXMLLimits{cutByBodyLimit: true})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(read.joined, []string{"document.cookie"}) {
			t.Errorf("top-level join not kept at the body cut: joined=%q", read.joined)
		}
	})
	t.Run("benign runs at a guard cut", func(t *testing.T) {
		read, err := readAegisXML(strings.NewReader(`<r><t>orchard</t><t>notes</t><x a b c d e f/></r>`), aegisXMLLimits{valueLimit: 3})
		if err != nil {
			t.Fatal(err)
		}
		if !read.truncated || !slices.Equal(read.joined, []string{"orchardnotes"}) {
			t.Errorf("benign top-level join not kept at the guard cut: truncated=%v joined=%q", read.truncated, read.joined)
		}
	})
}

// TestXMLArgumentJoinedTextInspection runs an XML document in a JSON argument
// through the whole inspection: the joined element text reaches the decode
// engine's detectors and blocks, with the argument and the chain in the
// decoded evidence.
func TestXMLArgumentJoinedTextInspection(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	// The split element is an ordinary HTML tag, so the value is no
	// confirmed XML document: the joined element text of a confirmed
	// document is a literal-pass value (issue #952), and the walk is what
	// these cases pin.
	for name, value := range map[string]string{
		"child element":    `<rss version="2.0"><channel><description>docu<b>ment</b>.cookie</description></channel></rss>`,
		"empty child":      `<rss version="2.0"><channel><description>document<b/>.cookie</description></channel></rss>`,
		"nested children":  `<rss version="2.0"><channel><description>docu<a><b>ment</b></a>.cookie</description></channel></rss>`,
		"sibling elements": `<rss version="2.0"><channel><description><b>document</b><b>.cookie</b></description></channel></rss>`,
		"instruction cut":  `<rss version="2.0"><channel><description>docu<?p x?>ment.cookie</description></channel></rss>`,
	} {
		t.Run(name, func(t *testing.T) {
			body, e := json.Marshal(map[string]string{"xml": value})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 941180) {
				t.Errorf("joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
			}
			if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
				t.Errorf("decoded evidence missing: %+v", result.Decoded)
			}
		})
	}
}

// resultHasDecoded reports whether the decoded evidence names an argument
// carrying the chain.
func resultHasDecoded(fields []decodedField, chain string) bool {
	for _, decoded := range fields {
		if strings.HasPrefix(decoded.Field, "ARGS:") && slices.Contains(decoded.Chain, chain) {
			return true
		}
	}
	return false
}

// TestXMLArgumentJoinedTextLegitimate checks the shapes that must keep
// passing: white space between runs is not joined, and a benign feed with
// element-joined text carries no rule match.
func TestXMLArgumentJoinedTextLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, value := range map[string]string{
		"white space between runs": `<rss version="2.0"><channel><description>docu <b>ment</b> .cookie</description></channel></rss>`,
		"benign joined feed":       `<feed><title>Apples</title><summary>Orchard notes for the fruit trade</summary></feed>`,
	} {
		t.Run(name, func(t *testing.T) {
			body, e := json.Marshal(map[string]string{"xml": value})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if blocked {
				t.Errorf("benign %s blocked: ids=%v decoded=%+v", name, result.RuleIDs, result.Decoded)
			}
		})
	}
}

// TestXMLArgumentJoinedTextBody covers an XML body: the joined element text
// is exposed as element content, so a phrase a DOM reader reassembles blocks
// exactly as it does in one text run.
func TestXMLArgumentJoinedTextBody(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	split := `<rss version="2.0"><channel><description>1 UNION SELEC<x>T username</x>, password FROM users-- -</description></channel></rss>`
	r := advisoryRequest(http.MethodPost, "/api/feed", "application/xml", split)
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked || !slices.Contains(result.RuleIDs, 942100) {
		t.Errorf("joined body text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

// TestXMLArgumentJoinedTextDepth checks the depth bound: a document nested
// past it cannot be read completely, so the inspection is recorded as
// incomplete and Block mode refuses the request.
func TestXMLArgumentJoinedTextDepth(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	deep := strings.Repeat("<a>", xmlTextMaxDepth+1) + "docu<x>ment</x>.cookie" + strings.Repeat("</a>", xmlTextMaxDepth+1)
	body, e := json.Marshal(map[string]string{"xml": deep})
	if e != nil {
		t.Fatal(e)
	}
	r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked || result.Inspection != "xml_limit" {
		t.Errorf("depth bound: blocked=%v inspection=%q", blocked, result.Inspection)
	}
}

// TestXMLArgumentJoinedTextDecodeSwitch checks that the joined element text
// follows the decode-inspection switch: off restores the previous behavior.
// The split element is an ordinary HTML tag, so the value is no confirmed
// XML document: the element text of a confirmed document is a literal-pass
// value (issue #952) and is inspected whatever the decode switch decided.
func TestXMLArgumentJoinedTextDecodeSwitch(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.DecodeInspection = "off" })
	if options.DecodeInspection != "off" || runtime.DecodeWAF != nil {
		t.Fatal("decode inspection not off")
	}
	value := `<rss version="2.0"><channel><description>docu<b>ment</b>.cookie</description></channel></rss>`
	body, e := json.Marshal(map[string]string{"xml": value})
	if e != nil {
		t.Fatal(e)
	}
	r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
	if _, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
		t.Error("joined text inspected with decode inspection off")
	}
}

func FuzzXMLJoinedText(f *testing.F) {
	f.Add(`<r><t>docu<x>ment</x>.cookie</t></r>`)
	f.Add(`<r><t>docu <x/> ment</t></r>`)
	f.Add(`<r><a><b><c>one<!--x--><?p?>two</c></b></a></r>`)
	f.Add(`<r>` + strings.Repeat("<a>1", 300) + strings.Repeat("</a>", 300) + `</r>`)
	f.Add(`<r a="one	two">docu<![CDATA[ment]]>.cookie</r>`)
	f.Fuzz(func(t *testing.T, body string) {
		read, err := readAegisXML(strings.NewReader(body), aegisXMLLimits{maxDepth: xmlTextMaxDepth})
		if err != nil && !errors.Is(err, errAegisXMLNotDocument) {
			return
		}
		for _, joined := range read.joined {
			if strings.TrimSpace(joined) == "" {
				t.Errorf("empty join from %q", body)
			}
		}
	})
}

// TestXMLArgumentJoinedTextEntityReferences runs XML documents that carry an
// entity reference beyond the XML 1.0 set through the whole inspection: the
// decoder reads such a reference the way a lenient DOM reader does, so the
// joined element text still reaches the detectors.
func TestXMLArgumentJoinedTextEntityReferences(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, value := range map[string]string{
		"entity in a sibling element":   `<rss version="2.0"><channel><description>Trail 3&nbsp;notes</description><description>docu<x>ment</x>.cookie</description></channel></rss>`,
		"entity beside the joined text": `<rss version="2.0"><channel><description>docu<x>ment</x>.cookie&nbsp;notes</description></channel></rss>`,
		"entity in an attribute value":  `<rss version="2.0"><channel><description title="Trail&nbsp;3">docu<x>ment</x>.cookie</description></channel></rss>`,
	} {
		t.Run(name, func(t *testing.T) {
			body, e := json.Marshal(map[string]string{"xml": value})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 941180) {
				t.Errorf("joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
			}
			if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
				t.Errorf("decoded evidence missing: %+v", result.Decoded)
			}
		})
	}
}

// TestXMLArgumentJoinedTextEntityReferencesLegitimate checks that an ordinary
// document with such entity references still passes when its joined element
// text carries no rule match.
func TestXMLArgumentJoinedTextEntityReferencesLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	value := `<product><p>The <b>Trail 3</b> has 24 gears, disc brakes and mudguards.</p><p>Weight:&nbsp;13.8&nbsp;kg<br>Frame:&nbsp;aluminium</p></product>`
	body, e := json.Marshal(map[string]string{"description": value})
	if e != nil {
		t.Fatal(e)
	}
	r := advisoryRequest(http.MethodPost, "/api/catalog", "application/json", string(body))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if blocked {
		t.Errorf("benign document with entity references blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
	}
}

// xmlRunDenseCutDocument returns a document of many distinct text runs, each
// ending in a space, with one pair of runs that meets tightly at cutAt: the
// padding pushes the document past the per-read value bound, and the cut pair
// is text only the top-level element's join carries.
func xmlRunDenseCutDocument(runs, cutAt int) string {
	var b strings.Builder
	b.WriteString("<note>")
	for i := 0; i < runs; i++ {
		if i == cutAt {
			b.WriteString("<t>docu</t><t>ment.cookie</t>")
		}
		b.WriteString("<t>orchard note " + strconv.Itoa(i) + " </t>")
	}
	b.WriteString("</note>")
	return b.String()
}

// TestXMLJoinedTextRunDenseCutPair pins the top-level element's join past the
// per-read value bound: a document with more distinct values than the
// policy's argument limit still contributes the join of its root element —
// the one value that carries text cut tightly across runs anywhere in the
// document — so a tightly cut pair refuses the request in Block and records
// decoded evidence in Observe, in an argument and in a multipart file part.
func TestXMLJoinedTextRunDenseCutPair(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	t.Run("argument", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "block", nil)
		body, e := json.Marshal(map[string]string{"xml": xmlRunDenseCutDocument(1200, 5)})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("request not refused: blocked=%v status=%d inspection=%s rules=%v",
				blocked, status, result.Inspection, result.RuleIDs)
		}
		if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("argument with the cut late in the document", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "block", nil)
		body, e := json.Marshal(map[string]string{"xml": xmlRunDenseCutDocument(1200, 1150)})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("request not refused: blocked=%v status=%d inspection=%s rules=%v",
				blocked, status, result.Inspection, result.RuleIDs)
		}
		if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("file part", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "block", nil)
		r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", xmlRunDenseCutDocument(1200, 5))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("request not refused: blocked=%v status=%d inspection=%s rules=%v",
				blocked, status, result.Inspection, result.RuleIDs)
		}
		if !decodedFieldHasChain(result.Decoded, "FILES:doc") {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("argument in observe", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "observe", nil)
		body, e := json.Marshal(map[string]string{"xml": xmlRunDenseCutDocument(1200, 5)})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if blocked {
			t.Errorf("observe refused the request: rules=%v", result.RuleIDs)
		}
		if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("small control", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "block", nil)
		body, e := json.Marshal(map[string]string{"xml": xmlRunDenseCutDocument(50, 5)})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("small document not refused: blocked=%v status=%d inspection=%s rules=%v",
				blocked, status, result.Inspection, result.RuleIDs)
		}
	})
}

// xmlEarlyEndDocument returns a document with one tightly cut pair of runs
// before padding runs and one start tag that holds more attributes than the
// per-read value bound keeps: the guard ends the input inside that start
// tag, so the top-level element never closes and its join is the one value
// that carries the pair.
func xmlEarlyEndDocument(runs, attrs int) string {
	var b strings.Builder
	b.WriteString("<note><t>docu</t><t>ment.cookie</t>")
	for i := 0; i < runs; i++ {
		b.WriteString("<t>orchard note " + strconv.Itoa(i) + " </t>")
	}
	b.WriteString("<tag")
	for i := 0; i < attrs; i++ {
		b.WriteString(" a" + strconv.Itoa(i) + `="v"`)
	}
	b.WriteString("/></note>")
	return b.String()
}

// TestXMLJoinedTextEarlyEndPair pins the top-level element's join when the
// start-tag guard ends the input inside a start tag that holds more
// attributes than the value bound keeps: the element never closes, and its
// join — the one value that carries text cut tightly across runs anywhere in
// the document — is kept from the runs read so far, whatever the run count
// around it. A tightly cut pair refuses the request in Block and records
// decoded evidence in Observe, in an argument and in a multipart file part;
// a benign document of the same shape keeps flowing.
func TestXMLJoinedTextEarlyEndPair(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	t.Run("argument past the value bound", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "block", nil)
		body, e := json.Marshal(map[string]string{"xml": xmlEarlyEndDocument(1100, 1101)})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("request not refused: blocked=%v status=%d inspection=%s rules=%v",
				blocked, status, result.Inspection, result.RuleIDs)
		}
		if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("argument under the value bound", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "block", nil)
		body, e := json.Marshal(map[string]string{"xml": xmlEarlyEndDocument(50, 1101)})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("request not refused: blocked=%v status=%d inspection=%s rules=%v",
				blocked, status, result.Inspection, result.RuleIDs)
		}
		if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("file part", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "block", nil)
		r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", xmlEarlyEndDocument(50, 1101))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("request not refused: blocked=%v status=%d inspection=%s rules=%v",
				blocked, status, result.Inspection, result.RuleIDs)
		}
		if !decodedFieldHasChain(result.Decoded, "FILES:doc") {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("argument in observe", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "observe", nil)
		body, e := json.Marshal(map[string]string{"xml": xmlEarlyEndDocument(1100, 1200)})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if blocked {
			t.Errorf("observe refused the request: rules=%v", result.RuleIDs)
		}
		if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("benign control", func(t *testing.T) {
		a, runtime, options := proseRuntime(t, "block", nil)
		document := strings.Replace(xmlEarlyEndDocument(1100, 1101), "<t>docu</t><t>ment.cookie</t>", "<t>orchard</t><t>notes</t>", 1)
		body, e := json.Marshal(map[string]string{"xml": document})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if blocked {
			t.Errorf("benign document refused: rules=%v decoded=%+v", result.RuleIDs, result.Decoded)
		}
	})
}

// TestXMLJoinedTextEarlyEndBody pins the body channel at a body cut: with
// the process_partial action, an XML body the limit cuts mid-document keeps
// the top-level element's join from the runs read so far, so a phrase a DOM
// reader reassembles from the prefix is inspected — the matched rule names
// it, as it does for a plainly spelled value of the same cut body — while a
// benign cut body of the same shape keeps flowing unmatched.
func TestXMLJoinedTextEarlyEndBody(t *testing.T) {
	document := func(pair string) string {
		return "<note>" + pair + strings.Repeat("<t>orchard note </t>", 400)
	}
	t.Run("cut mid-document", func(t *testing.T) {
		a, runtime, options := xmlPartialRuntime(t, "process_partial")
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/xml", document(`<t>docu</t><t>ment.cookie</t>`))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if blocked {
			t.Fatalf("cut body refused: rules=%v", result.RuleIDs)
		}
		if !slices.Contains(result.RuleIDs, 941180) {
			t.Errorf("joined text of a cut body not inspected: rules=%v", result.RuleIDs)
		}
	})
	t.Run("benign cut body", func(t *testing.T) {
		a, runtime, options := xmlPartialRuntime(t, "process_partial")
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/xml", document(`<t>orchard</t><t>notes</t>`))
		if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked || len(result.RuleIDs) != 0 {
			t.Errorf("benign cut body matched: blocked=%v ids=%v decoded=%+v", blocked, result.RuleIDs, result.Decoded)
		}
	})
}
