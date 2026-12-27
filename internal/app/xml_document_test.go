package app

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const (
	xmlRSSFeed = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<rss version=\"2.0\">\n  <channel>\n    <title>Example Blog</title>\n" +
		"    <link>https://example.com/</link>\n" +
		"    <description>&lt;p&gt;Free coffee &amp;amp; cake from 10:00.&lt;/p&gt;</description>\n" +
		"    <item>\n      <title>First post</title>\n      <link>https://example.com/1</link>\n    </item>\n" +
		"  </channel>\n</rss>\n"
	xmlAtomFeed = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n" +
		"<feed xmlns=\"http://www.w3.org/2005/Atom\">\n" +
		"  <id>urn:uuid:60a76c80-d399-11d9-b93c-0003939e0af6</id>\n" +
		"  <title>Example Blog</title>\n  <updated>2026-12-15T12:00:00Z</updated>\n" +
		"  <link rel=\"alternate\" href=\"https://example.com/\"/>\n" +
		"  <entry>\n    <title>First post</title>\n    <link href=\"https://example.com/1\"/>\n" +
		"  </entry>\n</feed>\n"
)

func TestXMLDocuments(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"rss":               xmlRSSFeed,
		"atom":              xmlAtomFeed,
		"cdata":             `<rss version="2.0"><channel><description><![CDATA[<p>Hello</p>]]></description></channel></rss>`,
		"opml":              `<opml version="2.0"><head><title>Feeds</title></head><body><outline text="Example" xmlUrl="https://example.com/rss"/></body></opml>`,
		"no declaration":    `<note><to>Tove</to><from>Jani</from></note>`,
		"white space":       "\n  <note>hi</note>\n",
		"comment":           `<note><!-- a note --><to>Tove</to></note>`,
		"empty element":     `<note/>`,
		"declaration bound": `<?xml ` + strings.Repeat(" ", xmlDocumentMaxDeclaration-8) + `?><note/>`,
	} {
		if _, ok := parseXMLDocument(value); !ok {
			t.Errorf("%s: document not confirmed", name)
		}
	}
	document, ok := parseXMLDocument(xmlAtomFeed)
	if !ok {
		t.Fatal("atom feed not confirmed")
	}
	pieces := make([]string, 0, len(document.values))
	for _, piece := range document.values {
		pieces = append(pieces, piece.chain+":"+piece.value)
	}
	for _, want := range []string{
		"xml_text:Example Blog", "xml_attribute:alternate",
		"xml_attribute:https://example.com/", "xml_text:urn:uuid:60a76c80-d399-11d9-b93c-0003939e0af6",
	} {
		if !slices.Contains(pieces, want) {
			t.Errorf("missing inspected piece %q in %v", want, pieces)
		}
	}
	if slices.Contains(pieces, "xml_attribute:http://www.w3.org/2005/Atom") {
		t.Errorf("namespace declaration collected as a value: %v", pieces)
	}
	linked := `<feed xmlns="http://www.w3.org/2005/Atom" xmlns:xlink="http://www.w3.org/1999/xlink"><entry xlink:href="https://example.com/x"/></feed>`
	document, ok = parseXMLDocument(linked)
	if !ok || len(document.values) != 1 || document.values[0].value != "https://example.com/x" {
		t.Errorf("prefixed data attribute was not the one inspected value: %+v", document)
	}
	// Element text cut by a comment or a CDATA boundary is also inspected as
	// the joined string the application reads.
	for name, value := range map[string]string{
		"cdata cut":       `<note><to>docu<![CDATA[ment]]></to></note>`,
		"comment cut":     `<note><to>docu<!-- x -->ment</to></note>`,
		"three-way cdata": `<note><to><![CDATA[do]]><![CDATA[cu]]><![CDATA[ment]]></to></note>`,
	} {
		document, ok = parseXMLDocument(value)
		if !ok {
			t.Fatalf("%s: document not confirmed", name)
		}
		joined := false
		for _, piece := range document.values {
			if piece.chain == "xml_text" && piece.value == "document" {
				joined = true
			}
		}
		if !joined {
			t.Errorf("%s: joined element text not recorded: %+v", name, document.values)
		}
	}
	// Text split across a closed child element is also inspected as the
	// joined string an application's whole-element text read returns.
	for name, value := range map[string]string{
		"child cut":          `<note><to>docu<x>ment</x></to></note>`,
		"child and comment":  `<note><to>docu<!-- c --><x>ment</x></to></note>`,
		"three-way children": `<note><to><x><![CDATA[do]]></x><y><![CDATA[cu]]></y><z><![CDATA[ment]]></z></to></note>`,
		"nested children":    `<note><to><x>do<y>cu</y></x>ment</to></note>`,
	} {
		document, ok = parseXMLDocument(value)
		if !ok {
			t.Fatalf("%s: document not confirmed", name)
		}
		joined := false
		for _, piece := range document.values {
			if piece.chain == "xml_text" && piece.value == "document" {
				joined = true
			}
		}
		if !joined {
			t.Errorf("%s: joined element text not recorded: %+v", name, document.values)
		}
	}
	// A cut beside white space does not join the runs, whether the boundary
	// is a comment or a child element.
	for name, value := range map[string]string{
		"spaced comment cut": `<note><to>docu<!-- x --> ment</to></note>`,
		"spaced child cut":   `<note><to>docu <x>ment</x></to></note>`,
	} {
		document, ok = parseXMLDocument(value)
		if !ok {
			t.Fatalf("%s: document not confirmed", name)
		}
		for _, piece := range document.values {
			if piece.chain == "xml_text" && (piece.value == "docu ment" || piece.value == "document") {
				t.Errorf("%s: spaced cut recorded a joined value: %+v", name, document.values)
			}
		}
	}
}

func TestXMLDocumentRejects(t *testing.T) {
	t.Parallel()
	nested := strings.Repeat("<n>", xmlDocumentMaxDepth+1) + "x" + strings.Repeat("</n>", xmlDocumentMaxDepth+1)
	for name, value := range map[string]string{
		"not markup":             "just a sentence",
		"empty":                  "",
		"mismatched":             `<rss version="2.0"><channel></item></channel></rss>`,
		"unclosed":               `<note><to>Tove</to>`,
		"trailing text":          `<note>hi</note>tail`,
		"text before root":       `tail<note>hi</note>`,
		"two roots":              `<a/><b/>`,
		"unknown entity":         `<note>&nbsp;</note>`,
		"doctype":                `<!DOCTYPE note><note/>`,
		"entity declaration":     `<!DOCTYPE note [<!ENTITY x "y">]><note>&x;</note>`,
		"processing instruction": `<note><?php echo 1; ?></note>`,
		"declaration after root": `<note/><?xml version="1.0"?>`,
		"two declarations":       `<?xml version="1.0"?><?xml version="1.0"?><note/>`,
		"script element":         `<rss version="2.0"><channel><script>alert(1)</script></channel></rss>`,
		"uppercase script":       `<rss version="2.0"><channel><SCRIPT>alert(1)</SCRIPT></channel></rss>`,
		"event handler":          `<rss version="2.0" onload="alert(1)"></rss>`,
		"handler on channel":     `<rss version="2.0"><channel onerror="alert(1)"/></rss>`,
		"style attribute":        `<note style="color:red">x</note>`,
		"html paragraph":         `<p>Hello world</p>`,
		"html table":             `<table><tr><td>cell</td></tr></table>`,
		"wordpress block":        "<!-- wp:paragraph -->\n<p>Hello world</p>\n<!-- /wp:paragraph -->",
		"image element":          `<img src="https://example.com/a.png" alt="a"/>`,
		"iframe element":         `<iframe src="https://example.com/frame"></iframe>`,
		"form element":           `<form action="https://example.com/post"></form>`,
		"svg element":            `<svg xmlns="http://www.w3.org/2000/svg"></svg>`,
		"meta element":           `<rss version="2.0"><channel><meta http-equiv="refresh" content="0"/></channel></rss>`,
		"base element":           `<base href="https://example.com/"/>`,
		"stylesheet link":        `<link rel="stylesheet" href="https://example.com/x.css"/>`,
		"preload link":           `<link rel="preload stylesheet" href="https://example.com/x.css"/>`,
		"comment with markup":    `<!-- <script>alert(1)</script> --><note/>`,
		"too deep":               nested,
		"too many tokens":        `<rss version="2.0">` + strings.Repeat("<item/>", xmlDocumentMaxTokens) + `</rss>`,
		"too many values":        `<note>` + strings.Repeat("<x a=\"1\"/>", xmlDocumentMaxValues+1) + `</note>`,
		"too large":              `<note>` + strings.Repeat("x", xmlDocumentMaxBytes) + `</note>`,
		"declaration too big":    `<?xml ` + strings.Repeat(" ", xmlDocumentMaxDeclaration) + `?><note/>`,
		"invalid UTF-8":          "<note>a\xc0\xbcb</note>",
	} {
		if _, ok := parseXMLDocument(value); ok {
			t.Errorf("%s: document confirmed: %q", name, value)
		}
	}
	// The bounds themselves are accepted.
	atDepth := strings.Repeat("<n>", xmlDocumentMaxDepth) + "x" + strings.Repeat("</n>", xmlDocumentMaxDepth)
	if _, ok := parseXMLDocument(atDepth); !ok {
		t.Error("a document at the depth bound must be confirmed")
	}
}

func xmlInspectRequest(value string) *http.Request {
	body, e := json.Marshal(map[string]string{"feed": "blog-rss", "xml": value})
	if e != nil {
		panic(e)
	}
	r := httptest.NewRequestWithContext(context.Background(), "POST", "/feeds/rebuild", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func xmlInspect(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, value string) (managedSignatureResult, bool) {
	result, blocked, _ := a.inspectManaged(runtime, options, xmlInspectRequest(value), netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

func TestXMLDocumentConfirmationLetsFeedsThrough(t *testing.T) {
	t.Parallel()
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.XMLDocumentConfirmation = "off" })
	a, runtime, options := proseRuntime(t, "block", nil)
	if options.XMLDocumentConfirmation != "on" {
		t.Fatal("XML document confirmation must default to on")
	}
	for name, value := range map[string]string{
		"rss": xmlRSSFeed, "atom": xmlAtomFeed,
		"cdata": `<rss version="2.0"><channel><description><![CDATA[<p>Weekly summary.</p>]]></description></channel></rss>`,
	} {
		t.Run(name, func(t *testing.T) {
			if result, blocked := xmlInspect(off, offRuntime, offOptions, value); !blocked || len(result.XMLDocumentWaived) > 0 {
				t.Fatalf("precondition: must block without the confirmation: %+v", result)
			}
			result, blocked := xmlInspect(a, runtime, options, value)
			if blocked {
				t.Fatalf("XML document blocked: %+v", result)
			}
			if len(result.XMLDocumentWaived) == 0 {
				t.Fatalf("the evidence must name the waived rules: %+v", result)
			}
			for _, id := range result.XMLDocumentWaived {
				if !xmlDocumentRules[id] || !slices.Contains(result.RuleIDs, id) {
					t.Errorf("rule %d is outside the waiver set or missing from the rule ids: %+v", id, result)
				}
			}
			if !slices.Contains(managedResultSignals(result), "xml_document_confirmed") {
				t.Errorf("missing xml_document_confirmed signal: %v", managedResultSignals(result))
			}
			if len(result.Decoded) != 0 {
				t.Errorf("benign document produced decoded evidence: %+v", result.Decoded)
			}
		})
	}
}

// Attacks hidden in element text or an attribute value keep their weight in
// the main pass, and the content inspection blocks those the raw-markup
// waiver would otherwise have left to the candidate pass.
func TestXMLDocumentConfirmationInspectsContent(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, value := range map[string]string{
		"escaped iframe in text":          `<rss version="2.0"><channel><description>&lt;iframe src="https://example.com/frame"&gt;&lt;/iframe&gt;</description></channel></rss>`,
		"escaped stylesheet link":         `<rss version="2.0"><channel><description>&lt;link rel="stylesheet" href="https://example.com/x.css"&gt;</description></channel></rss>`,
		"escaped form in text":            `<note><body>see &lt;form action="https://example.com/post"&gt;&lt;/form&gt;</body></note>`,
		"script URL in text":              `<rss version="2.0"><channel><link>javascript:alert(1)</link></channel></rss>`,
		"script URL in attribute":         `<feed xmlns="http://www.w3.org/2005/Atom"><link rel="alternate" href="javascript:alert(1)"/></feed>`,
		"entity in attribute":             `<feed xmlns="http://www.w3.org/2005/Atom"><entry summary="&lt;img src=x onerror=alert(1)&gt;"/></feed>`,
		"deny list in comment":            `<rss version="2.0"><channel><!-- document.cookie --><title>t</title></channel></rss>`,
		"phrase cut by cdata":             `<rss version="2.0"><channel><description>document<![CDATA[.cookie]]></description></channel></rss>`,
		"phrase cut by comment":           `<rss version="2.0"><channel><description>document<!-- x -->.cookie</description></channel></rss>`,
		"markup cut by cdata":             `<rss version="2.0"><channel><description><![CDATA[<scr]]><![CDATA[ipt>a]]><![CDATA[lert(1)>]]></description></channel></rss>`,
		"phrase cut by child, atom":       `<feed xmlns="http://www.w3.org/2005/Atom"><entry><summary>docu<x>ment</x>.cookie</summary></entry></feed>`,
		"phrase cut by child, rss":        `<rss version="2.0"><channel><description>docu<x>ment</x>.cookie</description><title>a<![CDATA[b]]>c</title></channel></rss>`,
		"phrase cut by child and comment": `<feed xmlns="http://www.w3.org/2005/Atom"><entry><summary>docu<!-- c --><x>ment</x>.cookie</summary></entry></feed>`,
		"markup cut by children":          `<feed xmlns="http://www.w3.org/2005/Atom"><entry><summary><x>&lt;scr</x><y>ipt&gt;a</y><z>lert(1)&gt;</z></summary></entry></feed>`,
		"markup cut by child cdata":       `<feed xmlns="http://www.w3.org/2005/Atom"><entry><summary><x><![CDATA[<scr]]></x><y><![CDATA[ipt>a]]></y><z><![CDATA[lert(1)>]]></z></summary></entry></feed>`,
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked := xmlInspect(a, runtime, options, value)
			if !blocked || !slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Errorf("attack passed or lost its 949110 attribution: %+v", result)
			}
		})
	}
	// The escaped iframe is caught by the content pass on its own: every rule
	// that hit the raw document was waived, and the decoded text blocks.
	result, blocked := xmlInspect(a, runtime, options, `<rss version="2.0"><channel><description>&lt;iframe src="https://example.com/frame"&gt;&lt;/iframe&gt;</description></channel></rss>`)
	if !blocked || len(result.Decoded) != 1 || result.Decoded[0].Field != "ARGS:json.xml" || !slices.Contains(result.Decoded[0].Chain, "xml_text") {
		t.Errorf("content pass did not attribute the block to the decoded element text: %+v", result)
	}
	// Comment text is content too: a deny-list phrase inside a comment is not
	// hidden behind the waived rule.
	result, blocked = xmlInspect(a, runtime, options, `<rss version="2.0"><channel><!-- document.cookie --><title>t</title></channel></rss>`)
	if !blocked || len(result.Decoded) != 1 || !slices.Contains(result.Decoded[0].Chain, "xml_comment") {
		t.Errorf("content pass did not attribute the block to the comment text: %+v", result)
	}
	// Text cut across a child element is attributed to the joined element text.
	result, blocked = xmlInspect(a, runtime, options, `<feed xmlns="http://www.w3.org/2005/Atom"><entry><summary>docu<x>ment</x>.cookie</summary></entry></feed>`)
	if !blocked || len(result.Decoded) != 1 || !slices.Contains(result.Decoded[0].Chain, "xml_text") {
		t.Errorf("content pass did not attribute the block to the joined element text: %+v", result)
	}
}

func TestXMLDocumentConfirmationKeepsAttacksBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, value := range map[string]string{
		"script element":     `<rss version="2.0"><channel><script>alert(1)</script></channel></rss>`,
		"event handler":      `<rss version="2.0"><channel onload="alert(document.cookie)"></channel></rss>`,
		"injected image":     `<rss version="2.0"><channel><description>see &lt;img src=x onerror="prompt(document.cookie)"&gt;</description></channel></rss>`,
		"atom script":        `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>t</title><script>alert(1)</script></entry></feed>`,
		"iframe element":     `<rss version="2.0"><channel><iframe src="https://example.com/frame"></iframe></channel></rss>`,
		"meta refresh":       `<rss version="2.0"><channel><meta http-equiv="refresh" content="0;url=https://example.com/"/></channel></rss>`,
		"base element":       `<base href="https://example.com/"/>`,
		"stylesheet link":    `<link rel="stylesheet" href="https://example.com/x.css"/>`,
		"entity declaration": `<!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><rss version="2.0"><channel><title>&xxe;</title></channel></rss>`,
		"malformed":          "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\">\n  <channel>\n    <title>Example Blog</title>\n  </item>\n  </channel>\n</rss>\n",
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked := xmlInspect(a, runtime, options, value)
			if !blocked || !slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Errorf("attack passed or lost its 949110 attribution: %+v", result)
			}
		})
	}
	// A value over the size bound is not confirmed, so it keeps its weight
	// (here no rule matched it, and none was waived).
	oversized := "<note>" + strings.Repeat("x", xmlDocumentMaxBytes) + "</note>"
	if result, _ := xmlInspect(a, runtime, options, oversized); len(result.XMLDocumentWaived) != 0 {
		t.Errorf("an over-bound document was confirmed: %+v", result)
	}
}

// Values Aegis itself adds as arguments (headers, path segments) are never
// application fields, so an XML document in them keeps its weight.
func TestXMLDocumentConfirmationIgnoresAddedArguments(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	r := proseRequest("GET", "/feeds/rebuild", "")
	r.Header.Set("X-Note", xmlRSSFeed)
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked || len(result.XMLDocumentWaived) > 0 {
		t.Fatalf("XML document in a header was waived: blocked=%v %+v", blocked, result)
	}
}

func TestXMLDocumentConfirmationSettings(t *testing.T) {
	t.Parallel()
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", XMLDocumentConfirmation: "sometimes"}); e == nil {
		t.Fatal("an unknown setting must be rejected")
	}
	// It works with every other waiver family off, and with the decode pass
	// off: the literal engine the content inspection needs compiles for this
	// option alone.
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) {
		o.ProseConfirmation, o.GraphQLConfirmation, o.MarkupConfirmation, o.UploadNames = "off", "off", "off", "off"
		o.ImageConfirmation, o.TemplateConfirmation, o.ODataConfirmation, o.DomainConfirmation = "off", "off", "off", "off"
		o.DecodeInspection = "off"
	})
	if runtime.LiteralWAF == nil {
		t.Fatal("the literal engine must compile for XML document confirmation alone")
	}
	if result, blocked := xmlInspect(a, runtime, options, xmlRSSFeed); blocked || len(result.XMLDocumentWaived) == 0 {
		t.Fatalf("XML document confirmation must not depend on the other families: blocked=%v %+v", blocked, result)
	}
	// Stacked policies: off counts more weight, so it wins in either order.
	for _, order := range [][2]string{{"on", "off"}, {"off", "on"}} {
		members := make([]scopeMember, 0, len(order))
		for _, setting := range order {
			options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", XMLDocumentConfirmation: setting})
			if e != nil {
				t.Fatal(e)
			}
			members = append(members, scopeMember{managed: options})
		}
		composed, e := composeManagedOptions(members)
		if e != nil || composed.XMLDocumentConfirmation != "off" {
			t.Errorf("composing %v gave %q, %v; want off", order, composed.XMLDocumentConfirmation, e)
		}
	}
}

// FuzzXMLDocument checks that a confirmed document stays within the bounds
// and carries no directive, no active HTML element and no event-handler or
// active attribute.
func FuzzXMLDocument(f *testing.F) {
	for _, seed := range []string{xmlRSSFeed, xmlAtomFeed, `<note><to>Tove</to></note>`, `<script>alert(1)</script>`, `<a onload="x"/>`, `<!DOCTYPE a><a/>`, `<?php echo 1; ?><a/>`, `<note xmlns:xlink="http://www.w3.org/1999/xlink"><to xlink:href="https://example.com/x">a</to></note>`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		document, ok := parseXMLDocument(value)
		if !ok {
			return
		}
		if len(value) > xmlDocumentMaxBytes || len(document.values) > xmlDocumentMaxValues {
			t.Fatalf("confirmed outside the bounds: %d bytes, %d values", len(value), len(document.values))
		}
		checkXMLDocumentTokens(t, value)
	})
}

// checkXMLDocumentTokens re-reads a confirmed document and fails on any
// construct the confirmation must never accept.
func checkXMLDocumentTokens(t *testing.T, value string) {
	t.Helper()
	decoder := xml.NewDecoder(strings.NewReader(value))
	depth := 0
	for {
		token, e := decoder.Token()
		if errors.Is(e, io.EOF) {
			if depth != 0 {
				t.Fatalf("confirmed document ended open at depth %d: %q", depth, value)
			}
			return
		}
		if e != nil {
			t.Fatalf("confirmed document does not re-parse: %v (%q)", e, value)
		}
		switch tok := token.(type) {
		case xml.Directive:
			t.Fatalf("confirmed document carries a directive: %q", value)
		case xml.ProcInst:
			if tok.Target != "xml" {
				t.Fatalf("confirmed document carries a processing instruction: %q", value)
			}
		case xml.StartElement:
			if !xmlDocumentSafeElement(tok.Name.Local) {
				t.Fatalf("confirmed active element %q: %q", tok.Name.Local, value)
			}
			depth++
			for _, attr := range tok.Attr {
				if !xmlDocumentBinding(attr) && !xmlDocumentSafeAttribute(attr.Name.Local) {
					t.Fatalf("confirmed active attribute %q: %q", attr.Name.Local, value)
				}
			}
		case xml.EndElement:
			depth--
		}
	}
}

func BenchmarkXMLDocumentConfirmation(b *testing.B) {
	large := "<rss version=\"2.0\"><channel>" + strings.Repeat("<item><title>"+strings.Repeat("Example item text, ", 12)+"</title></item>", 200) + "</channel></rss>"
	if _, ok := parseXMLDocument(large); !ok {
		b.Fatalf("the large document must be confirmed: %d bytes", len(large))
	}
	b.Run("parser-large", func(b *testing.B) {
		b.SetBytes(int64(len(large)))
		for b.Loop() {
			parseXMLDocument(large)
		}
	})
	for name, value := range map[string]string{"feed": xmlAtomFeed, "feed-large": large} {
		for _, mode := range []string{"on", "off"} {
			b.Run(name+"/xml_documents="+mode, func(b *testing.B) {
				a, runtime, options := proseRuntime(b, "observe", func(o *managedSignatureOptions) { o.XMLDocumentConfirmation = mode })
				b.ReportAllocs()
				for b.Loop() {
					xmlInspect(a, runtime, options, value)
				}
			})
		}
	}
}
