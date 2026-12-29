package app

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// aegisXMLBodyProcessor parses a request body declared under a standard XML
// media type and exposes element content (/*) and attribute values (//@*)
// under REQUEST_XML, where the CRS signature families already inspect them.
// It tokenizes like Coraza's registered "xml" reader but without the HTML
// auto-close element list: RFC 6838 +xml documents (SVG, RSS, Atom, XHTML,
// MathML, property lists) are well-formed XML, and a standard RSS 2.0 feed's
// <link> element with text content is well-formed too — the HTML tolerance
// turns it into a parse failure that rule 200002 rejects as an unparseable
// body (issue #165). A malformed document still fails closed the same way
// Coraza's reader does: the error surfaces as request_body_parse_error.
type aegisXMLBodyProcessor struct{}

func (aegisXMLBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, _ plugintypes.BodyProcessorOptions) error {
	read, err := readAegisXML(reader, aegisXMLLimits{})
	if err != nil {
		return err
	}
	col := v.RequestXML()
	col.Set("//@*", read.attrs)
	content := read.content
	for _, joined := range read.joined {
		if !slices.Contains(content, joined) {
			content = append(content, joined)
		}
	}
	col.Set("/*", content)
	return nil
}

func (aegisXMLBodyProcessor) ProcessResponse(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
}

// errAegisXMLDepth reports a document nested past the depth bound.
var errAegisXMLDepth = errors.New("max recursion reached while reading xml object")

// aegisXMLLimits bounds one read. A zero maxDepth means no bound.
type aegisXMLLimits struct {
	maxDepth int
}

// aegisXMLRead is what one read extracted: the attribute values and element
// content in the order found, and the joined element text (below).
type aegisXMLRead struct {
	attrs   []string
	content []string
	joined  []string
}

// Joined element text. An application that reads a document through a DOM
// concatenates, for each element, every descendant text run (comments and
// processing instructions are not text nodes; CDATA sections are). The reader
// keeps that joined text for every element whose runs meet without white
// space — the same tight rule an element's own text follows — because that is
// the shape a word cut by any markup reassembles into under such a reader. The
// joins of nested elements are bounded below the root element's join, which
// is always kept: every nested join is a part of it, so it is the one value
// that carries text cut tightly across runs anywhere in the document. When
// the input ends before the root element closes, its join is kept from the
// runs read so far.
const (
	xmlJoinTrackDepth = 256     // open elements that track their joined text
	xmlJoinMaxValues  = 64      // nested-element joins kept per document
	xmlJoinMaxBytes   = 1 << 18 // nested-element join bytes kept per document
)

// aegisXMLJoinedText tracks the joined text of one open element: where its
// runs start in the shared buffer of all text runs, and whether two of them
// have met without white space.
type aegisXMLJoinedText struct {
	start  int
	tight  bool
	hasRun bool
	endsSp bool
}

// readAegisXML parses one XML document into attribute values and element
// content under the given bounds. Errors abort the read with no values, while
// an early end of input keeps the values read so far, matching the body
// processor's tolerance for a request body cut at the limit.
func readAegisXML(reader io.Reader, limits aegisXMLLimits) (aegisXMLRead, error) {
	d := &aegisXMLDecoder{limits: limits}
	if err := d.run(reader); err != nil {
		return aegisXMLRead{}, err
	}
	return aegisXMLRead{attrs: d.attrs, content: d.content, joined: d.joined}, nil
}

// aegisXMLDecoder holds the state of one token pass over a document.
type aegisXMLDecoder struct {
	limits    aegisXMLLimits
	attrs     []string
	content   []string
	joined    []string
	joinStack []aegisXMLJoinedText
	joinText  bytes.Buffer
	joinBytes int
	depth     int
}

func (d *aegisXMLDecoder) run(reader io.Reader) error {
	dec := xml.NewDecoder(reader)
	dec.Strict = false
	// No AutoClose: auto-closed HTML elements reject balanced XML such as
	// <link>https://example.com</link> in RSS feeds as "unexpected end
	// element", even though the document is well-formed.
	dec.Entity = xml.HTMLEntity
	for {
		token, err := dec.Token()
		if err != nil && !errors.Is(err, io.EOF) && !isAegisXMLUnexpectedEOF(err) {
			return err
		}
		if token == nil {
			break
		}
		if err := d.token(token); err != nil {
			return err
		}
	}
	d.closeOpenJoinedText()
	return nil
}

func (d *aegisXMLDecoder) token(token xml.Token) error {
	switch tok := token.(type) {
	case xml.StartElement:
		return d.startElement(tok)
	case xml.EndElement:
		d.endElement()
	case xml.CharData:
		d.charData(tok)
	}
	return nil
}

func (d *aegisXMLDecoder) startElement(tok xml.StartElement) error {
	if len(d.joinStack) < xmlJoinTrackDepth {
		d.joinStack = append(d.joinStack, aegisXMLJoinedText{start: d.joinText.Len()})
	}
	d.depth++
	if d.limits.maxDepth > 0 && d.depth > d.limits.maxDepth {
		return errAegisXMLDepth
	}
	for _, attr := range tok.Attr {
		// Namespace declarations are bindings, not attribute values: the
		// XPath data model excludes them from the attribute axis. Prefixed
		// data attributes (xlink:href and friends) are still inspected.
		if isAegisXMLNamespace(attr) {
			continue
		}
		d.attrs = append(d.attrs, attr.Value)
	}
	return nil
}

func isAegisXMLNamespace(attr xml.Attr) bool {
	return attr.Name.Space == "xmlns" || (attr.Name.Space == "" && attr.Name.Local == "xmlns")
}

func (d *aegisXMLDecoder) endElement() {
	if d.depth <= 0 {
		return
	}
	if d.depth <= xmlJoinTrackDepth {
		d.closeJoinedText()
	}
	d.depth--
}

func (d *aegisXMLDecoder) charData(tok xml.CharData) {
	d.trackJoinedText(tok)
	if c := strings.TrimSpace(string(tok)); c != "" {
		d.content = append(d.content, c)
	}
}

// trackJoinedText adds one text run to every open element that tracks its
// joined text, the way a DOM reader concatenates it into all of them, and
// records whether the run meets the previous one without white space. Elements
// past the tracking bound stay inert: their runs still reach the root
// element's join, which carries every run of the document.
func (d *aegisXMLDecoder) trackJoinedText(tok xml.CharData) {
	if len(tok) == 0 {
		return
	}
	first, _ := utf8.DecodeRune(tok)
	last, _ := utf8.DecodeLastRune(tok)
	for i := range d.joinStack {
		entry := &d.joinStack[i]
		if entry.hasRun && !entry.endsSp && !unicode.IsSpace(first) {
			entry.tight = true
		}
		entry.endsSp, entry.hasRun = unicode.IsSpace(last), true
	}
	d.joinText.Write(tok)
}

// closeJoinedText keeps the joined text of the element that just closed. A
// top-level element's join is always kept: every nested element's join is
// part of it, so it is the one value that carries text cut tightly across
// runs anywhere in the document. Nested joins are bounded below it and
// dropped past their bound, which the root join covers.
func (d *aegisXMLDecoder) closeJoinedText() {
	n := len(d.joinStack)
	if n == 0 {
		return
	}
	entry := d.joinStack[n-1]
	d.joinStack = d.joinStack[:n-1]
	if !entry.tight {
		return
	}
	joined := strings.TrimSpace(string(d.joinText.Bytes()[entry.start:]))
	if joined == "" || slices.Contains(d.joined, joined) {
		return
	}
	if n > 1 && (len(d.joined) >= xmlJoinMaxValues || d.joinBytes+len(joined) > xmlJoinMaxBytes) {
		return
	}
	if n > 1 {
		d.joinBytes += len(joined)
	}
	d.joined = append(d.joined, joined)
}

// closeOpenJoinedText keeps the joined text accumulated for the top-level
// element when the input ended before that element closed: a request body cut
// at the policy body limit ends it mid-document. The element never closes, so
// its join — the one value that carries text cut tightly across runs anywhere
// in the document — is appended from the runs read so far. Every nested
// element's partial join is part of it and stays dropped. It reads no further
// input.
func (d *aegisXMLDecoder) closeOpenJoinedText() {
	if len(d.joinStack) == 0 {
		return
	}
	entry := d.joinStack[0]
	if !entry.tight {
		return
	}
	joined := strings.TrimSpace(string(d.joinText.Bytes()[entry.start:]))
	if joined == "" || slices.Contains(d.joined, joined) {
		return
	}
	d.joined = append(d.joined, joined)
}

// isAegisXMLUnexpectedEOF keeps bodies truncated at the request-body limit
// (ProcessPartial) parseable to the truncation point, matching Coraza's
// registered "xml" reader.
func isAegisXMLUnexpectedEOF(err error) bool {
	var serr *xml.SyntaxError
	return errors.As(err, &serr) && serr.Msg == "unexpected EOF"
}

// xmlMediaTypesDirectives defines the engine rule installed when the
// xml_media_types setting is on. Standard XML media types — the RFC 6838
// +xml structured-syntax suffix, property lists, and the text/xml,
// application/xml and application/soap+xml trio — are documents, not markup
// smuggled into an opaque body. The rule accepts the media type so 920420 no
// longer refuses it, and selects the engine XML body processor (overriding
// Coraza's stock XML reader for the trio, which the later rule wins) so the
// body is parsed and CRS inspects element content and attribute values
// instead of the raw markup surfacing as urlencoded arguments to the XSS and
// SQLi families (issue #165). It mirrors CRS 901370, which does the same for
// the +json suffix within CRS.
func xmlMediaTypesDirectives(mode string) string {
	if mode != "on" {
		return ""
	}
	return `
SecRule REQUEST_HEADERS:Content-Type "@rx ^((?:application|image|text)/[a-z0-9.!#$&_^+-]*\+xml|(?:application|text)/[a-z0-9.!#$&_^+.-]*plist|(?:application/(?:soap\+)?|text/)xml)(?:\s*;.*)?$" "id:100002,phase:1,pass,capture,t:none,t:lowercase,nolog,noauditlog,msg:'Enabling engine XML body processor for standard XML media types',ctl:requestBodyProcessor=AEGIS_XML,setvar:'tx.allowed_request_content_type=%{tx.allowed_request_content_type} |%{tx.1}|'"`
}

func init() {
	plugins.RegisterBodyProcessor("aegis_xml", func() plugintypes.BodyProcessor {
		return aegisXMLBodyProcessor{}
	})
}
