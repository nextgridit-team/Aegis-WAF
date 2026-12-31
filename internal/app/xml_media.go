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
	content := read.elementTexts()
	for _, joined := range read.joined {
		if !slices.Contains(content, joined) {
			content = append(content, joined)
		}
	}
	col.Set("/*", content)
	// The carried texts ride the collection under a key no rule reads, for
	// the anchored-rule pass that still inspects them as their own values
	// (xml_anchored_rules.go).
	if carried := read.coveredTexts(); len(carried) > 0 {
		col.Set(xmlCarriedTextsKey, carried)
	}
	return nil
}

// xmlCarriedTextsKey is the RequestXML key under which the body processor
// hands the element texts a kept join carries to the anchored-rule pass. No
// shipped rule targets the key, and targets select collection keys exactly,
// so it never reaches the rules that read /* and //@*.
const xmlCarriedTextsKey = "aegis_carried_element_texts"

// elementTexts returns the element texts of the read that no kept join
// already carries, in order: the element texts of positions no kept join
// covers. A consumer that inspects the joined values inspects the carried
// texts inside them, so it does not inspect those texts again beside the
// join; the anchored-rule pass inspects the carried texts themselves
// (xml_anchored_rules.go).
func (r aegisXMLRead) elementTexts() []string {
	if len(r.covered) == 0 {
		return r.content
	}
	out := make([]string, 0, len(r.content))
	for i, value := range r.content {
		if i < len(r.covered) && r.covered[i] {
			continue
		}
		out = append(out, value)
	}
	return out
}

// coveredTexts returns the element texts a kept join carries, the texts
// elementTexts leaves out, in order.
func (r aegisXMLRead) coveredTexts() []string {
	if len(r.covered) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.content))
	for i, value := range r.content {
		if i < len(r.covered) && r.covered[i] {
			out = append(out, value)
		}
	}
	return out
}

func (aegisXMLBodyProcessor) ProcessResponse(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
}

// errAegisXMLDepth reports a document nested past the depth bound.
var errAegisXMLDepth = errors.New("max recursion reached while reading xml object")

// aegisXMLLimits bounds one read. A zero maxDepth or valueLimit means no
// bound.
type aegisXMLLimits struct {
	maxDepth   int
	valueLimit int
}

// aegisXMLRead is what one read extracted: the attribute values and element
// content in the order found, the joined element text (below), the element
// text runs and attribute values whose raw spelling holds an XML reference
// (below), the element texts a kept join carries (below), and whether values
// past the limit were dropped.
type aegisXMLRead struct {
	attrs     []string
	content   []string
	joined    []string
	escaped   []string
	covered   []bool
	truncated bool
}

// Covered element texts. A kept join is the same text as the element texts it
// joins, read as one value: the texts a kept join carries are marked in
// covered, in parallel with content, so a consumer that inspects the joined
// value does not inspect those texts again beside it.

// Reference-spelled values. The decoder resolves a character or named
// reference into the text a DOM reader sees, so a value produced from a
// token whose raw bytes hold an ampersand is not a spelling the raw input
// carries: the pass that scores the raw value cannot see it. The reader
// keeps those runs and attribute values beside the joined text. The check
// is conservative: a bare ampersand the lenient decoder keeps as text
// counts too, and a CDATA section does not decode references at all — both
// contribute a value the raw spelling already carries.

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
// runs start in the shared buffer of all text runs, whether two of them
// have met without white space, and where its element texts start in the
// content list.
type aegisXMLJoinedText struct {
	start        int
	contentStart int
	tight        bool
	hasRun       bool
	endsSp       bool
}

// readAegisXML parses one XML document into attribute values, element
// content, joined element text and reference-spelled values under the given
// bounds. Errors abort the read with no values, while an early end of input
// keeps the values read so far, matching the body processor's tolerance for a
// request body cut at the limit.
func readAegisXML(reader io.Reader, limits aegisXMLLimits) (aegisXMLRead, error) {
	var raw bytes.Buffer
	d := &aegisXMLDecoder{limits: limits, raw: &raw}
	if err := d.run(io.TeeReader(reader, &raw)); err != nil {
		return aegisXMLRead{}, err
	}
	return aegisXMLRead{attrs: d.attrs, content: d.content, joined: d.joined, escaped: d.escaped, covered: d.coveredContent(), truncated: d.truncated}, nil
}

// aegisXMLDecoder holds the state of one token pass over a document.
type aegisXMLDecoder struct {
	limits    aegisXMLLimits
	attrs     []string
	content   []string
	covered   []bool
	joined    []string
	escaped   []string
	joinStack []aegisXMLJoinedText
	joinText  bytes.Buffer
	joinBytes int
	depth     int
	truncated bool
	guard     *aegisXMLStartTagGuard
	raw       *bytes.Buffer
	tokStart  int64
	tokEnd    int64
}

func (d *aegisXMLDecoder) run(reader io.Reader) error {
	// A value limit also bounds the attribute list the decoder builds for one
	// start tag, before the tag is returned to be counted.
	if d.limits.valueLimit > 0 {
		d.guard = &aegisXMLStartTagGuard{r: reader}
		reader = d.guard
	}
	dec := xml.NewDecoder(reader)
	dec.Strict = false
	// No AutoClose: auto-closed HTML elements reject balanced XML such as
	// <link>https://example.com</link> in RSS feeds as "unexpected end
	// element", even though the document is well-formed.
	dec.Entity = xml.HTMLEntity
	// The scan runs to the end of the document even past the value limit:
	// no further value is kept there — every keep asks room() first — but
	// the top-level element's join, made of every text run of the document,
	// is appended when the root closes. Two ends of input leave the root
	// element open — the start-tag guard ends it inside a start tag that
	// holds more attributes than the budget allows, and a body cut at the
	// policy body limit ends it mid-document — and both keep that element's
	// join from the runs read so far (closeOpenJoinedText).
	for {
		d.tokStart = dec.InputOffset()
		token, err := d.nextToken(dec)
		d.tokEnd = dec.InputOffset()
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

// tokenReference reports whether the raw bytes of the token just read hold
// an ampersand: the decoder resolves a character or named reference there,
// so the values it produced from this token are spellings the raw input
// does not carry. The decoder reads one byte past a token only to find its
// end, so the offsets bound the token's own bytes; a start-tag guard that
// replaced a byte marks the read truncated before it matters.
func (d *aegisXMLDecoder) tokenReference() bool {
	if d.raw == nil || d.tokStart < 0 || d.tokEnd < d.tokStart || d.tokEnd > int64(d.raw.Len()) {
		return false
	}
	return bytes.IndexByte(d.raw.Bytes()[d.tokStart:d.tokEnd], '&') >= 0
}

// nextToken reads one token from the decoder, telling the start-tag guard how
// many values can still be kept. A guard that ended the input inside a start
// tag marks the read truncated: whatever the decoder makes of that end, the
// value holds more values than the limit.
func (d *aegisXMLDecoder) nextToken(dec *xml.Decoder) (xml.Token, error) {
	if d.guard != nil {
		d.guard.begin(dec.InputOffset(), d.tokenRoom())
	}
	token, err := dec.Token()
	if token == nil && d.guard != nil && d.guard.cut {
		d.truncated = true
		return nil, nil
	}
	return token, err
}

// tokenRoom is the value budget the start-tag guard enforces for the token
// the decoder is about to read. While values are still kept it is the room
// left under the per-read bound; once the bound is passed no further value
// is kept, but the scan continues to the root element's close, so the guard
// then bounds the attribute list of one start tag to what a whole read may
// keep instead of to the spent room.
func (d *aegisXMLDecoder) tokenRoom() int {
	if d.truncated {
		return d.limits.valueLimit
	}
	return d.limits.valueLimit - len(d.attrs) - len(d.content)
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
		d.joinStack = append(d.joinStack, aegisXMLJoinedText{start: d.joinText.Len(), contentStart: len(d.content)})
	}
	d.depth++
	if d.limits.maxDepth > 0 && d.depth > d.limits.maxDepth {
		return errAegisXMLDepth
	}
	reference := d.tokenReference()
	for _, attr := range tok.Attr {
		// Namespace declarations are bindings, not attribute values: the
		// XPath data model excludes them from the attribute axis. Prefixed
		// data attributes (xlink:href and friends) are still inspected.
		if isAegisXMLNamespace(attr) {
			continue
		}
		if !d.room() {
			break
		}
		d.attrs = append(d.attrs, attr.Value)
		if reference && attr.Value != "" {
			d.escaped = append(d.escaped, attr.Value)
		}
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
	trimmed := strings.TrimSpace(string(tok))
	d.trackJoinedText(tok)
	if trimmed == "" {
		return
	}
	reference := d.tokenReference()
	if d.room() {
		d.content = append(d.content, trimmed)
		if reference {
			d.escaped = append(d.escaped, trimmed)
		}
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
// top-level element's join is always kept past the nested-join caps and the
// per-read value bound alike: every nested element's join is part of it, so
// it is the one value that carries text cut tightly across runs anywhere in
// the document, and the narrower values the bound drops are substrings of
// it. Nested joins are bounded below it and dropped past their bound, which
// the root join covers.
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
	if n > 1 && (len(d.joined) >= xmlJoinMaxValues || d.joinBytes+len(joined) > xmlJoinMaxBytes || !d.room()) {
		return
	}
	if n > 1 {
		d.joinBytes += len(joined)
	}
	d.joined = append(d.joined, joined)
	d.markCovered(entry.contentStart)
}

// markCovered marks the element texts from contentStart on as carried by a
// kept join.
func (d *aegisXMLDecoder) markCovered(contentStart int) {
	if contentStart >= len(d.content) {
		return
	}
	d.ensureMarks()
	for i := contentStart; i < len(d.content); i++ {
		d.covered[i] = true
	}
}

// ensureMarks grows the coverage marks to the content list's length.
func (d *aegisXMLDecoder) ensureMarks() {
	if len(d.covered) >= len(d.content) {
		return
	}
	grown := make([]bool, len(d.content))
	copy(grown, d.covered)
	d.covered = grown
}

// coveredContent returns the coverage marks of the read, parallel to content
// and nil when no kept join carries any element text.
func (d *aegisXMLDecoder) coveredContent() []bool {
	if d.covered == nil {
		return nil
	}
	d.ensureMarks()
	return d.covered
}

// closeOpenJoinedText keeps the joined text accumulated for the top-level
// element when the input ended before that element closed: the start-tag
// guard ends the input inside a start tag that holds more attributes than the
// budget allows, and a body cut at the policy body limit ends it mid-document.
// The element never closes, so its join — the one value that carries text cut
// tightly across runs anywhere in the document — is appended from the runs
// read so far, the same exemption the closing top-level element's join has.
// Every nested element's partial join is part of it and stays dropped. It
// reads no further input and keeps no further value.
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
	d.markCovered(entry.contentStart)
}

// room reports whether one more value can be kept and records that the value
// holds more values than the limit when it cannot.
func (d *aegisXMLDecoder) room() bool {
	if d.limits.valueLimit > 0 && len(d.attrs)+len(d.content) >= d.limits.valueLimit {
		d.truncated = true
	}
	return !d.truncated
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
