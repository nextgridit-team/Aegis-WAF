package app

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The Aegis XML reader follows Coraza's patched XML body processor (v3.8.2
// onward), with the two differences the standard-XML media types need (issue
// #165): it leaves out the HTML auto-close element list, so a balanced
// document such as an RSS feed with a text link element parses, and it keeps
// namespace declarations out of the attribute values because they are
// bindings, not values on the XPath attribute axis.

// errAegisXMLNotDocument rejects a body that has no root element or has text
// outside it, the shape an XML parser does not read as a document.
var errAegisXMLNotDocument = errors.New("xml: body is not an XML document")

// errAegisXMLDepth reports a document nested past the depth bound.
var errAegisXMLDepth = errors.New("max recursion reached while reading xml object")

// errAegisXMLDeclaration rejects a malformed XML declaration.
var errAegisXMLDeclaration = errors.New("xml: malformed XML declaration")

// errAegisXMLValuesLimit reports that the transaction's value-limit flag could
// not be set; it keeps a dropped-values outcome visible instead of silent.
var errAegisXMLValuesLimit = errors.New("xml: value limit flag unavailable")

// aegisXMLLimits bounds one Aegis XML read. A zero maxDepth or valueLimit
// means no bound. cutByBodyLimit says the request body was cut at the policy
// body limit, so a document that ends before its root element closes is
// accepted to the cut point.
type aegisXMLLimits struct {
	maxDepth       int
	valueLimit     int
	cutByBodyLimit bool
}

// aegisXMLRead is what one read extracted: the attribute values and element
// content in the order found, the joined element text (below), the element
// text runs and attribute values whose raw spelling holds an XML reference
// (below), the element texts a kept join carries (below), whether the
// top-level element's join was kept (below), and whether values past the
// limit were dropped. Attribute and content values are what rules inspect
// one by one, so a body cut at the value limit keeps the prefix.
type aegisXMLRead struct {
	attrs     []string
	content   []string
	joined    []string
	escaped   []string
	covered   []bool
	topJoined bool
	truncated bool
}

// Covered element texts. A kept join is the same text as the element texts it
// joins, read as one value: the texts a kept join carries are marked in
// covered, in parallel with content, so a consumer that inspects the joined
// value does not inspect those texts again beside it. A value the reader
// itself reassembled — element text cut by markup, or a text node read with
// its leading line breaks — is never marked: it is a joined view of its own,
// not one of the plain element texts.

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
// runs read so far. topJoined records that the root element's join was kept:
// every nested join is a part of it, so a consumer that inspects the joined
// value does not inspect those joins again beside it.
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

// readAegisXML parses one XML document into attribute values and element
// content under the given bounds.
//
// A policy error raised after the decode completes — a DOCTYPE internal
// subset, a document that is not an XML document, or an entity reference the
// body refuses — returns the values that decode produced beside the error.
// A truncated read keeps the values collected before the cut. Only an error
// that aborts the decode itself — a malformed declaration, an encoding other
// than UTF-8, a depth past maxDepth or an early end of input not cut by the
// body limit — returns an error with no values.
func readAegisXML(reader io.Reader, limits aegisXMLLimits) (aegisXMLRead, error) {
	var raw bytes.Buffer
	read, err := decodeAegisXML(io.TeeReader(reader, &raw), limits, &raw)
	if read.truncated {
		return read, err
	}
	if err == nil {
		err = checkAegisXMLRefs(raw.Bytes(), limits)
	}
	if err != nil || !slices.ContainsFunc(read.attrs, hasAegisXMLSpace) {
		return read, err
	}
	// XML 1.0 3.3.3 replaces tab, CR and LF in an attribute value with a
	// space, which the decoder does not do for literal whitespace: parse the
	// same bytes again with white space normalised and add the values that
	// differ, keeping the decoder's own values as read.
	normalized, err := decodeAegisXML(&normalizeAegisXMLSpace{r: &raw}, aegisXMLLimits{
		maxDepth:       limits.maxDepth,
		cutByBodyLimit: limits.cutByBodyLimit,
	}, nil)
	if err != nil {
		return aegisXMLRead{}, err
	}
	return mergeAegisXMLNormalized(read, normalized.attrs, limits.valueLimit), nil
}

// hasAegisXMLSpace reports whether a value holds a character XML attribute
// whitespace normalisation changes.
func hasAegisXMLSpace(v string) bool {
	return strings.ContainsAny(v, "\t\r\n")
}

// mergeAegisXMLNormalized adds each normalised attribute value that differs
// from the value at the same position, unless the value limit is reached.
func mergeAegisXMLNormalized(read aegisXMLRead, normalized []string, limit int) aegisXMLRead {
	for i, v := range normalized {
		if i < len(read.attrs) && v == read.attrs[i] {
			continue
		}
		if limit > 0 && len(read.attrs)+len(read.content) >= limit {
			read.truncated = true
			return read
		}
		read.attrs = append(read.attrs, v)
	}
	return read
}

// decodeAegisXML tokenizes one document and extracts its values. raw, when
// not nil, receives the bytes the decoder reads so the values the raw
// spelling spells with an XML reference can be told apart.
func decodeAegisXML(reader io.Reader, limits aegisXMLLimits, raw *bytes.Buffer) (aegisXMLRead, error) {
	d := &aegisXMLDecoder{limits: limits, raw: raw}
	if err := d.run(reader); err != nil {
		return aegisXMLRead{}, err
	}
	out := aegisXMLRead{attrs: d.attrs, content: d.content, joined: d.joined, escaped: d.escaped, covered: d.coveredContent(), topJoined: d.topJoined, truncated: d.truncated}
	if d.truncated {
		return out, d.subsetErr
	}
	if d.subsetErr != nil {
		return out, d.subsetErr
	}
	if !d.sawRoot || d.textOutside {
		return out, errAegisXMLNotDocument
	}
	return out, nil
}

// aegisXMLOwnText is the text directly inside one open element: written
// joined long or raw so a word cut by a comment, CDATA section or processing
// instruction is also stored joined when neither side holds white space.
type aegisXMLOwnText struct {
	sb      strings.Builder
	pieces  int
	tight   bool
	endsSp  bool
	hasPrev bool
}

// aegisXMLDecoder holds the state of one token pass over a document.
type aegisXMLDecoder struct {
	limits      aegisXMLLimits
	attrs       []string
	content     []string
	plain       []bool
	covered     []bool
	joined      []string
	escaped     []string
	joinStack   []*aegisXMLJoinedText
	joinText    bytes.Buffer
	joinBytes   int
	open        []*aegisXMLOwnText
	text        strings.Builder
	tokens      int
	depth       int
	truncated   bool
	sawRoot     bool
	textOutside bool
	subsetErr   error
	guard       *aegisXMLStartTagGuard
	raw         *bytes.Buffer
	tokStart    int64
	tokEnd      int64
	topJoined   bool
}

func (d *aegisXMLDecoder) run(reader io.Reader) error {
	// A value limit also bounds the attribute list the decoder builds for one
	// start tag, before the tag is returned to be counted.
	if d.limits.valueLimit > 0 {
		d.guard = &aegisXMLStartTagGuard{r: reader}
		reader = d.guard
	}
	dec := xml.NewDecoder(reader) //nolint:gosec // G709: untrusted XML is the input this scanner inspects; the decoder resolves no external entities and its limits bound the pass
	dec.Strict = false
	// No AutoClose: HTML auto-close rejects balanced XML such as an RSS
	// link element with text content as "unexpected end element".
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
		if aegisXMLTokenError(err, d.limits) {
			return err
		}
		if token == nil {
			break
		}
		if err := d.token(token); err != nil {
			return err
		}
	}
	d.flushText()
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
// body holds more values than the limit.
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

// aegisXMLTokenError reports a decoder error that ends the read: an early end
// of input is expected only when the request body was cut at the body limit.
func aegisXMLTokenError(err error, limits aegisXMLLimits) bool {
	if err == nil || errors.Is(err, io.EOF) {
		return false
	}
	return !limits.cutByBodyLimit || !isAegisXMLUnexpectedEOF(err)
}

func (d *aegisXMLDecoder) token(token xml.Token) error {
	switch tok := token.(type) {
	case xml.ProcInst:
		if tok.Target == "xml" {
			return checkAegisXMLDecl(string(tok.Inst))
		}
	case xml.StartElement:
		return d.startElement(tok)
	case xml.EndElement:
		d.endElement()
	case xml.CharData:
		d.charData(tok)
	case xml.Directive:
		// The decoder cannot delimit an internal subset the way an XML parser
		// does, so the body cannot be inspected as the application reads it.
		if d.subsetErr == nil && bytes.IndexByte(tok, '[') != -1 {
			d.subsetErr = errors.New("xml: DOCTYPE with an internal subset is not supported")
		}
	}
	return nil
}

func (d *aegisXMLDecoder) startElement(tok xml.StartElement) error {
	d.flushText()
	d.sawRoot = true
	d.open = append(d.open, &aegisXMLOwnText{})
	d.joinStack = append(d.joinStack, &aegisXMLJoinedText{start: d.joinText.Len(), contentStart: len(d.content)})
	d.depth++
	if d.limits.maxDepth > 0 && d.depth > d.limits.maxDepth {
		return errAegisXMLDepth
	}
	reference := d.tokenReference()
	for _, attr := range tok.Attr {
		// Namespace declarations are bindings, not attribute values: the
		// XPath data model excludes them from the attribute axis (issue #165).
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
	d.flushText()
	if n := len(d.open); n > 0 {
		d.closeOwnText(d.open[n-1])
		d.open = d.open[:n-1]
	}
	d.closeJoinedText()
	d.depth--
}

func (d *aegisXMLDecoder) closeOwnText(o *aegisXMLOwnText) {
	if o.pieces <= 1 || !o.tight {
		return
	}
	s := strings.TrimSpace(o.sb.String())
	if len(d.content) == 0 || d.content[len(d.content)-1] == s || !d.room() {
		return
	}
	d.content = append(d.content, s)
	d.plain = append(d.plain, false)
}

func (d *aegisXMLDecoder) charData(tok xml.CharData) {
	d.text.Write(tok)
	d.trackJoinedText(tok)
	d.tokens++
	trimmed := strings.TrimSpace(string(tok))
	if trimmed != "" {
		reference := d.tokenReference()
		if d.room() {
			d.content = append(d.content, trimmed)
			d.plain = append(d.plain, true)
			if reference {
				d.escaped = append(d.escaped, trimmed)
			}
		}
		if d.depth <= 0 && trimmed != "\ufeff" {
			d.textOutside = true
		}
	}
	if n := len(d.open); n > 0 {
		d.trackOwnText(d.open[n-1], tok, trimmed)
	}
}

func (d *aegisXMLDecoder) trackOwnText(o *aegisXMLOwnText, tok xml.CharData, trimmed string) {
	if len(tok) > 0 {
		first, _ := utf8.DecodeRune(tok)
		last, _ := utf8.DecodeLastRune(tok)
		if o.hasPrev && !o.endsSp && !unicode.IsSpace(first) {
			o.tight = true
		}
		o.endsSp, o.hasPrev = unicode.IsSpace(last), true
	}
	o.sb.Write(tok)
	if trimmed != "" {
		o.pieces++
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
	for i, entry := range d.joinStack {
		if i >= xmlJoinTrackDepth {
			break
		}
		if entry.hasRun && !entry.endsSp && !unicode.IsSpace(first) {
			entry.tight = true
		}
		entry.endsSp, entry.hasRun = unicode.IsSpace(last), true
	}
	d.joinText.Write(tok)
}

// closeJoinedText keeps the joined text of the element that just closed. A
// top-level element's join is always kept, past the nested-join caps and the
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
	if n == 1 {
		// The top-level element's join was kept: every nested join is a
		// part of it.
		d.topJoined = true
	}
}

// markCovered marks the plain element texts from contentStart on as carried
// by a kept join. Reassembled values the reader itself produced are never
// plain, so they stay unmarked.
func (d *aegisXMLDecoder) markCovered(contentStart int) {
	if contentStart >= len(d.content) {
		return
	}
	d.ensureMarks()
	for i := contentStart; i < len(d.content); i++ {
		if d.plain[i] {
			d.covered[i] = true
		}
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
// guard ends the input inside a start tag, and a body cut at the policy body
// limit ends it mid-document. The element never closes, so its join — the
// one value that carries text cut tightly across runs anywhere in the
// document — is appended from the runs read so far, the same exemption the
// closing top-level element's join has. Every nested element's partial join
// is part of it and stays dropped, and text in runs after the input ended
// stays uncovered. It reads no further input and keeps no further value.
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
	// The top-level element's join was kept: every nested join is a part
	// of it.
	d.topJoined = true
}

// flushText stores the text node read so far when it is also worth inspecting
// as the application reads it: cut by markup (tokens > 1) or starting with a
// line break, which TrimSpace drops and which can separate commands. The
// joined value keeps its leading line breaks and loses trailing white space.
func (d *aegisXMLDecoder) flushText() {
	joined := strings.TrimRightFunc(d.text.String(), unicode.IsSpace)
	lead := joined[:len(joined)-len(strings.TrimLeftFunc(joined, unicode.IsSpace))]
	// A next line (U+0085) is a line break the trimming drops like LF: a
	// document reader keeps it at the start of the text node, so the value
	// carrying it stays inspectable beside the trimmed one.
	keep := joined != "" && strings.TrimSpace(joined) != "" &&
		(d.tokens > 1 || strings.ContainsAny(lead, "\r\n\u0085"))
	if keep && (len(d.content) == 0 || d.content[len(d.content)-1] != joined) && d.room() {
		d.content = append(d.content, joined)
		d.plain = append(d.plain, false)
	}
	d.text.Reset()
	d.tokens = 0
}

// room reports whether one more value can be kept and records that the body
// holds more values than the limit when it cannot.
func (d *aegisXMLDecoder) room() bool {
	if d.limits.valueLimit > 0 && len(d.attrs)+len(d.content) >= d.limits.valueLimit {
		d.truncated = true
	}
	return !d.truncated
}

// normalizeAegisXMLSpace turns each tab, CR, LF and CRLF into one space.
type normalizeAegisXMLSpace struct {
	r      io.Reader
	lastCR bool
}

func (n *normalizeAegisXMLSpace) Read(p []byte) (int, error) {
	for {
		c, err := n.r.Read(p)
		w := n.normalize(p[:c])
		if w > 0 || err != nil || c == 0 {
			return w, err
		}
	}
}

// normalize rewrites p in place and returns the number of bytes kept.
func (n *normalizeAegisXMLSpace) normalize(p []byte) int {
	w := 0
	for _, b := range p {
		skip := b == '\n' && n.lastCR
		n.lastCR = b == '\r'
		if skip {
			continue
		}
		if b == '	' || b == '\r' || b == '\n' {
			b = ' '
		}
		p[w] = b
		w++
	}
	return w
}

const xmlDeclBlanks = " 	\r\n"

// checkAegisXMLDecl refuses a declaration naming an encoding other than UTF-8,
// allowing blanks around "=" which the decoder's own check does not.
func checkAegisXMLDecl(decl string) error {
	for {
		decl = strings.TrimLeft(decl, xmlDeclBlanks)
		if decl == "" {
			return nil
		}
		name, value, after, err := splitAegisXMLDeclField(decl)
		if err != nil {
			return err
		}
		if name == "encoding" && !strings.EqualFold(value, "utf-8") {
			return fmt.Errorf("xml: unsupported XML encoding %q, only UTF-8 is supported", value)
		}
		decl = after
	}
}

// splitAegisXMLDeclField reads one name="value" pair from an XML declaration
// and returns what follows the closing quote.
func splitAegisXMLDeclField(decl string) (name, value, rest string, err error) {
	name, rest, ok := strings.Cut(decl, "=")
	if !ok {
		return "", "", "", errAegisXMLDeclaration
	}
	name = strings.TrimRight(name, xmlDeclBlanks)
	rest = strings.TrimLeft(rest, xmlDeclBlanks)
	if strings.ContainsAny(name, xmlDeclBlanks) || rest == "" || (rest[0] != '"' && rest[0] != '\'') {
		return "", "", "", errAegisXMLDeclaration
	}
	value, after, ok := strings.Cut(rest[1:], rest[:1])
	if !ok {
		return "", "", "", errAegisXMLDeclaration
	}
	return name, value, after, nil
}

// checkAegisXMLRefs refuses an entity reference that XML 1.0 does not declare
// (WFC: Entity Declared). Without an internal subset, which is refused
// already, only lt, gt, amp, apos, quot and character references are
// declared. The decoder keeps an undeclared reference as text and replaces
// HTML names, so it does not read such a body as an XML parser does. Comments,
// CDATA sections, processing instructions and declarations, where '&' is
// plain text, are skipped. A reference left open at the end is accepted only
// when the body was cut by the body limit.
func checkAegisXMLRefs(data []byte, limits aegisXMLLimits) error {
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '<':
			end, section := aegisXMLSectionEnd(data[i:])
			if !section {
				continue
			}
			j := bytes.Index(data[i+1:], []byte(end))
			if j < 0 {
				return nil
			}
			i += j + len(end)
		case '&':
			end := bytes.IndexByte(data[i:], ';')
			if end < 0 {
				if limits.cutByBodyLimit {
					return nil
				}
				return errors.New("xml: unterminated entity reference")
			}
			if !declaredAegisXMLRef(string(data[i+1 : i+end])) {
				return errors.New("xml: undeclared entity reference")
			}
			i += end
		}
	}
	return nil
}

// aegisXMLSectionEnd returns the closing marker of a markup section (comment,
// CDATA section, processing instruction or declaration) at the start of rest.
// It reports false for ordinary markup, where '&' is character data.
func aegisXMLSectionEnd(rest []byte) (string, bool) {
	switch {
	case bytes.HasPrefix(rest, []byte("<!--")):
		return "-->", true
	case bytes.HasPrefix(rest, []byte("<![CDATA[")):
		return "]]>", true
	case bytes.HasPrefix(rest, []byte("<?")):
		return "?>", true
	case bytes.HasPrefix(rest, []byte("<!")):
		return ">", true
	default:
		return "", false
	}
}

// declaredAegisXMLRef reports whether an entity reference name is declared by
// XML 1.0 without an internal subset.
func declaredAegisXMLRef(name string) bool {
	switch name {
	case "lt", "gt", "amp", "apos", "quot":
		return true
	}
	if digits, ok := strings.CutPrefix(name, "#x"); ok {
		return digits != "" && strings.Trim(digits, "0123456789abcdefABCDEF") == ""
	}
	digits, ok := strings.CutPrefix(name, "#")
	return ok && digits != "" && strings.Trim(digits, "0123456789") == ""
}

// isAegisXMLUnexpectedEOF reports the decoder's early-end-of-input error.
func isAegisXMLUnexpectedEOF(err error) bool {
	var serr *xml.SyntaxError
	return errors.As(err, &serr) && serr.Msg == "unexpected EOF"
}
