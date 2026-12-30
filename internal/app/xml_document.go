package app

import (
	"encoding/xml"
	"errors"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// XML document confirmation (issue #664). An API that rebuilds a syndication
// feed receives the whole RSS or Atom document in a JSON string field, and
// CRS scans that argument value as if it were HTML: libinjection reports XSS
// on every feed (941100), the namespace declaration matches the attribute
// vector (941130), the link and SVG tag shapes match the NoScript check
// (941160) and the IE link filter (941270), and CDATA matches the Node
// validator deny list (941180).
//
// With xml_document_confirmation on, the weight of those rules on a request
// argument is not counted when every raw value of that argument is one
// complete, well-formed XML document within the bounds below. The value is
// data, not markup: its element text, comment text and non-namespace
// attribute values are then run through the CRS attack detectors on their
// own (xml_text, xml_comment and xml_attribute), so a script or an event
// handler hidden in the text or an attribute value still blocks. Namespace
// declarations (xmlns, xmlns:*) are bindings, not attribute values, and are
// never inspected as content.
//
// A document that carries an HTML element name (an ordinary editor tag such
// as p, table or img belongs to markup confirmation, and script, iframe,
// form, style, svg, meta, base and kin are never confirmed), an
// event-handler (on*) or active attribute, a link element with an
// external-resource relation, a directive or a processing instruction other
// than the XML declaration, or that is not one complete, well-formed document
// or exceeds a bound, is not confirmed: every rule that matched it keeps its
// weight.
const (
	xmlDocumentMaxBytes       = 64 << 10 // per value
	xmlDocumentMaxTokens      = 4000     // per value
	xmlDocumentMaxDepth       = 32       // nested elements
	xmlDocumentMaxDeclaration = 4 << 10  // XML declaration, comment or PI
	xmlDocumentMaxValues      = 256      // text runs and attribute values
	xmlDocumentMaxDocuments   = 16       // confirmed arguments per request
)

// xmlDocumentRules are the CRS rules whose weight on a confirmed XML document
// comes from its markup shape and not from its data. Every other rule,
// including script tags (941110), event handlers (941120), script URLs
// (941170, 941210) and the SQLi and command families, counts as before.
var xmlDocumentRules = map[int]bool{941100: true, 941130: true, 941160: true, 941180: true, 941270: true}

// xmlActiveElements are the HTML elements that run or load content, submit
// data or reshape the document. A document that carries one is not confirmed.
var xmlActiveElements = markupSet(`applet audio base button canvas datalist dialog embed form frame frameset
	html iframe input listing marquee meta noembed noscript object optgroup option param plaintext
	portal script select source style svg template textarea track video xmp`)

// xmlActiveAttributes are the attributes that act on an HTML parser or load
// content without an event handler. Any attribute name that begins with "on"
// is an event handler and is refused as well.
var xmlActiveAttributes = markupSet(`background dynsrc formaction lowsrc manifest poster srcdoc style`)

// xmlExternalLinkRels are the link relations that load a style sheet, icon or
// script; a link element of an Atom feed (alternate, self, enclosure) names
// none of them.
var xmlExternalLinkRels = markupSet(`icon import manifest modulepreload prefetch preload stylesheet`)

// xmlDocumentValue is one piece of a confirmed document that the detectors
// inspect on their own: an element text run, a comment's text or a
// non-namespace attribute value.
type xmlDocumentValue struct {
	chain string
	value string
}

// xmlDocument is one confirmed argument value: every element text run, every
// comment's text and every non-namespace attribute value of the document.
type xmlDocument struct {
	values []xmlDocumentValue
}

// addText records one element text run, trimmed; white space only is no data.
func (d *xmlDocument) addText(value string) bool {
	return d.append("xml_text", strings.TrimSpace(value))
}

// addAttribute records one non-namespace attribute value; an empty value is
// no data.
func (d *xmlDocument) addAttribute(value string) bool {
	return d.append("xml_attribute", value)
}

// addComment records one comment's text, trimmed; a comment holds no element
// content, but its words are still inspected like text.
func (d *xmlDocument) addComment(value string) bool {
	return d.append("xml_comment", strings.TrimSpace(value))
}

// append records one inspected piece within the value bound.
func (d *xmlDocument) append(chain, value string) bool {
	if value == "" {
		return true
	}
	if len(d.values) >= xmlDocumentMaxValues {
		return false
	}
	d.values = append(d.values, xmlDocumentValue{chain: chain, value: value})
	return true
}

// xmlDocumentText is the text under one open element: its own text runs and,
// once a child closes, the child's text folded in. A word cut by a comment,
// a CDATA section or a child element boundary is also inspected joined when
// neither side of the cut holds white space, as a DOM reader concatenates the
// text nodes of an element.
type xmlDocumentText struct {
	sb      strings.Builder
	pieces  int
	tight   bool
	endsSp  bool
	hasPrev bool
}

// xmlDocumentParser walks one value's tokens.
type xmlDocumentParser struct {
	decoder  *xml.Decoder
	document *xmlDocument
	open     []*xmlDocumentText
	tokens   int
	depth    int
	root     bool // an element was opened
	closed   bool // the root element was closed again
	declared bool // the XML declaration was read
}

// parseXMLDocument reads one value as a single complete, well-formed XML
// document and collects its element text and non-namespace attribute values.
// ok is false for anything else or any over a bound; the value then scores as
// before.
func parseXMLDocument(value string) (*xmlDocument, bool) {
	if len(value) > xmlDocumentMaxBytes || !utf8.ValidString(value) || !xmlDocumentShaped(value) {
		return nil, false
	}
	p := xmlDocumentParser{decoder: xml.NewDecoder(strings.NewReader(value)), document: &xmlDocument{}}
	if !p.run() {
		return nil, false
	}
	return p.document, true
}

// xmlDocumentShaped is the cheap prefilter: a document starts with '<' and
// ends with '>', possibly behind white space.
func xmlDocumentShaped(value string) bool {
	trimmed := strings.TrimSpace(value)
	return len(trimmed) >= 3 && trimmed[0] == '<' && trimmed[len(trimmed)-1] == '>'
}

// run reads tokens until the end of the value within the token and depth
// bounds and reports whether the value was one complete document.
func (p *xmlDocumentParser) run() bool {
	for {
		p.tokens++
		if p.tokens > xmlDocumentMaxTokens {
			return false
		}
		offset := p.decoder.InputOffset()
		token, e := p.decoder.Token()
		if errors.Is(e, io.EOF) {
			return p.root && p.closed && p.depth == 0
		}
		if e != nil || !p.token(token, p.decoder.InputOffset()-offset) {
			return false
		}
	}
}

// token handles one token. Directives (DOCTYPE, entity declarations) are
// never confirmed: a value that carries one keeps its full weight.
func (p *xmlDocumentParser) token(token xml.Token, size int64) bool {
	switch tok := token.(type) {
	case xml.ProcInst:
		return p.declaration(tok, size)
	case xml.Directive:
		return false
	case xml.Comment:
		return p.comment(tok, size)
	case xml.StartElement:
		return p.start(tok)
	case xml.EndElement:
		return p.end()
	case xml.CharData:
		return p.text(tok)
	}
	return false
}

// declaration accepts the one XML declaration before the root element, up to
// the declaration bound. Any other processing instruction (stylesheet, PHP,
// server-side include) is not confirmed.
func (p *xmlDocumentParser) declaration(tok xml.ProcInst, size int64) bool {
	if p.root || p.closed || p.declared || tok.Target != "xml" || size > xmlDocumentMaxDeclaration {
		return false
	}
	p.declared = true
	return true
}

// comment accepts a comment of the declaration bound that carries no markup
// character, and collects its text for inspection; a conditional comment,
// include or script inside one is not confirmed.
func (p *xmlDocumentParser) comment(tok xml.Comment, size int64) bool {
	if size > xmlDocumentMaxDeclaration || strings.Contains(string(tok), "<") {
		return false
	}
	return p.document.addComment(string(tok))
}

// start opens one element: within the nesting bound, with a safe name, after
// the root element was closed, and with only safe attributes whose values are
// collected for separate inspection.
func (p *xmlDocumentParser) start(tok xml.StartElement) bool {
	if p.closed || !xmlDocumentSafeElement(tok.Name.Local) {
		return false
	}
	p.root = true
	p.depth++
	if p.depth > xmlDocumentMaxDepth {
		return false
	}
	p.open = append(p.open, &xmlDocumentText{})
	for _, attr := range tok.Attr {
		if xmlDocumentBinding(attr) {
			continue
		}
		if !xmlDocumentSafeAttribute(attr.Name.Local) || xmlDocumentExternalLink(tok.Name, attr) || !p.document.addAttribute(attr.Value) {
			return false
		}
	}
	return true
}

// xmlDocumentExternalLink reports whether a link element carries an HTML
// external-resource relation; Atom link elements (alternate, self, enclosure)
// and a missing rel are data.
func xmlDocumentExternalLink(element xml.Name, attr xml.Attr) bool {
	if !strings.EqualFold(element.Local, "link") || !strings.EqualFold(attr.Name.Local, "rel") {
		return false
	}
	for _, rel := range strings.Fields(strings.ToLower(attr.Value)) {
		if xmlExternalLinkRels[rel] {
			return true
		}
	}
	return false
}

// end closes one element and records its joined text; closing the root marks
// the document complete.
func (p *xmlDocumentParser) end() bool {
	if p.depth == 0 {
		return false
	}
	if !p.closeText() {
		return false
	}
	p.depth--
	if p.depth == 0 {
		p.closed = true
	}
	return true
}

// closeText records the element's joined text when its subtree was cut by a
// boundary and neither side of the cut holds white space, then folds the text
// into the parent's accumulator. The value bound counts every joined value
// like every other inspected piece.
func (p *xmlDocumentParser) closeText() bool {
	n := len(p.open)
	if n == 0 {
		return true
	}
	closed := p.open[n-1]
	p.open = p.open[:n-1]
	if closed.pieces > 1 && closed.tight {
		joined := strings.TrimSpace(closed.sb.String())
		if joined != "" && !p.document.append("xml_text", joined) {
			return false
		}
	}
	if n > 1 {
		foldXMLDocumentText(p.open[n-2], closed)
	}
	return true
}

// foldXMLDocumentText adds a closed child's text to the parent's accumulator
// and notes whether the two meet without white space on either side of the
// child-element boundary.
func foldXMLDocumentText(parent, child *xmlDocumentText) {
	s := child.sb.String()
	if s == "" {
		return
	}
	first, _ := utf8.DecodeRuneInString(s)
	if parent.hasPrev && !parent.endsSp && !unicode.IsSpace(first) {
		parent.tight = true
	}
	if child.tight {
		parent.tight = true
	}
	parent.sb.WriteString(s)
	parent.pieces += child.pieces
	parent.endsSp = child.endsSp
	parent.hasPrev = true
}

// text collects element text for separate inspection and tracks the open
// element's own text; outside the root element only white space may stand.
func (p *xmlDocumentParser) text(tok xml.CharData) bool {
	if p.depth == 0 {
		return strings.TrimSpace(string(tok)) == ""
	}
	if !p.document.addText(string(tok)) {
		return false
	}
	if n := len(p.open); n > 0 {
		p.trackOwnText(p.open[n-1], tok)
	}
	return true
}

// trackOwnText appends one text run to the innermost open element's
// accumulator and notes whether the runs meet without white space on either
// side of the cut.
func (p *xmlDocumentParser) trackOwnText(o *xmlDocumentText, tok xml.CharData) {
	if len(tok) > 0 {
		first, _ := utf8.DecodeRune(tok)
		last, _ := utf8.DecodeLastRune(tok)
		if o.hasPrev && !o.endsSp && !unicode.IsSpace(first) {
			o.tight = true
		}
		o.endsSp, o.hasPrev = unicode.IsSpace(last), true
	}
	o.sb.Write(tok)
	if strings.TrimSpace(string(tok)) != "" {
		o.pieces++
	}
}

// xmlDocumentBinding reports whether an attribute is a namespace declaration
// (xmlns or xmlns:*): a binding, not an attribute value.
func xmlDocumentBinding(attr xml.Attr) bool {
	return attr.Name.Space == "xmlns" || (attr.Name.Space == "" && attr.Name.Local == "xmlns")
}

// xmlDocumentSafeElement reports whether an element name is XML data: not an
// active HTML element and not an ordinary HTML element either (case-
// insensitive, as HTML parsers read it). HTML markup in an argument value is
// markup confirmation's business (#231, #311), not an XML document.
func xmlDocumentSafeElement(name string) bool {
	name = strings.ToLower(name)
	return !xmlActiveElements[name] && !markupElements[name]
}

// xmlDocumentSafeAttribute reports whether an attribute name is neither an
// event handler nor an active HTML attribute.
func xmlDocumentSafeAttribute(name string) bool {
	name = strings.ToLower(name)
	return !strings.HasPrefix(name, "on") && !xmlActiveAttributes[name]
}

// xmlDocumentArguments returns the request arguments whose every raw value is
// one complete, well-formed XML document, keyed by argument name. A request
// that would confirm more than xmlDocumentMaxDocuments documents confirms none
// of them, so the cap is a count and never the argument iteration order.
func xmlDocumentArguments(tx types.Transaction) map[string]*xmlDocument {
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return nil
	}
	keyed := state.Variables().Args()
	var out map[string]*xmlDocument
	var checked map[string]bool
	for _, match := range state.Variables().Args().FindAll() {
		key := match.Key()
		if strings.HasPrefix(key, headerArgumentPrefix) || strings.HasPrefix(key, pathArgumentPrefix) || checked[key] {
			continue
		}
		if !xmlDocumentShaped(match.Value()) {
			// The document must hold every raw value of the argument, so
			// one value that is not shaped rules the argument out before
			// its collection is read.
			continue
		}
		if checked == nil {
			checked = map[string]bool{}
		}
		checked[key] = true
		if document := xmlDocumentForKey(keyed, key); document != nil {
			if out == nil {
				out = map[string]*xmlDocument{}
			}
			out[key] = document
		}
		if len(out) > xmlDocumentMaxDocuments {
			return nil
		}
	}
	return out
}

// xmlDocumentForKey parses every raw value of one argument name; all of them
// must be complete, well-formed XML documents. The returned document carries
// the pieces of every value within the value bound.
func xmlDocumentForKey(keyed collection.Keyed, key string) *xmlDocument {
	values := literalArgumentValues(keyed, key)
	if len(values) == 0 {
		return nil
	}
	document := &xmlDocument{}
	for _, value := range values {
		parsed, ok := parseXMLDocument(value)
		if !ok || len(document.values)+len(parsed.values) > xmlDocumentMaxValues {
			return nil
		}
		document.values = append(document.values, parsed.values...)
	}
	return document
}

// xmlArgumentName reports whether a matched variable is a request argument.
func xmlArgumentName(name string) bool {
	return name == "ARGS" || name == "ARGS_GET" || name == "ARGS_POST"
}

// waiveXMLDocument removes the weight of one matched value when XML document
// confirmation claims it. The argument must be a confirmed document and the
// rule one whose match comes from the raw markup shape. A value the operator
// declared with a content type keeps that declaration's waiver first. The
// document's own values are inspected by the literal pass whatever this
// waiver decided.
func (w *waiverContext) waiveXMLDocument(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.xmlDocuments || !xmlDocumentRules[id] || !xmlArgumentName(data.Variable().Name()) {
		return false
	}
	if w.xmlDocuments[data.Key()] == nil {
		return false
	}
	if _, ok := declarationArgument(state, w.modes.declarations, id, data); ok {
		return false
	}
	w.removed += weight
	w.xmlDocument.add(id)
	return true
}

// xmlDocumentCandidates turns the confirmed documents into detector
// candidates: every element text run and every non-namespace attribute
// value, inspected on its own like a GraphQL string literal, whatever the
// threshold decided about the waiver. The names are sorted so the batch
// order never depends on the argument order.
func xmlDocumentCandidates(documents map[string]*xmlDocument) []decodeCandidate {
	if len(documents) == 0 {
		return nil
	}
	ordered := make([]string, 0, len(documents))
	for key := range documents {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)
	candidates := []decodeCandidate{}
	for _, key := range ordered {
		for _, piece := range documents[key].values {
			candidates = append(candidates, decodeCandidate{
				name:  key + "|" + piece.chain,
				field: "ARGS:" + key,
				chain: []string{piece.chain},
				value: piece.value,
			})
		}
	}
	return candidates
}

// normalizeXMLDocumentConfirmation defaults the option to on and rejects
// values other than on and off.
func normalizeXMLDocumentConfirmation(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, refused("XML document confirmation must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.xml_document_confirmation", Received: value, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
}

// xml document confirmation options: the option struct is taken by pointer
// like every feature normaliser (#405).
func normalizeXMLDocumentOptions(o *managedSignatureOptions) error {
	v, e := normalizeXMLDocumentConfirmation(o.XMLDocumentConfirmation)
	if e != nil {
		return e
	}
	o.XMLDocumentConfirmation = v
	return nil
}

func init() { registerOptionNormaliser(normalizeXMLDocumentOptions) }
