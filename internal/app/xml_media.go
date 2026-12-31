package app

import (
	"errors"
	"io"
	"slices"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// aegisXMLBodyProcessor parses a request body declared under a standard XML
// media type and exposes element content (/*) and attribute values (//@*)
// under REQUEST_XML, where the CRS signature families already inspect them.
// It carries the tokenizer behaviour of Coraza's patched XML body processor
// (v3.8.2 onward) without the HTML auto-close element list: RFC 6838 +xml
// documents (SVG, RSS, Atom, XHTML, MathML, property lists) are well-formed
// XML, and a standard RSS 2.0 feed's <link> element with text content is
// well-formed too — the HTML tolerance turns it into a parse failure that rule
// 200002 rejects as an unparseable body (issue #165). A malformed document
// still fails closed the same way Coraza's reader does: the error surfaces as
// request_body_parse_error.
type aegisXMLBodyProcessor struct{}

func (aegisXMLBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	read, err := readAegisXML(reader, aegisXMLLimits{
		maxDepth:       options.RequestBodyRecursionLimit,
		valueLimit:     options.ArgumentLimit,
		cutByBodyLimit: v.InboundDataError().Get() == "1",
	})
	if err != nil && !errors.Is(err, errAegisXMLNotDocument) {
		return err
	}
	// A body that is not an XML document keeps what was read, as invalid JSON does.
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
	if read.truncated {
		if e := markAegisXMLValuesLimit(v); e != nil {
			return e
		}
	}
	return err
}

// xmlCarriedTextsKey is the RequestXML key under which the body processor
// hands the element texts a kept join carries to the anchored-rule pass. No
// shipped rule targets the key, and targets select collection keys exactly,
// so it never reaches the rules that read /* and //@*.
const xmlCarriedTextsKey = "aegis_carried_element_texts"

// elementTexts returns the element texts of the read that no kept join
// already carries, in order: the values the reader itself reassembled —
// element text cut by markup, a text node with its leading line breaks — and
// the element texts of positions no kept join covers. A consumer that
// inspects the joined values inspects the carried texts inside them, so it
// does not inspect those texts again beside the join; the anchored-rule
// pass inspects the carried texts themselves (xml_anchored_rules.go).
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

// decodeJoins returns the joined values a request value contributes to the
// decode engine: the top-level element's join alone when the read kept one —
// every nested join is a part of it, its text already inside — and otherwise
// every kept join.
func (r aegisXMLRead) decodeJoins() []string {
	if !r.topJoined {
		return r.joined
	}
	return r.joined[len(r.joined)-1:]
}

// carriedJoins returns the nested joins a kept top-level join carries: the
// values the decode engine no longer inspects beside the join that contains
// them. The anchored-rule engine reads them as their own values
// (xml_anchored_inspection.go), so a pattern anchored at a value start still
// matches at their start; every other rule finds their text inside the
// top-level join.
func (r aegisXMLRead) carriedJoins() []string {
	if !r.topJoined {
		return nil
	}
	return r.joined[:len(r.joined)-1]
}

// markAegisXMLValuesLimit flags the transaction when the reader dropped
// values past the argument limit, as the engine's other body processors do,
// so the transaction records REQBODY_ERROR and rule 200005 reports the denial.
func markAegisXMLValuesLimit(v plugintypes.TransactionVariables) error {
	setter, ok := v.ArgumentsLimitReached().(interface{ Set(string) })
	if !ok {
		return errAegisXMLValuesLimit
	}
	setter.Set("1")
	return nil
}

func (aegisXMLBodyProcessor) ProcessResponse(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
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
