package app

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"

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
	values, contents, err := readAegisXML(reader)
	if err != nil {
		return err
	}
	col := v.RequestXML()
	col.Set("//@*", values)
	col.Set("/*", contents)
	return nil
}

func (aegisXMLBodyProcessor) ProcessResponse(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
}

func readAegisXML(reader io.Reader) ([]string, []string, error) {
	var attrs []string
	var content []string
	dec := xml.NewDecoder(reader)
	dec.Strict = false
	// No AutoClose: auto-closed HTML elements reject balanced XML such as
	// <link>https://example.com</link> in RSS feeds as "unexpected end
	// element", even though the document is well-formed.
	dec.Entity = xml.HTMLEntity
	for {
		token, err := dec.Token()
		if err != nil && !errors.Is(err, io.EOF) && !isAegisXMLUnexpectedEOF(err) {
			return nil, nil, err
		}
		if token == nil {
			break
		}
		switch tok := token.(type) {
		case xml.StartElement:
			for _, attr := range tok.Attr {
				// Namespace declarations are bindings, not attribute values:
				// the XPath data model excludes them from the attribute axis.
				// The URIs are opaque to every consumer, and CRS 941130
				// matching tokens such as "xhtml" inside the mandatory
				// http://www.w3.org/1999/xhtml namespace (issue #165) is
				// structural coincidence, not an attack. Prefixed data
				// attributes (xlink:href and friends) are still inspected.
				if attr.Name.Space == "xmlns" || (attr.Name.Space == "" && attr.Name.Local == "xmlns") {
					continue
				}
				attrs = append(attrs, attr.Value)
			}
		case xml.CharData:
			if c := strings.TrimSpace(string(tok)); c != "" {
				content = append(content, c)
			}
		}
	}
	return attrs, content, nil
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
