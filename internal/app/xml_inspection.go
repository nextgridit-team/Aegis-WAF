package app

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// XML structure inspection (issue #160). CRS reads element and attribute
// values but has no rule for what an XML document declares in its prolog, so
// entity declarations, external DTDs and XInclude reach the upstream parser
// uninspected. This layer tokenizes request XML (never expands or fetches
// anything) and reports:
//
//   - entity_declaration: any <!ENTITY …> (external, parameter or nested
//     internal entities)
//   - external_dtd: a DOCTYPE with a SYSTEM identifier
//   - xinclude: an element in the XInclude namespace
//   - public_dtd: a DOCTYPE with a PUBLIC identifier and no internal subset
//     (property lists, legacy XHTML); recorded, never blocked
//
// A bound that is hit records inspection "xml_limit" and fails closed in Block.
const (
	xmlMaxBytes          = 8 << 20 // per document, after any UTF-16 transcoding
	xmlMaxTokens         = 1 << 20 // per document
	xmlMaxDirectiveBytes = 64 << 10
	xmlMaxValues         = 64 // XML-looking argument values per request
	xmlMaxValueBytes     = 256 << 10
	xincludeNamespace    = "http://www.w3.org/2001/XInclude"
)

// xmlFinding names where XML structure was found and what kind; never the
// declaration text or entity values.
type xmlFinding struct {
	Field string `json:"field"`
	Kind  string `json:"kind"`
}

func (f xmlFinding) blocks() bool { return f.Kind != "public_dtd" }

// xmlMediaType reports XML media types: */xml and */*+xml.
func xmlMediaType(contentType string) bool {
	_, subtype, ok := strings.Cut(contentType, "/")
	return ok && (subtype == "xml" || strings.HasSuffix(subtype, "+xml"))
}

// xmlCandidate is the cheap prefilter for values that are not typed as XML:
// markup that declares something or mentions the XInclude namespace.
func xmlCandidate(data []byte) bool {
	data = utf8Text(data)
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	return len(trimmed) > 0 && trimmed[0] == '<' && (bytes.Contains(data, []byte("<!")) || mayUseXInclude(data))
}

// mayUseXInclude is false only when no element can be in the XInclude
// namespace: the URI is absent and no character reference could spell it.
func mayUseXInclude(data []byte) bool {
	return bytes.Contains(data, []byte(xincludeNamespace)) || bytes.Contains(data, []byte("&#"))
}

// utf8Text strips a UTF-8 byte-order mark and transcodes UTF-16 (with a BOM,
// or markup with NUL high bytes), so a UTF-16 document is inspected as text.
func utf8Text(data []byte) []byte {
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return data[3:]
	}
	little, big := false, false
	switch {
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		little, data = true, data[2:]
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		big, data = true, data[2:]
	case len(data) >= 2 && data[0] == '<' && data[1] == 0:
		little = true
	case len(data) >= 2 && data[0] == 0 && data[1] == '<':
		big = true
	}
	if !little && !big {
		return data
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		if little {
			units[i] = uint16(data[2*i]) | uint16(data[2*i+1])<<8
		} else {
			units[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
		}
	}
	out := make([]byte, 0, len(units))
	for _, r := range utf16.Decode(units) {
		out = utf8.AppendRune(out, r)
	}
	return out
}

// scanXML returns the first finding kind in an XML document, "" when there
// is none, or "limit" when a bound was hit before the scan could conclude.
// public_dtd is returned only if nothing that blocks follows it.
func scanXML(data []byte) string {
	if len(data) > xmlMaxBytes {
		return "limit"
	}
	data = utf8Text(data)
	if len(data) > xmlMaxBytes {
		return "limit"
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = false
	decoder.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
	xinclude := map[string]bool{}
	// Declarations are only read before the root element, so unless an
	// XInclude element is possible the scan ends at the first element.
	wholeDocument := mayUseXInclude(data)
	found := ""
	for tokens := 0; ; tokens++ {
		if tokens >= xmlMaxTokens {
			return "limit"
		}
		offset := decoder.InputOffset()
		token, e := decoder.RawToken()
		if e != nil {
			if e != io.EOF && found == "" {
				// A document the tokenizer cannot follow: a lenient
				// upstream parser may still read declarations after the
				// error, so look for them in the bytes that remain.
				if bytes.Contains(bytes.ToUpper(data[offset:]), []byte("<!ENTITY")) {
					return "entity_declaration"
				}
			}
			return found
		}
		switch t := token.(type) {
		case xml.Directive:
			if len(t) > xmlMaxDirectiveBytes {
				return "limit"
			}
			switch kind := classifyXMLDirective(string(t)); kind {
			case "":
			case "public_dtd":
				found = kind
			default:
				return kind
			}
		case xml.StartElement:
			if !wholeDocument {
				return found
			}
			for _, attr := range t.Attr {
				if attr.Value != xincludeNamespace {
					continue
				}
				if attr.Name.Space == "xmlns" {
					xinclude[attr.Name.Local] = true
				} else if attr.Name.Space == "" && attr.Name.Local == "xmlns" {
					xinclude[""] = true
				}
			}
			if xinclude[t.Name.Space] && t.Name.Local == "include" {
				return "xinclude"
			}
		}
	}
}

// classifyXMLDirective reads one <!…> declaration. Keywords are matched
// without regard to case, as lenient parsers do.
func classifyXMLDirective(text string) string {
	upper := strings.ToUpper(text)
	trimmed := strings.TrimLeft(upper, " \t\r\n")
	if strings.HasPrefix(trimmed, "ENTITY") || strings.Contains(upper, "<!ENTITY") {
		return "entity_declaration"
	}
	if !strings.HasPrefix(trimmed, "DOCTYPE") {
		return ""
	}
	// DOCTYPE name [SYSTEM lit | PUBLIC pub lit] [ [subset] ]
	fields := strings.Fields(strings.NewReplacer("[", " [ ", "\"", " \" ", "'", " ' ").Replace(trimmed[len("DOCTYPE"):]))
	if len(fields) < 2 {
		return ""
	}
	switch fields[1] {
	case "SYSTEM":
		return "external_dtd"
	case "PUBLIC":
		if hasInternalSubset(trimmed) {
			// A public identifier with an internal subset: the subset
			// has no entity (checked above), but keep the stricter rule
			// for DOCTYPEs that mix both forms.
			return "external_dtd"
		}
		return "public_dtd"
	}
	return ""
}

// hasInternalSubset reports a '[' outside the quoted identifier literals.
func hasInternalSubset(doctype string) bool {
	var quote rune
	for _, r := range doctype {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '[':
			return true
		}
	}
	return false
}

// inspectXML scans the request body when it is, or looks like, XML, and every
// argument value that looks like an XML document. It returns the first
// blocking finding, else a recorded public_dtd finding, and whether a bound
// was hit.
func inspectXML(tx types.Transaction, contentType string, body []byte) (*xmlFinding, bool) {
	var recorded *xmlFinding
	check := func(field string, data []byte) (*xmlFinding, bool) {
		switch kind := scanXML(data); kind {
		case "":
		case "limit":
			return nil, true
		default:
			finding := &xmlFinding{Field: field, Kind: kind}
			if finding.blocks() {
				return finding, false
			}
			if recorded == nil {
				recorded = finding
			}
		}
		return nil, false
	}
	if len(body) > 0 && (xmlMediaType(contentType) || xmlCandidate(body)) {
		if finding, limit := check("REQUEST_BODY", body); finding != nil || limit {
			return finding, limit
		}
	}
	state, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return recorded, false
	}
	values := 0
	for _, match := range state.Variables().Args().FindAll() {
		value := []byte(match.Value())
		if !xmlCandidate(value) {
			continue
		}
		values++
		if values > xmlMaxValues || len(value) > xmlMaxValueBytes {
			return nil, true
		}
		if finding, limit := check("ARGS:"+match.Key(), value); finding != nil || limit {
			return finding, limit
		}
	}
	return recorded, false
}
