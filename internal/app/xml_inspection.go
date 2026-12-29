package app

import (
	"bytes"
	"encoding/xml"
	"errors"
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

// utf8Text strips a UTF-8 byte-order mark and transcodes UTF-16 and UTF-32
// — behind a byte-order mark, or markup with NUL high bytes — so such a
// document is inspected as text.
func utf8Text(data []byte) []byte {
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return data[3:]
	}
	// A UTF-32 little-endian mark begins with the two bytes of a UTF-16
	// little-endian mark, so the UTF-32 marks are tested first.
	if bytes.HasPrefix(data, []byte{0xFF, 0xFE, 0x00, 0x00}) {
		return utf32Text(data[4:], littleUnit)
	}
	if bytes.HasPrefix(data, []byte{0x00, 0x00, 0xFE, 0xFF}) {
		return utf32Text(data[4:], bigUnit)
	}
	little, big := false, false
	// A UTF-32 little-endian document without a mark reads as UTF-16
	// markup to the narrower no-mark heuristic, so the UTF-32 spellings
	// are tested first.
	switch {
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		little, data = true, data[2:]
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		big, data = true, data[2:]
	case utf32MarkupWithoutMark(data, littleUnit):
		return utf32Text(data, littleUnit)
	case utf32MarkupWithoutMark(data, bigUnit):
		return utf32Text(data, bigUnit)
	case utf16MarkupWithoutMark(data, littleUnit):
		little = true
	case utf16MarkupWithoutMark(data, bigUnit):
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

// unitOrder names the byte order of a multi-byte character encoding: which
// byte of one unit is read first.
type unitOrder int

const (
	// littleUnit reads each unit's low byte first.
	littleUnit unitOrder = iota
	// bigUnit reads each unit's high byte first.
	bigUnit
)

// utf32Text transcodes UTF-32 bytes to UTF-8; order names the byte order.
// Bytes past the last whole unit are left unread.
func utf32Text(data []byte, order unitOrder) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i+4 <= len(data); i += 4 {
		var u uint32
		if order == bigUnit {
			u = uint32(data[i])<<24 | uint32(data[i+1])<<16 | uint32(data[i+2])<<8 | uint32(data[i+3])
		} else {
			u = uint32(data[i]) | uint32(data[i+1])<<8 | uint32(data[i+2])<<16 | uint32(data[i+3])<<24
		}
		if u > utf8.MaxRune {
			u = utf8.RuneError
		}
		out = utf8.AppendRune(out, rune(u))
	}
	return out
}

// utf16MarkupWithoutMark reports whether data spells UTF-16 markup with no
// byte-order mark: after a run of leading white space written as a
// white-space byte beside its NUL counterpart — the XML prolog allows white
// space before the root element — the markup starts with '<' beside its NUL
// counterpart. order names the byte order to test.
func utf16MarkupWithoutMark(data []byte, order unitOrder) bool {
	i := 0
	for ; i+1 < len(data); i += 2 {
		var text, nul byte
		if order == littleUnit {
			text, nul = data[i], data[i+1]
		} else {
			text, nul = data[i+1], data[i]
		}
		if nul != 0 || !xmlPrologSpace(text) {
			break
		}
	}
	if i+1 >= len(data) {
		return false
	}
	if order == littleUnit {
		return data[i] == '<' && data[i+1] == 0
	}
	return data[i] == 0 && data[i+1] == '<'
}

// xmlPrologSpace reports one byte of the white space the XML prolog allows
// before the root element.
func xmlPrologSpace(b byte) bool {
	switch b {
	case ' ', '	', '\r', '\n':
		return true
	}
	return false
}

// utf32MarkupWithoutMark reports whether data spells UTF-32 markup with no
// byte-order mark: after a run of leading white space written as a
// white-space byte beside its three NUL counterparts — the XML prolog
// allows white space before the root element — the markup starts with '<'
// beside its three NUL counterparts. order names the byte order to test.
func utf32MarkupWithoutMark(data []byte, order unitOrder) bool {
	i := 0
	for ; i+4 <= len(data); i += 4 {
		text, restZero := utf32UnitText(data[i:i+4], order)
		if !restZero || !xmlPrologSpace(text) {
			break
		}
	}
	if i+4 > len(data) {
		return false
	}
	text, restZero := utf32UnitText(data[i:i+4], order)
	return restZero && text == '<'
}

// utf32UnitText returns the text byte of one four-byte UTF-32 unit and
// reports whether its other three bytes are zero.
func utf32UnitText(unit []byte, order unitOrder) (text byte, restZero bool) {
	if order == littleUnit {
		return unit[0], unit[1] == 0 && unit[2] == 0 && unit[3] == 0
	}
	return unit[3], unit[0] == 0 && unit[1] == 0 && unit[2] == 0
}

// bomText strips a UTF-8 byte-order mark and transcodes UTF-16 and UTF-32
// that carry one, leaving every other byte sequence as it is: a mark is
// what names the encoding, and a value without one keeps the bytes a
// reader must guess at.
func bomText(data []byte) []byte {
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return data[3:]
	}
	// A UTF-32 little-endian mark begins with the two bytes of a UTF-16
	// one, so both UTF-32 orders are routed before the UTF-16 marks.
	if bytes.HasPrefix(data, []byte{0xFF, 0xFE, 0x00, 0x00}) || bytes.HasPrefix(data, []byte{0x00, 0x00, 0xFE, 0xFF}) {
		return utf8Text(data)
	}
	if bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF}) {
		return utf8Text(data)
	}
	return data
}

// scanXML returns the first finding kind in an XML document, "" when there
// is none, or "limit" when a bound was hit before the scan could conclude.
// public_dtd is returned only if nothing that blocks follows it. When strict
// is set, a PUBLIC no-subset DOCTYPE carrying a system literal is refused
// like SYSTEM (#171): the fetch happens on the system literal, which is
// indistinguishable from SYSTEM to a resolving parser.
func scanXML(data []byte, strict bool) string {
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
			if e != nil && !errors.Is(e, io.EOF) && found == "" {
				// A document the tokenizer cannot follow: a lenient
				// upstream parser may still read declarations after the
				// error, so look for them in the bytes that remain.
				rest := data[offset:]
				if bytes.Contains(bytes.ToUpper(rest), []byte("<!ENTITY")) {
					return "entity_declaration"
				}
				if kind := fallbackDoctypeKind(rest, strict); kind != "" {
					return kind
				}
			}
			return found
		}
		switch t := token.(type) {
		case xml.Directive:
			if len(t) > xmlMaxDirectiveBytes {
				return "limit"
			}
			switch kind := classifyXMLDirective(string(t), strict); kind {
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
// without regard to case, as lenient parsers do. When strict is set, a
// PUBLIC no-subset DOCTYPE carrying a system literal is refused like
// SYSTEM (#171).
func classifyXMLDirective(text string, strict bool) string {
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
		if strict && hasSystemLiteral(trimmed) {
			// The system literal is what a resolving parser fetches;
			// with a PUBLIC identifier it is indistinguishable from
			// SYSTEM in effect. Strict policies refuse it (#171).
			return "external_dtd"
		}
		return "public_dtd"
	}
	return ""
}

// hasSystemLiteral reports a second quoted literal after the PUBLIC
// identifier: the optional system literal a resolving parser fetches.
func hasSystemLiteral(doctype string) bool {
	var quote rune
	literals := 0
	for _, r := range doctype {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
				literals++
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '[':
			return false
		}
	}
	return literals >= 2
}

// fallbackDoctypeKind classifies the DOCTYPE declarations in the bytes a
// failed tokenizer left unread (#171): a lenient upstream parser may still
// resolve a declaration after the malformed prolog. It finds each `<!DOCTYPE`
// case-insensitively (position-safe, no transcoding), classifies it with the
// same rules as the normal path, and returns the first finding, "" when the
// remains hold no DOCTYPE.
func fallbackDoctypeKind(rest []byte, strict bool) string {
	const keyword = "<!DOCTYPE"
	for i := 0; i+len(keyword) <= len(rest); {
		j := indexASCIIFold(rest[i:], keyword)
		if j < 0 {
			return ""
		}
		i += j
		end := bytes.IndexByte(rest[i:], '>')
		var decl []byte
		if end >= 0 {
			decl = rest[i+2 : i+end]
		} else {
			decl = rest[i+2:]
		}
		if kind := classifyXMLDirective(string(decl), strict); kind != "" {
			return kind
		}
		if end < 0 {
			return ""
		}
		i += end + 1
	}
	return ""
}

// indexASCIIFold returns the index of the first case-insensitive ASCII
// occurrence of needle in haystack, or -1. Positions refer to haystack, so
// it is safe to reuse them (unlike a search over a transcoded copy).
func indexASCIIFold(haystack []byte, needle string) int {
	n := len(needle)
	for i := 0; i+n <= len(haystack); i++ {
		if bytes.EqualFold(haystack[i:i+n], []byte(needle)) {
			return i
		}
	}
	return -1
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
// was hit. Strict refuses PUBLIC no-subset DOCTYPEs carrying a system
// literal (#171).
func inspectXML(tx types.Transaction, contentType string, body []byte, strict bool) (*xmlFinding, bool) {
	var recorded *xmlFinding
	check := func(field string, data []byte) (*xmlFinding, bool) {
		switch kind := scanXML(data, strict); kind {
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

// XML inspection options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeXMLInspectionOptions(o *managedSignatureOptions) error {
	if o.XMLInspection == "" {
		o.XMLInspection = "on"
	}
	if o.XMLInspection != "on" && o.XMLInspection != "off" {
		return refused("XML inspection must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.xml_inspection", Received: o.XMLInspection, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	if o.XMLInspectionStrict == "" {
		o.XMLInspectionStrict = "off"
	}
	if o.XMLInspectionStrict != "on" && o.XMLInspectionStrict != "off" {
		return refused("XML inspection strict must be on or off", refusalProblem{Code: codeInvalidValue, Field: "spec.managed_signatures.xml_inspection_strict", Received: o.XMLInspectionStrict, Allowed: []string{"on", "off"}, Hint: "set the option to on or off"})
	}
	return nil
}

func init() { registerOptionNormaliser(normalizeXMLInspectionOptions) }
