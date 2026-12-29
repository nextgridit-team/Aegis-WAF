package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"unicode/utf16"
)

// Joined element text of documents in other encodings (issue #755): an XML
// document can arrive as UTF-16 behind a byte-order mark or with NUL high
// bytes, and a DOM reader transcodes it before parsing, so the walk reads
// such a value the same way before it derives the joined element text. The
// payloads below are ordinary documentation-phrase stand-ins for the shapes
// that matter.

// utf16Encoding names one way a document is written in UTF-16: the byte
// order and whether a byte-order mark is written.
type utf16Encoding struct {
	label string
	big   bool
	mark  bool
}

// utf16Encodings lists the spellings the walk must read: both byte orders
// behind a mark, and the no-mark spelling whose NUL high bytes name the
// order by themselves.
var utf16Encodings = []utf16Encoding{
	{label: "little endian with mark", big: false, mark: true},
	{label: "big endian with mark", big: true, mark: true},
	{label: "little endian without mark", big: false, mark: false},
}

// utf16EncodingsMarked lists the spellings behind a byte-order mark.
var utf16EncodingsMarked = []utf16Encoding{
	{label: "little endian with mark", big: false, mark: true},
	{label: "big endian with mark", big: true, mark: true},
}

// utf16Document returns the document as UTF-16 bytes under one encoding.
func utf16Document(document string, encoding utf16Encoding) string {
	units := utf16.Encode([]rune(document))
	out := make([]byte, 0, 2+2*len(units))
	if encoding.mark {
		if encoding.big {
			out = append(out, 0xFE, 0xFF)
		} else {
			out = append(out, 0xFF, 0xFE)
		}
	}
	for _, u := range units {
		if encoding.big {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return string(out)
}

// TestXMLJoinedTextDecodedDocumentEncodings runs a UTF-16 document, wrapped
// in one Base64 layer, through the whole inspection in an argument and a
// cookie: the joined element text of the decoded value reaches the decode
// engine's detectors and blocks, with the field and the decoding chain in
// the decoded evidence.
func TestXMLJoinedTextDecodedDocumentEncodings(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlJoinedTextDocuments {
		for _, encoding := range utf16Encodings {
			t.Run(name+"/"+encoding.label, func(t *testing.T) {
				encoded := base64.StdEncoding.EncodeToString([]byte(utf16Document(document, encoding)))
				body, e := json.Marshal(map[string]string{"xml": encoded})
				if e != nil {
					t.Fatal(e)
				}
				r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
				result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
				if !blocked || !slices.Contains(result.RuleIDs, 941180) {
					t.Errorf("joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
				}
				if !decodedFieldHasChain(result.Decoded, "ARGS:json.xml") {
					t.Errorf("decoded evidence missing: %+v", result.Decoded)
				}
				for _, field := range result.Decoded {
					if field.Field == "ARGS:json.xml" && slices.Contains(field.Chain, xmlJoinedTextChain) &&
						!slices.Contains(field.Chain, "base64") {
						t.Errorf("decoding chain missing: %+v", field.Chain)
					}
				}

				r = advisoryRequest(http.MethodGet, "/api/feed", "", "")
				r.Header.Set("Cookie", "doc="+encoded)
				result, blocked, _ = a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
				if !blocked || !slices.Contains(result.RuleIDs, 941180) {
					t.Errorf("cookie joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
				}
				if !decodedFieldHasChain(result.Decoded, "REQUEST_COOKIES:doc") {
					t.Errorf("decoded evidence missing: %+v", result.Decoded)
				}
			})
		}
	}
}

// TestXMLJoinedTextDecodedDocumentEncodingsContiguous runs a UTF-16 document
// whose phrase stands in one text run, wrapped in one Base64 layer, through
// the whole inspection: the decoded value is read as text, so the phrase
// reaches the decode engine's detectors on the decoding chain alone.
func TestXMLJoinedTextDecodedDocumentEncodingsContiguous(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	document := `<rss version="2.0"><channel><description>document.cookie</description></channel></rss>`
	for _, encoding := range utf16EncodingsMarked {
		t.Run(encoding.label, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(utf16Document(document, encoding)))
			body, e := json.Marshal(map[string]string{"xml": encoded})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 941180) {
				t.Errorf("decoded value not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
			}
			for _, field := range result.Decoded {
				if field.Field == "ARGS:json.xml" && !slices.Contains(field.Chain, "base64") {
					t.Errorf("decoding chain missing: %+v", field.Chain)
				}
			}
		})
	}
}

// TestXMLJoinedTextDocumentEncodingsFilePart runs a plain UTF-16 document in
// a multipart file part through the whole inspection: the joined element
// text reaches the decode engine's detectors and blocks, with the part's
// field in the decoded evidence.
func TestXMLJoinedTextDocumentEncodingsFilePart(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlJoinedTextDocuments {
		for _, encoding := range utf16EncodingsMarked {
			t.Run(name+"/"+encoding.label, func(t *testing.T) {
				r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", utf16Document(document, encoding))
				result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
				if !blocked || !slices.Contains(result.RuleIDs, 941180) {
					t.Errorf("joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
				}
				if !decodedFieldHasChain(result.Decoded, "FILES:doc") {
					t.Errorf("decoded evidence missing: %+v", result.Decoded)
				}
			})
		}
	}
}

// TestXMLJoinedTextDocumentEncodingsLegitimate checks the shapes that must
// keep passing: a benign feed in UTF-16, wrapped in one Base64 layer and as
// a plain multipart file part, carries no rule match.
func TestXMLJoinedTextDocumentEncodingsLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	feed := `<feed><title>Apples</title><summary>Orchard notes for the fruit trade</summary></feed>`
	for _, encoding := range utf16EncodingsMarked {
		t.Run(encoding.label, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(utf16Document(feed, encoding)))
			body, e := json.Marshal(map[string]string{"xml": encoded})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign wrapped value blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
			r = xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", utf16Document(feed, encoding))
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign file part blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
		})
	}
}
