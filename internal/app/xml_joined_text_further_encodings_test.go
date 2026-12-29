package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"testing"
)

// Joined element text of documents in further encodings (issue #916): a
// UTF-16 document without a byte-order mark whose value begins with the
// white space the XML prolog allows before the root element, and a UTF-32
// document behind its own mark in either byte order. A DOM reader behind
// the gateway transcodes both before parsing, so the walk reads such a
// value the same way before it derives the joined element text. The
// payloads below are ordinary documentation-phrase stand-ins for the shapes
// that matter.

// utf16NoMarkEncodings lists the spellings written without a byte-order
// mark, where the NUL high bytes name the byte order by themselves.
var utf16NoMarkEncodings = []utf16Encoding{
	{label: "little endian without mark", big: false, mark: false},
	{label: "big endian without mark", big: true, mark: false},
}

// utf16PrologSpace lists leading white-space spellings the XML prolog
// allows before the root element, written before a no-mark document, with a
// label for test names.
var utf16PrologSpace = []struct {
	label string
	text  string
}{
	{label: "space", text: " "},
	{label: "line break", text: "\n"},
	{label: "run", text: " \r\n\t"},
}

// utf32Encoding names one byte order of UTF-32 behind its byte-order mark.
type utf32Encoding struct {
	label string
	order unitOrder
}

// utf32Encodings lists the byte orders of UTF-32 behind its byte-order
// mark.
var utf32Encodings = []utf32Encoding{
	{label: "little endian", order: littleUnit},
	{label: "big endian", order: bigUnit},
}

// utf32Document returns the document as UTF-32 bytes behind a byte-order
// mark; the encoding names the byte order.
func utf32Document(document string, encoding utf32Encoding) string {
	runes := []rune(document)
	out := make([]byte, 0, 4+4*len(runes))
	if encoding.order == bigUnit {
		out = append(out, 0x00, 0x00, 0xFE, 0xFF)
	} else {
		out = append(out, 0xFF, 0xFE, 0x00, 0x00)
	}
	for _, r := range runes {
		u := uint32(r)
		if encoding.order == bigUnit {
			out = append(out, byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8), byte(u>>16), byte(u>>24))
		}
	}
	return string(out)
}

// TestXMLJoinedTextDecodedDocumentPrologSpace runs a UTF-16 document without
// a byte-order mark, led by the white space the XML prolog allows before
// the root element, through the whole inspection wrapped in one Base64
// layer and as a plain cookie: the joined element text reaches the decode
// engine's detectors and blocks, with the field and the decoding chain in
// the decoded evidence.
func TestXMLJoinedTextDecodedDocumentPrologSpace(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlJoinedTextDocuments {
		for _, encoding := range utf16NoMarkEncodings {
			for _, space := range utf16PrologSpace {
				t.Run(name+"/"+encoding.label+"/"+space.label, func(t *testing.T) {
					// The white space is spelled in the document's
					// own encoding, the way a UTF-16 writer writes it.
					value := utf16Document(space.text+document, encoding)
					encoded := base64.StdEncoding.EncodeToString([]byte(value))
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

					r = advisoryRequest(http.MethodGet, "/api/feed", "", "")
					r.Header.Set("Cookie", "doc="+encoded)
					result, blocked, _ = a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
					if !blocked || !slices.Contains(result.RuleIDs, 941180) {
						t.Errorf("cookie joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
					}
					if !decodedFieldHasChain(result.Decoded, "REQUEST_COOKIES:doc") {
						t.Errorf("decoded evidence missing: %+v", result.Decoded)
					}

					r = xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", value)
					result, blocked, _ = a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
					if !blocked || !slices.Contains(result.RuleIDs, 941180) {
						t.Errorf("file part joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
					}
					if !decodedFieldHasChain(result.Decoded, "FILES:doc") {
						t.Errorf("decoded evidence missing: %+v", result.Decoded)
					}
				})
			}
		}
	}
}

// TestXMLJoinedTextDecodedDocumentUTF32 runs a UTF-32 document behind its
// byte-order mark through the whole inspection wrapped in one Base64 layer
// and as a plain multipart file part: the joined element text reaches the
// decode engine's detectors and blocks, with the field and the decoding
// chain in the decoded evidence.
func TestXMLJoinedTextDecodedDocumentUTF32(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlJoinedTextDocuments {
		for _, encoding := range utf32Encodings {
			t.Run(name+"/"+encoding.label, func(t *testing.T) {
				encoded := base64.StdEncoding.EncodeToString([]byte(utf32Document(document, encoding)))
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

				r = xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", utf32Document(document, encoding))
				result, blocked, _ = a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
				if !blocked || !slices.Contains(result.RuleIDs, 941180) {
					t.Errorf("file part joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
				}
				if !decodedFieldHasChain(result.Decoded, "FILES:doc") {
					t.Errorf("decoded evidence missing: %+v", result.Decoded)
				}
			})
		}
	}
}

// TestXMLJoinedTextDecodedDocumentUTF32Contiguous runs a UTF-32 document
// whose phrase stands in one text run, behind its byte-order mark and
// wrapped in one Base64 layer, through the whole inspection: the decoded
// value is read as text, so the phrase reaches the decode engine's
// detectors on the decoding chain alone.
func TestXMLJoinedTextDecodedDocumentUTF32Contiguous(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	document := `<rss version="2.0"><channel><description>document.cookie</description></channel></rss>`
	for _, encoding := range utf32Encodings {
		t.Run(encoding.label, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(utf32Document(document, encoding)))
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

// TestXMLJoinedTextFurtherEncodingsLegitimate checks the shapes that must
// keep passing: a benign feed in UTF-32 behind its mark, wrapped in one
// Base64 layer and as a plain multipart file part, and a benign no-mark
// UTF-16 feed led by prolog white space, carry no rule match.
func TestXMLJoinedTextFurtherEncodingsLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	feed := `<feed><title>Apples</title><summary>Orchard notes for the fruit trade</summary></feed>`
	for _, encoding := range utf32Encodings {
		t.Run("utf32/"+encoding.label, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(utf32Document(feed, encoding)))
			body, e := json.Marshal(map[string]string{"xml": encoded})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign wrapped value blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
			r = xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", utf32Document(feed, encoding))
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign file part blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
		})
	}
	for _, encoding := range utf16NoMarkEncodings {
		t.Run("utf16/"+encoding.label, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(utf16Document(" \r\n"+feed, encoding)))
			body, e := json.Marshal(map[string]string{"xml": encoded})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign wrapped value blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
		})
	}
}
