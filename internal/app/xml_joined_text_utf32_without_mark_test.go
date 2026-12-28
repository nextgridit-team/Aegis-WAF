package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"testing"
)

// Joined element text of UTF-32 documents written without a byte-order mark
// (issue #981): the NUL high bytes name the byte order by themselves, and a
// DOM reader behind the gateway that reads the value as UTF-32 by contract
// transcodes it before parsing, so the walk reads such a value the same way
// before it derives the joined element text. The payloads are ordinary
// documentation-phrase stand-ins for the shapes that matter.

// utf32NoMarkDocument returns the document as UTF-32 bytes without a
// byte-order mark; the encoding names the byte order. Leading white space is
// part of the document string and is spelled in the document's own
// encoding.
func utf32NoMarkDocument(document string, encoding utf32Encoding) string {
	runes := []rune(document)
	out := make([]byte, 0, 4*len(runes))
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

// utf32PrologSpace lists leading white-space spellings the XML prolog allows
// before the root element, written before the document, with a label for
// test names.
var utf32PrologSpace = []struct {
	label string
	text  string
}{
	{label: "space", text: " "},
	{label: "line break", text: "\n"},
	{label: "run", text: " \r\n\t"},
}

// TestXMLJoinedTextDecodedDocumentUTF32WithoutMark runs a UTF-32 document
// without a byte-order mark, led by the white space the XML prolog allows
// before the root element, through the whole inspection wrapped in one
// Base64 layer, as a plain cookie and as a plain multipart file part: the
// joined element text reaches the decode engine's detectors and blocks,
// with the field and the decoding chain in the decoded evidence.
func TestXMLJoinedTextDecodedDocumentUTF32WithoutMark(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlJoinedTextDocuments {
		for _, encoding := range utf32Encodings {
			for _, space := range utf32PrologSpace {
				t.Run(name+"/"+encoding.label+"/"+space.label, func(t *testing.T) {
					value := utf32NoMarkDocument(space.text+document, encoding)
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

// TestXMLJoinedTextUTF32WithoutMarkLegitimate checks the shapes that must
// keep passing: a benign feed in UTF-32 without a mark, led by prolog white
// space, wrapped in one Base64 layer and as a plain multipart file part,
// carries no rule match.
func TestXMLJoinedTextUTF32WithoutMarkLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	feed := `<feed><title>Apples</title><summary>Orchard notes for the fruit trade</summary></feed>`
	for _, encoding := range utf32Encodings {
		t.Run(encoding.label, func(t *testing.T) {
			value := utf32NoMarkDocument(" \r\n"+feed, encoding)
			encoded := base64.StdEncoding.EncodeToString([]byte(value))
			body, e := json.Marshal(map[string]string{"xml": encoded})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign wrapped value blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
			r = xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", value)
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign file part blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
		})
	}
}
