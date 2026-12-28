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

// utf16Document returns the document as UTF-16 bytes, little or big endian,
// with or without a byte-order mark.
func utf16Document(document string, big, bom bool) string {
	units := utf16.Encode([]rune(document))
	out := make([]byte, 0, 2+2*len(units))
	if bom {
		if big {
			out = append(out, 0xFE, 0xFF)
		} else {
			out = append(out, 0xFF, 0xFE)
		}
	}
	for _, u := range units {
		if big {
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
		for _, variant := range []struct {
			label string
			value string
		}{
			{"little endian with mark", utf16Document(document, false, true)},
			{"big endian with mark", utf16Document(document, true, true)},
			{"little endian without mark", utf16Document(document, false, false)},
		} {
			t.Run(name+"/"+variant.label, func(t *testing.T) {
				encoded := base64.StdEncoding.EncodeToString([]byte(variant.value))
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
	for _, variant := range []struct {
		label string
		value string
	}{
		{"little endian with mark", utf16Document(document, false, true)},
		{"big endian with mark", utf16Document(document, true, true)},
	} {
		t.Run(variant.label, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(variant.value))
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
		for _, variant := range []struct {
			label string
			value string
		}{
			{"little endian with mark", utf16Document(document, false, true)},
			{"big endian with mark", utf16Document(document, true, true)},
		} {
			t.Run(name+"/"+variant.label, func(t *testing.T) {
				r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", variant.value)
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
	t.Run("wrapped feed", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString([]byte(utf16Document(feed, false, true)))
		body, e := json.Marshal(map[string]string{"xml": encoded})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
		if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
			t.Errorf("benign wrapped value blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
		}
	})
	t.Run("file part feed", func(t *testing.T) {
		r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", utf16Document(feed, false, true))
		if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
			t.Errorf("benign file part blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
		}
	})
}
