package app

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Joined element text of the remaining request values (issue #747): the
// content of a multipart file part and a plain cookie value reach the decode
// engine's joined-text walk the way an argument value does (#738). The
// payloads below are ordinary documentation-phrase stand-ins for the shapes
// that matter.

// xmlFilePartRequest builds a multipart/form-data POST with one file part
// carrying the given disposition, part content type and content.
func xmlFilePartRequest(disposition, partType, content string) *http.Request {
	headers := "Content-Disposition: " + disposition + "\r\n"
	if partType != "" {
		headers += "Content-Type: " + partType + "\r\n"
	}
	body := multipartBody("b7", headers+"\r\n"+content)
	return advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b7", body)
}

// decodedFieldHasChain reports whether the decoded evidence names one field
// carrying the joined-text chain.
func decodedFieldHasChain(fields []decodedField, field string) bool {
	for _, decoded := range fields {
		if decoded.Field == field && slices.Contains(decoded.Chain, xmlJoinedTextChain) {
			return true
		}
	}
	return false
}

// xmlJoinedTextDocuments lists documents whose joined element text carries a
// phrase no single text run holds.
var xmlJoinedTextDocuments = map[string]string{
	"child element":    `<rss version="2.0"><channel><description>docu<x>ment</x>.cookie</description></channel></rss>`,
	"empty child":      `<rss version="2.0"><channel><description>document<x/>.cookie</description></channel></rss>`,
	"nested children":  `<rss version="2.0"><channel><description>docu<a><b>ment</b></a>.cookie</description></channel></rss>`,
	"sibling elements": `<rss version="2.0"><channel><description>document</description><description>.cookie</description></channel></rss>`,
	"instruction cut":  `<rss version="2.0"><channel><description>docu<?p x?>ment.cookie</description></channel></rss>`,
}

// TestXMLJoinedTextMultipartFileParts runs an XML document in a multipart
// file part through the whole inspection: the joined element text reaches
// the decode engine's detectors and blocks, with the part's field and the
// chain in the decoded evidence.
func TestXMLJoinedTextMultipartFileParts(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlJoinedTextDocuments {
		t.Run(name, func(t *testing.T) {
			r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", document)
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 941180) {
				t.Errorf("joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
			}
			if !decodedFieldHasChain(result.Decoded, "FILES:doc") {
				t.Errorf("decoded evidence missing: %+v", result.Decoded)
			}
		})
	}
	// The same document as a multipart form field (no filename) is an
	// argument already: it blocks with the argument's evidence. The split
	// element is an ordinary HTML tag, so the value is no confirmed XML
	// document and the walk is what carries its joined text (issue #952).
	t.Run("form field control", func(t *testing.T) {
		r := xmlFilePartRequest(`form-data; name="doc"`, "", `<rss version="2.0"><channel><description>docu<b>ment</b>.cookie</description></channel></rss>`)
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked || !slices.Contains(result.RuleIDs, 941180) {
			t.Errorf("form field joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
		}
		if !decodedFieldHasChain(result.Decoded, "ARGS:doc") {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
}

// TestXMLJoinedTextCookieValues runs an XML document in a plain cookie value
// through the whole inspection: the joined element text reaches the decode
// engine's detectors and blocks, with the cookie's field and the chain in
// the decoded evidence.
func TestXMLJoinedTextCookieValues(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlJoinedTextDocuments {
		t.Run(name, func(t *testing.T) {
			r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
			r.Header.Set("Cookie", "doc="+document)
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 941180) {
				t.Errorf("joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
			}
			if !decodedFieldHasChain(result.Decoded, "REQUEST_COOKIES:doc") {
				t.Errorf("decoded evidence missing: %+v", result.Decoded)
			}
		})
	}
}

// TestXMLJoinedTextRequestValuesLegitimate checks the shapes that must keep
// passing: white space between runs is not joined, and a benign feed with
// element-joined text carries no rule match, in a file part and a cookie.
func TestXMLJoinedTextRequestValuesLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range map[string]string{
		"white space between runs": `<rss version="2.0"><channel><description>docu <b>ment</b> .cookie</description></channel></rss>`,
		"benign joined feed":       `<feed><title>Apples</title><summary>Orchard notes for the fruit trade</summary></feed>`,
	} {
		t.Run(name, func(t *testing.T) {
			r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", document)
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign file part blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
			r = advisoryRequest(http.MethodGet, "/api/feed", "", "")
			r.Header.Set("Cookie", "doc="+document)
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign cookie blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
		})
	}
}

// TestXMLJoinedTextRequestValuesDecodeSwitch checks that the joined element
// text of a file part and a cookie value follows the decode-inspection
// switch: off restores the previous behavior.
func TestXMLJoinedTextRequestValuesDecodeSwitch(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.DecodeInspection = "off" })
	if options.DecodeInspection != "off" || runtime.DecodeWAF != nil {
		t.Fatal("decode inspection not off")
	}
	document := xmlJoinedTextDocuments["child element"]
	r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", document)
	if _, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
		t.Error("joined text inspected with decode inspection off")
	}
	r = advisoryRequest(http.MethodGet, "/api/feed", "", "")
	r.Header.Set("Cookie", "doc="+document)
	if _, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
		t.Error("joined text inspected with decode inspection off")
	}
}

// TestXMLJoinedTextFilePartDepth checks the depth bound for a file part's
// content: a document nested past it cannot be read completely, so the
// inspection is recorded as incomplete and Block mode refuses the request.
func TestXMLJoinedTextFilePartDepth(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	deep := strings.Repeat("<a>", xmlTextMaxDepth+1) + "docu<x>ment</x>.cookie" + strings.Repeat("</a>", xmlTextMaxDepth+1)
	r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", deep)
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked || result.Inspection != "xml_limit" {
		t.Errorf("depth bound: blocked=%v inspection=%q", blocked, result.Inspection)
	}
}
