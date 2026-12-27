package app

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Joined element text of a multipart file part in a body cut by the policy
// body limit (issue #779): with the process_partial action, the inspected
// prefix of a cut part is walked like the prefix of any other partial body
// value, so a phrase a DOM reader reassembles from the part's bytes inside
// the prefix is inspected. The payloads below are ordinary
// documentation-phrase stand-ins for the shapes that matter.

// xmlPartialBodyLimit is the body limit of the partial-body tests: the
// smallest limit the policy accepts.
const xmlPartialBodyLimit = 4096

// xmlCutFilePartBody builds a multipart body with a padding form part and a
// file part carrying the document, laid out so the inspected prefix of
// prefixLen bytes ends two bytes into the terminating boundary: the whole
// document sits inside the prefix.
func xmlCutFilePartBody(prefixLen int, document string) string {
	boundary := "b7"
	head := "--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"pad\"\r\n\r\n"
	marker := "\r\n--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"doc\"; filename=\"d.xml\"\r\n" +
		"Content-Type: application/xml\r\n\r\n"
	pad := prefixLen - len(head) - len(marker) - len(document) - len("\r\n") - len("--")
	return head + strings.Repeat("P", pad) + marker + document + "\r\n--" + boundary + "--\r\n"
}

// xmlLongFilePartBody builds a multipart body with one file part whose
// content is the document followed by padding words running past the body
// limit: the limit cuts inside the padding, with the document fully inside
// the inspected prefix.
func xmlLongFilePartBody(document string) string {
	boundary := "b7"
	head := "--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"doc\"; filename=\"d.xml\"\r\n" +
		"Content-Type: application/xml\r\n\r\n"
	return head + document + " " + strings.Repeat("padding ", 600) + "\r\n--" + boundary + "--\r\n"
}

// xmlLongFormFieldBody builds the same cut body with the document in a
// multipart form field instead of a file part.
func xmlLongFormFieldBody(document string) string {
	boundary := "b7"
	head := "--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"doc\"\r\n\r\n"
	return head + document + " " + strings.Repeat("padding ", 600) + "\r\n--" + boundary + "--\r\n"
}

// xmlPartialRuntime returns a block-mode runtime over the bundled set with
// the body limit of the partial-body tests and the given limit action.
func xmlPartialRuntime(t testing.TB, action string) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	return proseRuntime(t, "block", func(o *managedSignatureOptions) {
		o.BodyLimit = xmlPartialBodyLimit
		o.BodyLimitAction = action
	})
}

// TestXMLJoinedTextPartialFilePart runs an XML document in a multipart file
// part whose read the body limit cuts, in both cut layouts, through the
// whole inspection: the joined element text of the part's bytes inside the
// inspected prefix reaches the decode engine's detectors and blocks, with
// the part's field and the chain in the decoded evidence.
func TestXMLJoinedTextPartialFilePart(t *testing.T) {
	a, runtime, options := xmlPartialRuntime(t, "process_partial")
	document := xmlJoinedTextDocuments["child element"]
	for name, body := range map[string]string{
		"cut inside the terminating boundary": xmlCutFilePartBody(xmlPartialBodyLimit, document),
		"cut inside the part content":         xmlLongFilePartBody(document),
	} {
		t.Run(name, func(t *testing.T) {
			r := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b7", body)
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 941180) {
				t.Errorf("joined text of a partial file part not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
			}
			if !decodedFieldHasChain(result.Decoded, "FILES:doc") {
				t.Errorf("decoded evidence missing: %+v", result.Decoded)
			}
		})
	}
}

// TestXMLJoinedTextPartialFilePartControls checks the neighbouring behaviour
// of the cut file part: a cut multipart form field keeps its prefix as an
// argument, the default reject action refuses the oversized body, and a
// benign partial file part passes.
func TestXMLJoinedTextPartialFilePartControls(t *testing.T) {
	document := xmlJoinedTextDocuments["child element"]
	t.Run("cut form field control", func(t *testing.T) {
		a, runtime, options := xmlPartialRuntime(t, "process_partial")
		r := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b7", xmlLongFormFieldBody(document))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked || !slices.Contains(result.RuleIDs, 941180) {
			t.Errorf("joined text of a partial form field not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
		}
		if !decodedFieldHasChain(result.Decoded, "ARGS:doc") {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("default reject action refuses the cut body", func(t *testing.T) {
		a, runtime, options := xmlPartialRuntime(t, "reject")
		r := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b7", xmlCutFilePartBody(xmlPartialBodyLimit, document))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked || result.Inspection != "body_limit" {
			t.Errorf("oversized body not refused: blocked=%v inspection=%q", blocked, result.Inspection)
		}
	})
	t.Run("benign partial file part passes", func(t *testing.T) {
		a, runtime, options := xmlPartialRuntime(t, "process_partial")
		benign := `<feed><title>Apples</title><summary>Orchard notes for the fruit trade</summary></feed>`
		for name, body := range map[string]string{
			"cut inside the terminating boundary": xmlCutFilePartBody(xmlPartialBodyLimit, benign),
			"cut inside the part content":         xmlLongFilePartBody(benign),
		} {
			r := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b7", body)
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign partial file part %s blocked: ids=%v decoded=%+v", name, result.RuleIDs, result.Decoded)
			}
		}
	})
}
