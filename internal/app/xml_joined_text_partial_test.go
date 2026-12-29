package app

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Bodies cut by the policy body limit under body_limit_action process_partial.
// The joined-text walk of a multipart file part reads the part bytes inside
// the inspected prefix; on this branch the engine already refuses any cut
// multipart body fail-closed (200003, multipart strictness), so a partial file
// part is never forwarded uninspected. The payloads below are ordinary
// documentation-phrase stand-ins for the shapes that matter.

// xmlPartialBodyLimit is the body limit of the partial-body tests: the
// smallest limit the policy accepts.
const xmlPartialBodyLimit = 4096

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

// TestXMLJoinedTextPartialMultipartFailClosed pins the branch's answer for a
// multipart body the body limit cut: the engine refuses it fail-closed with
// rule 200003 before forwarding, for a file part and a form field alike, so
// the prefix of a cut part reaches no application. With the default reject
// action the oversized body is refused at the body limit.
func TestXMLJoinedTextPartialMultipartFailClosed(t *testing.T) {
	document := xmlJoinedTextDocuments["child element"]
	t.Run("cut file part refused", func(t *testing.T) {
		a, runtime, options := xmlPartialRuntime(t, "process_partial")
		r := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b7", xmlLongFilePartBody(document))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked || !slices.Contains(result.RuleIDs, 200003) {
			t.Errorf("cut file part not refused by multipart strictness: blocked=%v ids=%v", blocked, result.RuleIDs)
		}
	})
	t.Run("cut form field refused", func(t *testing.T) {
		a, runtime, options := xmlPartialRuntime(t, "process_partial")
		r := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b7", xmlLongFormFieldBody(document))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked || !slices.Contains(result.RuleIDs, 200003) {
			t.Errorf("cut form field not refused by multipart strictness: blocked=%v ids=%v", blocked, result.RuleIDs)
		}
	})
	t.Run("default reject action refuses the cut body", func(t *testing.T) {
		a, runtime, options := xmlPartialRuntime(t, "reject")
		r := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b7", xmlLongFilePartBody(document))
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked || result.Inspection != "body_limit" {
			t.Errorf("oversized body not refused: blocked=%v inspection=%q", blocked, result.Inspection)
		}
	})
}
