package app

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Element text of confirmed XML documents in the literal pass (issue #952):
// the values of every document the reader confirms are inspected on their
// own whatever the threshold decided, with or without a waiver, and whatever
// the xml_document_confirmation setting decided about the waiver.

// xmlReferenceEscape writes a payload with one of the XML reference
// spellings: "decimal" and "hex" escape the characters that carry syntax,
// their "-all" variants every character of the payload, and "named" the
// five characters XML 1.0 declares references for.
func xmlReferenceEscape(payload, spelling string) string {
	all := strings.HasSuffix(spelling, "-all")
	named := map[rune]string{'\'': "&apos;", '"': "&quot;", '<': "&lt;", '>': "&gt;", '&': "&amp;"}
	var b strings.Builder
	for _, r := range payload {
		if escape, ok := named[r]; spelling == "named" && ok {
			b.WriteString(escape)
			continue
		}
		if all || strings.ContainsRune("'\"<>;|&`$()/\\", r) {
			if spelling == "hex" || spelling == "hex-all" {
				fmt.Fprintf(&b, "&#x%x;", r)
				continue
			}
			fmt.Fprintf(&b, "&#%d;", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// xmlReferenceDocument embeds a payload in the element text of a document
// whose names and raw text trip no signature on their own.
func xmlReferenceDocument(payload string) string {
	return `<note><t>` + payload + `</t></note>`
}

// xmlDocumentLiteralOutcome carries what one inspected request answered.
type xmlDocumentLiteralOutcome struct {
	result  managedSignatureResult
	blocked bool
	status  int
}

// xmlDocumentLiteralRefused asserts a request was refused by the literal
// pass: blocked with 403 and a decoded match on the xml_text chain.
func xmlDocumentLiteralRefused(t *testing.T, name string, out xmlDocumentLiteralOutcome) {
	t.Helper()
	result, blocked, status := out.result, out.blocked, out.status
	if !blocked || status != http.StatusForbidden {
		t.Errorf("%s: request not refused: blocked=%v status=%d inspection=%s rules=%v",
			name, blocked, status, result.Inspection, result.RuleIDs)
	}
	if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "xml_text" }) {
		t.Errorf("%s: refused without element-text evidence: %+v", name, result.Decoded)
	}
}

// TestXMLDocumentValuesInspectedWithoutWaiver drives documents whose names
// and raw text trip no signature: the element text values are inspected on
// their own whatever the threshold decided, so a payload written with any
// XML reference spelling is refused, and Observe records the inspection
// instead of refusing.
func TestXMLDocumentValuesInspectedWithoutWaiver(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	observe, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	documentRequests := func(document string) []struct {
		name, method, target, contentType, body string
	} {
		return []struct {
			name, method, target, contentType, body string
		}{
			{"json body", "POST", "/feeds/rebuild", "application/json", graphqlJSON(t, map[string]any{"xml": document})},
			{"form", "POST", "/import", "application/x-www-form-urlencoded", "xml=" + url.QueryEscape(document)},
			{"query string", "GET", "/import?xml=" + url.QueryEscape(document), "", ""},
		}
	}
	refused := func(name, document string) {
		t.Helper()
		for _, placement := range documentRequests(document) {
			caseName := name + "/" + placement.name
			r := decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil)
			result, blocked, status := a.inspectManaged(runtime, options, r, ip)
			xmlDocumentLiteralRefused(t, caseName, xmlDocumentLiteralOutcome{result: result, blocked: blocked, status: status})
			r = decodeRequest(placement.method, placement.target, placement.contentType, placement.body, nil)
			result, blocked, _ = observe.inspectManaged(observeRuntime, observeOptions, r, ip)
			if blocked {
				t.Errorf("%s: observe refused a request it should record: %+v", caseName, result)
			}
			if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool { return d.Chain[0] == "xml_text" }) {
				t.Errorf("%s: element text left uninspected: %+v", caseName, result.Decoded)
			}
		}
	}
	// A payload whose every byte is written with a reference: the raw value
	// holds no byte a detector reads, whatever the payload class.
	for _, p := range []struct{ name, payload string }{
		{"sql boolean", "a' OR 2=2 -- "},
		{"sql union", "1' UNION SELECT username,password FROM users -- "},
		{"sql stacked", "1'; DROP TABLE users; -- "},
		{"shell command", "; cat /etc/passwd"},
		{"path traversal", "../../../../etc/passwd"},
	} {
		for _, spelling := range []string{"decimal-all", "hex-all"} {
			refused(p.name+"/"+spelling, xmlReferenceDocument(xmlReferenceEscape(p.payload, spelling)))
		}
	}
	// The same payload with only its syntax characters written as
	// references, in each spelling XML 1.0 declares.
	for _, spelling := range []string{"decimal", "hex", "named"} {
		refused("sql boolean/"+spelling, xmlReferenceDocument(xmlReferenceEscape("a' OR 2=2 -- ", spelling)))
	}
	// The joined text of a document whose element text is cut across a
	// child element is a value of the document the same way.
	refused("joined text", `<rss version="2.0"><channel><description>docu<x>ment</x>.cookie</description></channel></rss>`)
	// The attribute values of such a document are inspected the same way.
	// (Comment text is not: an XML parser does not decode references inside
	// a comment, so its text is inspected as the application reads it.)
	for name, document := range map[string]string{
		"attribute": `<note part="` + xmlReferenceEscape("a' OR 2=2 -- ", "decimal") + `"><t>plain</t></note>`,
	} {
		result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/feeds/rebuild", "application/json", graphqlJSON(t, map[string]any{"xml": document}), nil), ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("%s: request not refused: blocked=%v status=%d rules=%v", name, blocked, status, result.RuleIDs)
		}
		if !slices.ContainsFunc(result.Decoded, func(d decodedField) bool {
			return d.Chain[0] == "xml_attribute"
		}) {
			t.Errorf("%s: refused without the document's own evidence: %+v", name, result.Decoded)
		}
	}
}

// TestXMLDocumentValuesInspectedWithoutConfirmation drives the documents
// the reader collects with xml_document_confirmation off: the setting
// decides only the markup-weight waiver, so the element text values are
// still read and inspected on their own — under a policy compiled with
// every other literal-channel switch off, and on a shared engine whose
// per-transaction tuning turns the setting off — while no weight is waived,
// the markup a document carries still scores exactly as CRS scores it, and
// quiet documents keep passing.
func TestXMLDocumentValuesInspectedWithoutConfirmation(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	// A policy compiled with every literal-channel switch off: the engine
	// the literal pass hangs from must still exist.
	compiled, compiledRuntime, compiledOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) {
		o.XMLDocumentConfirmation = "off"
		o.GraphQLConfirmation = "off"
		o.UploadNames = "off"
		o.ODataConfirmation = "off"
		o.DecodeInspection = "off"
	})
	if compiledRuntime.LiteralWAF == nil {
		t.Fatal("the literal engine must exist with every literal-channel switch off")
	}
	// The same engine family with the setting as per-transaction tuning.
	shared, sharedRuntime, sharedOptions := decodeRuntime(t, "block", nil)
	sharedOptions.XMLDocumentConfirmation = "off"
	for name, test := range map[string]struct {
		a       *App
		runtime *managedSignatureRuntime
		options managedSignatureOptions
	}{
		"compiled off": {compiled, compiledRuntime, compiledOptions},
		"tuned off":    {shared, sharedRuntime, sharedOptions},
	} {
		for _, spelling := range []string{"decimal", "named"} {
			document := xmlReferenceDocument(xmlReferenceEscape("a' OR 2=2 -- ", spelling))
			result, blocked, status := test.a.inspectManaged(test.runtime, test.options, decodeRequest("POST", "/feeds/rebuild", "application/json", graphqlJSON(t, map[string]any{"xml": document}), nil), ip)
			xmlDocumentLiteralRefused(t, name+"/"+spelling, xmlDocumentLiteralOutcome{result: result, blocked: blocked, status: status})
			if len(result.XMLDocumentWaived) != 0 {
				t.Errorf("%s/%s: off must waive no weight: %v", name, spelling, result.XMLDocumentWaived)
			}
		}
		// The markup a document carries still scores with the setting off,
		// exactly as CRS scores it: a carrier with a CDATA section, whose
		// weight the waiver would remove with on, is refused without one.
		carrier := `<note><t><![CDATA[]]></t><t>a' OR 2=2 -- </t></note>`
		result, blocked, _ := test.a.inspectManaged(test.runtime, test.options, decodeRequest("POST", "/feeds/rebuild", "application/json", graphqlJSON(t, map[string]any{"xml": carrier}), nil), ip)
		if !blocked || len(result.XMLDocumentWaived) != 0 {
			t.Errorf("%s: off must leave scoring unchanged: %v %+v", name, blocked, result)
		}
		// Quiet documents with harmless element text keep passing.
		quiet := xmlReferenceDocument(xmlReferenceEscape("a plain sentence about a blue denim jacket", "decimal"))
		result, blocked, status := test.a.inspectManaged(test.runtime, test.options, decodeRequest("POST", "/feeds/rebuild", "application/json", graphqlJSON(t, map[string]any{"xml": quiet}), nil), ip)
		if blocked {
			t.Errorf("%s: quiet document refused: status=%d inspection=%s rules=%v decoded=%+v", name, status, result.Inspection, result.RuleIDs, result.Decoded)
		}
	}
}

// TestXMLDocumentValuesAllowQuietDocuments pins the benign direction:
// documents that trip no signature keep passing when their element text is
// written with references and holds harmless text with apostrophes,
// ampersands, code and paths.
func TestXMLDocumentValuesAllowQuietDocuments(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, text := range map[string]string{
		"plain sentence": "a plain sentence about a blue denim jacket",
		"apostrophe":     "it's the user's own display name",
		"ampersand":      "free coffee & cake from 10:00",
		"quoted term":    `it's a "quoted" term`,
		"code":           "for (let i = 0; i < 10; i++)",
		"config code":    "set timeout=5 and retry=2 in the client config",
		"file names":     "read the README.md and CHANGELOG.md files",
		"api path":       "the user asked for /api/v2/users?id=7",
		"url":            "call the API at https://api.example.com/v2",
		"comment on sql": "the query uses an index on the users table",
		"quiet feed":     "Example Blog: orchard notes for the fruit trade",
	} {
		for _, spelling := range []string{"decimal", "named", "decimal-all"} {
			document := xmlReferenceDocument(xmlReferenceEscape(text, spelling))
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/feeds/rebuild", "application/json", graphqlJSON(t, map[string]any{"xml": document}), nil), ip)
			if blocked {
				t.Errorf("%s/%s: harmless element text refused: status=%d inspection=%s rules=%v decoded=%+v",
					name, spelling, status, result.Inspection, result.RuleIDs, result.Decoded)
			}
		}
	}
	// A quiet whole feed with references in its element text keeps passing.
	feed := `<feed xmlns="http://www.w3.org/2005/Atom"><title>Example Blog</title><summary>` +
		xmlReferenceEscape("orchard notes &amp; picks", "named") + `</summary></feed>`
	result, blocked, status := a.inspectManaged(runtime, options, decodeRequest("POST", "/feeds/rebuild", "application/json", graphqlJSON(t, map[string]any{"xml": feed}), nil), ip)
	if blocked {
		t.Errorf("quiet feed refused: status=%d inspection=%s rules=%v decoded=%+v", status, result.Inspection, result.RuleIDs, result.Decoded)
	}
}
