package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Element text a request value spells with an XML character or named
// reference (#969): a DOM reader decodes the reference, so the text it sees
// is not a spelling the raw value carries, and the pass that scores the raw
// value cannot see it. The walk contributes that decoded text as a value of
// its own for every request value it reads, and a multipart file part
// contributes every text run, because no pass scores the part's content.
// The payloads below are ordinary documentation-phrase stand-ins for the
// shapes that matter.

// xmlReferencePayload is the documentation-phrase stand-in payload.
const xmlReferencePayload = "a' OR 2=2 -- "

// xmlReferenceQuiet lists harmless element text for the benign direction.
var xmlReferenceQuiet = map[string]string{
	"plain sentence": "a plain sentence about a blue denim jacket",
	"apostrophe":     "it's the user's own display name",
	"ampersand":      "free coffee & cake from 10:00",
	"quiet feed":     "Example Blog: orchard notes for the fruit trade",
}

// TestXMLReferenceValuesRead pins the values the reader itself keeps beside
// the joined text: the element text runs and attribute values whose raw
// spelling holds an XML reference, which is what the decoded layer
// contributes.
func TestXMLReferenceValuesRead(t *testing.T) {
	for name, test := range map[string]struct {
		body string
		want []string
	}{
		"reference in element text":    {`<note><t>a&#39; OR 2=2 -- </t></note>`, []string{"a' OR 2=2 --"}},
		"named reference":              {`<note><t>it&apos;s done</t></note>`, []string{"it's done"}},
		"hex reference":                {`<note><t>a&#x27;b</t></note>`, []string{"a'b"}},
		"plain text is no value":       {`<note><t>plain text</t></note>`, nil},
		"plain run beside a reference": {`<note><t>plain</t><t>a&#39;b</t></note>`, []string{"a'b"}},
		"reference in an attribute":    {`<note part="a&#39;b">plain</note>`, []string{"a'b"}},
		"ampersand reference":          {`<note><t>coffee &amp; cake</t></note>`, []string{"coffee & cake"}},
	} {
		t.Run(name, func(t *testing.T) {
			read, err := readAegisXML(strings.NewReader(test.body), aegisXMLLimits{})
			if err != nil {
				t.Fatalf("%s: %v", test.body, err)
			}
			if !slices.Equal(read.escaped, test.want) {
				t.Errorf("escaped %q = %q, want %q", test.body, read.escaped, test.want)
			}
		})
	}
}

// TestXMLReferenceValuesInspected runs a document whose element text is
// spelled with XML references through the whole inspection, in every request
// value the walk reads: the decoded text reaches the decode engine's
// detectors and blocks, with the field and the chain in the decoded
// evidence.
func TestXMLReferenceValuesInspected(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := proseRuntime(t, "block", nil)
	document := xmlReferenceDocument(xmlReferenceEscape(xmlReferencePayload, "decimal"))
	refused := func(t *testing.T, name string, r *http.Request, field string) {
		t.Helper()
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("%s: request not refused: blocked=%v status=%d inspection=%s rules=%v",
				name, blocked, status, result.Inspection, result.RuleIDs)
		}
		if field != "" && !decodedFieldHasChain(result.Decoded, field) {
			t.Errorf("%s: decoded evidence missing: %+v", name, result.Decoded)
		}
	}
	t.Run("file part", func(t *testing.T) {
		refused(t, "file part", xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", document), "FILES:doc")
	})
	t.Run("file part with plainly spelled text", func(t *testing.T) {
		plain := xmlReferenceDocument(xmlReferencePayload)
		result, blocked, status := a.inspectManaged(runtime, options, xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", plain), ip)
		if !blocked || status != http.StatusForbidden || !slices.Contains(result.RuleIDs, 942100) {
			t.Errorf("plain file part text not inspected: blocked=%v status=%d rules=%v", blocked, status, result.RuleIDs)
		}
		if !decodedFieldHasChain(result.Decoded, "FILES:doc") {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("argument header", func(t *testing.T) {
		r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
		r.Header.Set("X-Feed", document)
		refused(t, "argument header", r, "ARGS:header.x-feed")
	})
	t.Run("raw header", func(t *testing.T) {
		r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
		r.Header.Set("User-Agent", document)
		refused(t, "raw header", r, "REQUEST_HEADERS:user-agent")
	})
	t.Run("path segment", func(t *testing.T) {
		r := advisoryRequest(http.MethodGet, "/import/"+url.QueryEscape(document), "", "")
		refused(t, "path segment", r, "")
	})
	t.Run("base64 argument", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString([]byte(document))
		body, e := json.Marshal(map[string]string{"xml": encoded})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/feeds/rebuild", "application/json", string(body))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip)
		if !blocked || status != http.StatusForbidden {
			t.Errorf("request not refused: blocked=%v status=%d rules=%v", blocked, status, result.RuleIDs)
		}
		for _, field := range result.Decoded {
			if field.Field == "ARGS:json.xml" && slices.Contains(field.Chain, xmlJoinedTextChain) &&
				!slices.Contains(field.Chain, "base64") {
				t.Errorf("decoding chain missing: %+v", field.Chain)
			}
		}
		if !decodedFieldHasChain(result.Decoded, "ARGS:json.xml") {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
	})
	t.Run("form field with a second value", func(t *testing.T) {
		body := "xml=" + url.QueryEscape(document) + "&xml=plain+text"
		r := advisoryRequest(http.MethodPost, "/import", "application/x-www-form-urlencoded", body)
		refused(t, "form field with a second value", r, "ARGS:xml")
	})
	t.Run("argument value past the document reader's bound", func(t *testing.T) {
		big := "<note>" + strings.Repeat("<t>orchard notes for the fruit trade</t>", 1700) +
			"<t>" + xmlReferenceEscape(xmlReferencePayload, "decimal") + "</t></note>"
		if len(big) <= 64<<10 {
			t.Fatal("padding too short")
		}
		body, e := json.Marshal(map[string]string{"xml": big})
		if e != nil {
			t.Fatal(e)
		}
		r := advisoryRequest(http.MethodPost, "/feeds/rebuild", "application/json", string(body))
		refused(t, "argument value past the document reader's bound", r, "ARGS:json.xml")
	})
	t.Run("reference in an attribute value", func(t *testing.T) {
		attribute := `<note part="` + xmlReferenceEscape(xmlReferencePayload, "decimal") + `"><t>plain</t></note>`
		r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
		r.Header.Set("X-Feed", attribute)
		refused(t, "reference in an attribute value", r, "ARGS:header.x-feed")
	})
}

// TestXMLReferenceValuesLegitimate checks the benign direction: documents
// whose element text is written with references and holds harmless text keep
// passing, in the same positions.
func TestXMLReferenceValuesLegitimate(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, text := range xmlReferenceQuiet {
		document := xmlReferenceDocument(xmlReferenceEscape(text, "decimal"))
		t.Run(name, func(t *testing.T) {
			for _, placement := range []struct {
				name  string
				build func() *http.Request
			}{
				{"file part", func() *http.Request {
					return xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", document)
				}},
				{"argument header", func() *http.Request {
					r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
					r.Header.Set("X-Feed", document)
					return r
				}},
				{"path segment", func() *http.Request {
					return advisoryRequest(http.MethodGet, "/import/"+url.QueryEscape(document), "", "")
				}},
				{"base64 argument", func() *http.Request {
					encoded := base64.StdEncoding.EncodeToString([]byte(document))
					body, e := json.Marshal(map[string]string{"xml": encoded})
					if e != nil {
						t.Fatal(e)
					}
					return advisoryRequest(http.MethodPost, "/feeds/rebuild", "application/json", string(body))
				}},
			} {
				result, blocked, status := a.inspectManaged(runtime, options, placement.build(), ip)
				if blocked {
					t.Errorf("%s/%s: harmless element text refused: status=%d inspection=%s rules=%v decoded=%+v",
						name, placement.name, status, result.Inspection, result.RuleIDs, result.Decoded)
				}
			}
		})
	}
}

// TestXMLReferenceValuesDecodeSwitch checks that the decoded element text
// follows the decode-inspection switch: off restores the previous behavior.
func TestXMLReferenceValuesDecodeSwitch(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.DecodeInspection = "off" })
	if options.DecodeInspection != "off" || runtime.DecodeWAF != nil {
		t.Fatal("decode inspection not off")
	}
	document := xmlReferenceDocument(xmlReferenceEscape(xmlReferencePayload, "decimal"))
	r := xmlFilePartRequest(`form-data; name="doc"; filename="d.xml"`, "application/xml", document)
	if _, blocked, _ := a.inspectManaged(runtime, options, r, ip); blocked {
		t.Error("decoded text inspected with decode inspection off")
	}
	r = advisoryRequest(http.MethodGet, "/api/feed", "", "")
	r.Header.Set("X-Feed", document)
	if _, blocked, _ := a.inspectManaged(runtime, options, r, ip); blocked {
		t.Error("decoded text inspected with decode inspection off")
	}
}
