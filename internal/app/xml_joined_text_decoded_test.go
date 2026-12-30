package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"testing"
)

// Joined element text of decoded values (issue #755): a request value the
// decode pass unwrapped from Base64 is a value an application behind the
// gateway can read through a DOM, like the raw value the argument walk
// covers, so its joined element text reaches the same detectors under the
// decoding chain. The payloads below are ordinary documentation-phrase
// stand-ins for the shapes that matter.

// TestXMLJoinedTextDecodedValues runs a Base64-wrapped XML document in an
// argument and a cookie through the whole inspection: the joined element
// text of the decoded value reaches the decode engine's detectors and
// blocks, with the field and the decoding chain in the decoded evidence.
func TestXMLJoinedTextDecodedValues(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range xmlJoinedTextDocuments {
		t.Run(name, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(document))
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

// TestXMLJoinedTextDecodedValuesLegitimate checks the shapes that must keep
// passing: white space between runs is not joined, and a benign feed with
// element-joined text carries no rule match, wrapped or not.
func TestXMLJoinedTextDecodedValuesLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range map[string]string{
		"white space between runs": `<rss version="2.0"><channel><description>docu <b>ment</b> .cookie</description></channel></rss>`,
		"benign joined feed":       `<feed><title>Apples</title><summary>Orchard notes for the fruit trade</summary></feed>`,
	} {
		t.Run(name, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(document))
			body, e := json.Marshal(map[string]string{"xml": encoded})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign wrapped value blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
			r = advisoryRequest(http.MethodGet, "/api/feed", "", "")
			r.Header.Set("Cookie", "doc="+encoded)
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign wrapped cookie blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
		})
	}
}

// TestXMLJoinedTextDecodedSAML checks that a confirmed SAML message, decoded
// from Base64, keeps passing: its separated values are what the decode
// engine inspects, and the joined-text walk leaves them to that.
func TestXMLJoinedTextDecodedSAML(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	encoded := base64.StdEncoding.EncodeToString([]byte(samlMessage("", "")))
	body, e := json.Marshal(map[string]string{"SAMLResponse": encoded})
	if e != nil {
		t.Fatal(e)
	}
	r := advisoryRequest(http.MethodPost, "/sso/acs", "application/json", string(body))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if blocked {
		t.Errorf("confirmed SAML message blocked: ids=%v saml=%v decoded=%+v", result.RuleIDs, result.SAMLConfirmed, result.Decoded)
	}
	if len(result.SAMLConfirmed) == 0 {
		t.Errorf("SAML message not confirmed: %+v", result)
	}
}

// TestXMLJoinedTextDecodedSwitch checks that the joined element text of a
// decoded value follows the decode-inspection switch: off restores the
// previous behavior.
func TestXMLJoinedTextDecodedSwitch(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.DecodeInspection = "off" })
	if options.DecodeInspection != "off" || runtime.DecodeWAF != nil {
		t.Fatal("decode inspection not off")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(xmlJoinedTextDocuments["child element"]))
	body, e := json.Marshal(map[string]string{"xml": encoded})
	if e != nil {
		t.Fatal(e)
	}
	r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
	if _, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
		t.Error("joined text inspected with decode inspection off")
	}
}
