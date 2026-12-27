package app

import (
	"net/http"
	"net/netip"
	"slices"
	"testing"
)

// Joined element text of header values (issue #756): a header value the
// argument inspection never carries is a request value an application
// behind the gateway can read through a DOM, like an argument value, so its
// joined element text reaches the same detectors. Credentials stay excluded,
// as everywhere else. The payloads below are ordinary documentation-phrase
// stand-ins for the shapes that matter.

// TestXMLJoinedTextHeaderValues runs an XML document in a header that is
// never an argument through the whole inspection: the joined element text
// reaches the decode engine's detectors and blocks, with the header's field
// and the chain in the decoded evidence.
func TestXMLJoinedTextHeaderValues(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, header := range map[string]string{
		"user-agent": "User-Agent",
		"referer":    "Referer",
	} {
		t.Run(name, func(t *testing.T) {
			r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
			r.Header.Set(header, xmlJoinedTextDocuments["child element"])
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 941180) {
				t.Errorf("joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
			}
			if !decodedFieldHasChain(result.Decoded, "REQUEST_HEADERS:"+name) {
				t.Errorf("decoded evidence missing: %+v", result.Decoded)
			}
		})
	}
	// A header the argument inspection carries is an argument already: it
	// blocks with the argument's evidence, once.
	t.Run("argument header control", func(t *testing.T) {
		r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
		r.Header.Set("X-Doc", xmlJoinedTextDocuments["child element"])
		result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
		if !blocked || !slices.Contains(result.RuleIDs, 941180) {
			t.Errorf("argument header joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
		}
		if !decodedFieldHasChain(result.Decoded, "ARGS:header.x-doc") {
			t.Errorf("decoded evidence missing: %+v", result.Decoded)
		}
		if decodedFieldHasChain(result.Decoded, "REQUEST_HEADERS:x-doc") {
			t.Errorf("argument header walked twice: %+v", result.Decoded)
		}
	})
}

// TestXMLJoinedTextHeaderValuesLegitimate checks the shapes that must keep
// passing: white space between runs is not joined, and a benign feed in a
// header carries no rule match.
func TestXMLJoinedTextHeaderValuesLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, document := range map[string]string{
		"white space between runs": `<rss version="2.0"><channel><description>docu <b>ment</b> .cookie</description></channel></rss>`,
		"benign joined feed":       `<feed><title>Apples</title><summary>Orchard notes for the fruit trade</summary></feed>`,
	} {
		t.Run(name, func(t *testing.T) {
			r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
			r.Header.Set("User-Agent", document)
			if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
				t.Errorf("benign header blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
			}
		})
	}
}

// TestXMLJoinedTextHeaderValuesDecodeSwitch checks that the joined element
// text of a header value follows the decode-inspection switch: off restores
// the previous behavior.
func TestXMLJoinedTextHeaderValuesDecodeSwitch(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.DecodeInspection = "off" })
	if options.DecodeInspection != "off" || runtime.DecodeWAF != nil {
		t.Fatal("decode inspection not off")
	}
	r := advisoryRequest(http.MethodGet, "/api/feed", "", "")
	r.Header.Set("User-Agent", xmlJoinedTextDocuments["child element"])
	if _, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
		t.Error("joined text inspected with decode inspection off")
	}
}
