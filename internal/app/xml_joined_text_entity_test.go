package app

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"testing"
)

// TestXMLArgumentJoinedTextEntityReferences runs XML documents that carry an
// entity reference beyond the XML 1.0 set through the whole inspection: the
// decoder reads such a reference the way a lenient DOM reader does, so the
// joined element text still reaches the detectors.
func TestXMLArgumentJoinedTextEntityReferences(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for name, value := range map[string]string{
		"entity in a sibling element":   `<rss version="2.0"><channel><description>Trail 3&nbsp;notes</description><description>docu<x>ment</x>.cookie</description></channel></rss>`,
		"entity beside the joined text": `<rss version="2.0"><channel><description>docu<x>ment</x>.cookie&nbsp;notes</description></channel></rss>`,
		"entity in an attribute value":  `<rss version="2.0"><channel><description title="Trail&nbsp;3">docu<x>ment</x>.cookie</description></channel></rss>`,
	} {
		t.Run(name, func(t *testing.T) {
			body, e := json.Marshal(map[string]string{"xml": value})
			if e != nil {
				t.Fatal(e)
			}
			r := advisoryRequest(http.MethodPost, "/api/feed", "application/json", string(body))
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || !slices.Contains(result.RuleIDs, 941180) {
				t.Errorf("joined text not inspected: blocked=%v ids=%v", blocked, result.RuleIDs)
			}
			if !resultHasDecoded(result.Decoded, xmlJoinedTextChain) {
				t.Errorf("decoded evidence missing: %+v", result.Decoded)
			}
		})
	}
}

// TestXMLArgumentJoinedTextEntityReferencesLegitimate checks that an ordinary
// document with such entity references still passes when its joined element
// text carries no rule match.
func TestXMLArgumentJoinedTextEntityReferencesLegitimate(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	value := `<product><p>The <b>Trail 3</b> has 24 gears, disc brakes and mudguards.</p><p>Weight:&nbsp;13.8&nbsp;kg<br>Frame:&nbsp;aluminium</p></product>`
	body, e := json.Marshal(map[string]string{"description": value})
	if e != nil {
		t.Fatal(e)
	}
	r := advisoryRequest(http.MethodPost, "/api/catalog", "application/json", string(body))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if blocked {
		t.Errorf("benign document with entity references blocked: ids=%v decoded=%+v", result.RuleIDs, result.Decoded)
	}
}
