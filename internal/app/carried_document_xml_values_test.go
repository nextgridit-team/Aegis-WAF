package app

import (
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"testing"
)

// The carried-document reader's XML text values (nested_json_inspection.go)
// across the request placements: a value that holds an XML document is read
// through its element text and attribute values, so a document carried in
// those texts is unwrapped like a document carried in the value itself,
// and ordinary XML keeps passing.

func TestCarriedDocumentXMLTextValuesBlock(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	document := `{"` + "`id`" + `":"x"}`
	xmlDocument := func(text string) string { return "<r>" + text + "</r>" }
	inspect := func(r *http.Request) (managedSignatureResult, bool) {
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if r.Body != nil {
			if _, e := io.ReadAll(r.Body); e != nil {
				t.Error(e)
			}
			if e := r.Body.Close(); e != nil {
				t.Error(e)
			}
		}
		return result, blocked
	}
	for name, r := range map[string]*http.Request{
		"query value":                           decodeRequest("GET", "/collect?q="+url.QueryEscape(xmlDocument(document)), "", "", nil),
		"form value":                            beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(xmlDocument(document)), nil),
		"header value":                          beaconRequest(beaconType, "x=1", map[string]string{"X-Context": xmlDocument(document)}),
		"cookie value":                          beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "s=" + xmlDocument(document)}),
		"plain-text value":                      beaconRequest("text/plain", "f="+xmlDocument(document)+"\n", nil),
		"json string value":                     beaconRequest("application/json", `{"a":`+matrixJSONString(xmlDocument(document))+`}`, nil),
		"json body key":                         beaconRequest("application/json", `{`+matrixJSONString(xmlDocument(document))+`:1}`, nil),
		"multipart content":                     multipartField("b9", `form-data; name="f"`, xmlDocument(document)),
		"multipart name":                        multipartField("b9", `form-data; name="`+url.QueryEscape(document)+`"`, "x"),
		"xml attribute value with references":   beaconRequest("application/xml", `<r a='&#x7B;"`+"`id`"+`":"x"&#x7D;'/>`, nil),
		"xml element text split across a child": beaconRequest("application/xml", `<r><s>`+document+`</s></r>`, nil),
		"marked value in xml element text":      beaconRequest("application/xml", "<r>\ufeff`id`</r>", nil),
	} {
		result, blocked := inspect(r)
		if !blocked || !slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; want the code-span rule on the read document", name, blocked, result.RuleIDs)
		}
	}
}

func TestCarriedDocumentXMLTextValuesPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	ordinary := `{"userName":"a"}`
	xmlDocument := func(text string) string { return "<r>" + text + "</r>" }
	feed := `<?xml version="1.0"?><rss><channel><title>Example Feed</title><description>Updates on example.com</description></channel></rss>`
	inspect := func(r *http.Request) (managedSignatureResult, bool) {
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		if r.Body != nil {
			if _, e := io.ReadAll(r.Body); e != nil {
				t.Error(e)
			}
			if e := r.Body.Close(); e != nil {
				t.Error(e)
			}
		}
		return result, blocked
	}
	for name, r := range map[string]*http.Request{
		"query value holding ordinary xml":  decodeRequest("GET", "/collect?q="+url.QueryEscape(xmlDocument(ordinary)), "", "", nil),
		"header value holding ordinary xml": beaconRequest(beaconType, "x=1", map[string]string{"X-Context": xmlDocument(ordinary)}),
		"cookie value holding ordinary xml": beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "s=" + xmlDocument(ordinary)}),
		"json string value holding xml":     beaconRequest("application/json", `{"a":`+matrixJSONString(xmlDocument(ordinary))+`}`, nil),
		"multipart name of ordinary shape":  multipartField("b9", `form-data; name="`+url.QueryEscape(ordinary)+`"`, "x"),
		"syndication feed body":             beaconRequest("application/rss+xml", feed, nil),
		"feed body with html in the text":   beaconRequest("application/xml", "<r><d>Summary of &lt;b&gt;bold&lt;/b&gt; words</d></r>", nil),
		"plain prose in element text":       beaconRequest("application/xml", "<r>first name</r>", nil),
		"multipart field content with xml":  multipartField("b9", `form-data; name="f"`, xmlDocument(ordinary)),
	} {
		result, blocked := inspect(r)
		if blocked {
			t.Errorf("%s: blocked=%v rules=%v; want the ordinary value to pass", name, blocked, result.RuleIDs)
		}
	}
}
