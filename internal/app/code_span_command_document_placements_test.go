package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The code-span rule scores a request value that consists only of a command
// substitution in the placements the argument pass does not feed as values:
// the field name of a multipart file part, and the members of a JSON
// document carried inside a request's text values — a form value, a query
// value, a JSON string value, a multipart field part's content, a header or
// cookie value, a path segment (issue #965). Documentation text with code
// spans inside keeps passing in the same placements.

func TestCodeSpanCommandDocumentPlacementsScore(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	substitution := "`id`"
	document := `{"` + substitution + `":"x"}`
	for name, request := range map[string]func() *http.Request{
		"multipart file part field name": func() *http.Request {
			return multipartField("b9", `form-data; name="`+substitution+`"; filename="a.txt"`, "x")
		},
		"multipart file part field name encoded": func() *http.Request {
			return multipartField("b9", `form-data; name="%60id%60"; filename="a.txt"`, "x")
		},
		"multipart file part field name doubled backticks": func() *http.Request {
			return multipartField("b9", "form-data; name="+strconv.Quote("``id``")+"; filename="+strconv.Quote("a.txt"), "x")
		},
		"multipart file part field name with args": func() *http.Request {
			return multipartField("b9", `form-data; name="`+"`nc example.com 80`"+`"; filename="a.txt"`, "x")
		},
		"nested document as form value": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(document), nil)
		},
		"nested document as raw form value": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+document, nil)
		},
		"nested document as query value": func() *http.Request {
			return decodeRequest("GET", "/collect?f="+url.QueryEscape(document), "", "", nil)
		},
		"nested document as json string value": func() *http.Request {
			return beaconRequest("application/json", `{"a":`+jsonString(document)+`}`, nil)
		},
		"nested document as json key": func() *http.Request {
			return beaconRequest("application/json", `{`+jsonString(document)+`:1}`, nil)
		},
		"nested document as multipart part content": func() *http.Request {
			return multipartField("b9", `form-data; name="f"`, document)
		},
		"nested document as plain text form field": func() *http.Request {
			return beaconRequest(beaconType, "f="+document, nil)
		},
		"nested document as header value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"X-Context": document})
		},
		"nested document as cookie value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "session=" + document})
		},
		"nested document as path segment": func() *http.Request {
			return decodeRequest("GET", "/files/"+url.PathEscape(document), "", "", nil)
		},
		"nested document inside a document": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`{"payload":`+jsonString(document)+`}`), nil)
		},
		"nested document array as form value": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`[`+document+`]`), nil)
		},
		"marked document as form value": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape("\ufeff"+document), nil)
		},
		"marked document as query value": func() *http.Request {
			return decodeRequest("GET", "/collect?f="+url.QueryEscape("\ufeff"+document), "", "", nil)
		},
		"marked document as header value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"X-Context": "\ufeff" + document})
		},
		"marked document as cookie value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "session=" + "\ufeff" + document})
		},
		"marked document as path segment": func() *http.Request {
			return decodeRequest("GET", "/files/"+url.PathEscape("\ufeff"+document), "", "", nil)
		},
		"marked document as multipart part content": func() *http.Request {
			return multipartField("b9", `form-data; name="f"`, "\ufeff"+document)
		},
		"marked document as json string value": func() *http.Request {
			return beaconRequest("application/json", `{"a":`+jsonString("\ufeff"+document)+`}`, nil)
		},
		"marked document behind leading white space": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(" \t\ufeff"+document), nil)
		},
		"document behind several marks as form value": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape("\ufeff\ufeff"+document), nil)
		},
		"document behind marks and white space as query value": func() *http.Request {
			return decodeRequest("GET", "/collect?f="+url.QueryEscape(" \ufeff \t\ufeff"+document), "", "", nil)
		},
		"document behind several marks as nested member": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`{"payload":`+jsonString("\ufeff\ufeff"+document)+`}`), nil)
		},
		"document three members deep as form value": func() *http.Request {
			inner := `{"b":` + jsonString("\ufeff"+document) + `}`
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`{"a":`+jsonString(inner)+`}`), nil)
		},
		"document as query parameter name": func() *http.Request {
			return decodeRequest("GET", "/collect?"+url.QueryEscape(document)+"=1", "", "", nil)
		},
		"marked document as query parameter name": func() *http.Request {
			return decodeRequest("GET", "/collect?"+url.QueryEscape("\ufeff"+document)+"=1", "", "", nil)
		},
		"document as form field name": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", url.QueryEscape(document)+"=1", nil)
		},
		"marked document as form field name": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", url.QueryEscape("\ufeff"+document)+"=1", nil)
		},
		"document as header name": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{document: "v"})
		},
		"document as cookie name": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": document + "=1"})
		},
		"percent-encoded document as cookie value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "session=" + url.QueryEscape("\ufeff"+document)})
		},
		"percent-encoded document as header value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"X-Context": url.QueryEscape("\ufeff" + document)})
		},
		"percent-encoded document as multipart part content": func() *http.Request {
			return multipartField("b9", `form-data; name="f"`, url.QueryEscape("\ufeff"+document))
		},
		"percent-encoded document as json string value": func() *http.Request {
			return beaconRequest("application/json", `{"a":`+jsonString(url.QueryEscape("\ufeff"+document))+`}`, nil)
		},
		"document value as form value": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`{"cmd":`+jsonString(substitution)+`}`), nil)
		},
		"document value as query value": func() *http.Request {
			return decodeRequest("GET", "/collect?f="+url.QueryEscape(`{"cmd":`+jsonString(substitution)+`}`), "", "", nil)
		},
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, request(), ip)
		if !blocked || !slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; want rule 600200", name, blocked, result.RuleIDs)
		}
	}
}

func TestCodeSpanCommandDocumentPlacementSentencesPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	for name, request := range map[string]func() *http.Request{
		"file part field name with prose": func() *http.Request {
			return multipartField("b9", `form-data; name="upload the `+substitutionQuoted()+` later"; filename="notes.txt"`, "x")
		},
		"file part field name ordinary": func() *http.Request {
			return multipartField("b9", `form-data; name="attachment"; filename="notes.txt"`, "x")
		},
		"nested document key sentence": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`{"Use the `+substitutionQuoted()+` field of the record.":"x"}`), nil)
		},
		"nested document ordinary keys": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`{"userName":"a","address.line1":"b","x":1}`), nil)
		},
		"nested document value sentence": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`{"note":"run `+substitutionQuoted()+` first"}`), nil)
		},
		"braces that are not a document": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape(`{not json `+substitutionQuoted()+`}`), nil)
		},
		"ordinary json header value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"X-Trace": `{"traceId":"abc-123","spanId":"def"}`})
		},
		"ordinary json cookie value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "prefs=" + url.QueryEscape(`{"theme":"dark"}`)})
		},
		"marked ordinary json form value": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape("\ufeff"+`{"userName":"a","address.line1":"b","x":1}`), nil)
		},
		"marked ordinary json cookie value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "prefs=" + "\ufeff" + `{"theme":"dark"}`})
		},
		"marked document value sentence": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape("\ufeff"+`{"note":"run `+substitutionQuoted()+` first"}`), nil)
		},
		"document behind several marks with ordinary keys": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", "f="+url.QueryEscape("\ufeff\ufeff"+`{"userName":"a","address.line1":"b","x":1}`), nil)
		},
		"ordinary document as query parameter name": func() *http.Request {
			return decodeRequest("GET", "/collect?"+url.QueryEscape(`{"userName":"a","x":1}`)+"=1", "", "", nil)
		},
		"ordinary document as form field name": func() *http.Request {
			return beaconRequest("application/x-www-form-urlencoded", url.QueryEscape(`{"userName":"a","x":1}`)+"=1", nil)
		},
		"ordinary document as header name": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{`{"userName":"a","x":1}`: "v"})
		},
		"ordinary document as cookie name": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": `{"userName":"a","x":1}` + "=1"})
		},
		"percent-encoded ordinary document as cookie value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "prefs=" + url.QueryEscape(`{"theme":"dark"}`)})
		},
		"percent-encoded ordinary document as header value": func() *http.Request {
			return beaconRequest(beaconType, "x=1", map[string]string{"X-Trace": url.QueryEscape(`{"traceId":"abc-123","spanId":"def"}`)})
		},
		"document three members deep as header name": func() *http.Request {
			inner := `{"payload":` + jsonString(`{"userName":"a","x":1}`) + `}`
			return beaconRequest(beaconType, "x=1", map[string]string{`{"outer":` + jsonString(inner) + `}`: "v"})
		},
		"ordinary json path segment": func() *http.Request {
			return decodeRequest("GET", "/api/"+url.PathEscape(`{"page":1}`), "", "", nil)
		},
		"quoted text with a colon is not a document": func() *http.Request {
			return beaconRequest(beaconType, `The "x" option: enabled`, nil)
		},
		"json document as file part content keeps passing": func() *http.Request {
			return multipartField("b9", `form-data; name="file"; filename="package.json"`, `{"name":"demo","scripts":{"build":"vite build && cp -r public dist"}}`)
		},
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, request(), ip)
		if blocked || slices.Contains(result.RuleIDs, 600200) {
			t.Errorf("%s: blocked=%v rules=%v; must pass", name, blocked, result.RuleIDs)
		}
	}
}

// TestJSONDocumentInspectionLimit: a request whose carried documents hold
// more members than the channel's bound records inspection
// json_document_limit and rejects in Block, while Observe records it and
// forwards the request.
func TestJSONDocumentInspectionLimit(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	body := func() string {
		out := "{"
		for i := 0; i < jsonDocumentMaxValues/2+1; i++ {
			if i > 0 {
				out += ","
			}
			out += `"a b` + strconv.Itoa(i) + `":"c d` + strconv.Itoa(i) + `"`
		}
		return "f=" + url.QueryEscape(out+"}")
	}()
	r := beaconRequest("application/x-www-form-urlencoded", body, nil)
	result, blocked, status := a.inspectManaged(runtime, options, r, ip)
	if !blocked || status != http.StatusForbidden || result.Inspection != jsonDocumentLimitInspection {
		t.Fatalf("block mode: blocked=%v status=%d inspection=%s; want the %s refusal", blocked, status, result.Inspection, jsonDocumentLimitInspection)
	}
	r = beaconRequest("application/x-www-form-urlencoded", body, nil)
	observeSet, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	observePack, _ := bundledDetectionPack(t)
	observeOptions := managedSignatureOptions{SetID: observeSet.ID, Mode: "observe", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	observe, observeOptions, e := compilePackRuntime(t, observeSet, observeOptions, observePack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := observe.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	result, blocked, _ = a.inspectManaged(observe, observeOptions, r, ip)
	if blocked || result.Inspection != jsonDocumentLimitInspection {
		t.Fatalf("observe mode: blocked=%v inspection=%s; want the recorded limit without blocking", blocked, result.Inspection)
	}
}

// jsonString renders s as a JSON string literal.
func jsonString(s string) string {
	out := &strings.Builder{}
	out.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
	return out.String()
}

// substitutionQuoted returns the code span the sentences carry.
func substitutionQuoted() string { return "`id`" }
