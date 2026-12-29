package app

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The carried-document reader's generated matrix (nested_json_inspection.go):
// every normalisation step — leading and trailing mark and white-space
// skipping (a run that includes white space a strict JSON parser refuses),
// one and two percent-decode layers, and every nesting depth up to the
// bound — crossed with every placement a carried document can arrive in,
// with one attack document and one ordinary document per cell.
//
// The attack document's innermost member is a command substitution the
// detection pack's code-span rule (600200) scores as a whole value, so an
// attack cell passes only when the channel has read the document through
// that cell's step, placement and depth and added the member.
//
// The ordinary document's members are identifier-shaped, which the channel
// skips, so an ordinary cell pins that no step newly refuses ordinary
// documents: a cell either passes, or is refused by a standing rule the
// same shape already earns wherever the channel reads it — CRS 942550
// reads the nested-quotes spelling of a document nested inside a string
// member, 600201 reads a value still percent-encoded after one decoding,
// and 920420 reads an encoded body no parser reads, with 949110 the
// anomaly-score aggregate beside them. Those refusals are the same shapes'
// verdicts without this channel's reading; the matrix records them so a
// refusal the reader itself causes still fails the test.

// matrixPlacements is every placement the channel walks a carried document
// in. parser is true where a request parser percent-decodes the placement
// once before the channel reads it, so a channel-level decode layer needs
// one more layer on the wire.
type matrixPlacement struct {
	name   string
	parser bool
}

var matrixPlacements = []matrixPlacement{
	{"query value", true},
	{"query name", true},
	{"form value", true},
	{"form name", true},
	{"header value", false},
	{"header name", false},
	{"cookie value", false},
	{"cookie name", false},
	{"path segment", true},
	{"multipart field content", false},
	{"json string value", false},
	{"json body key", false},
	{"plain-text field value", true},
	{"plain-text field name", true},
	{"raw body", false},
}

// matrixSteps is every normalisation step: the plain spelling, the mark and
// white-space run, members written behind marks, and one and two percent
// layers. layers is how many decode layers the channel must follow for the
// step; memberMarks marks the document's members instead of its carrier.
var matrixSteps = []struct {
	name        string
	layers      int
	memberMarks bool
}{
	{"plain", 0, false},
	{"marks", 0, false},
	{"member marks", 0, true},
	{"one percent layer", 1, false},
	{"two percent layers", 2, false},
}

// matrixStandingRefusals are the rules a matrix ordinary document can be
// refused by without the channel having caused it.
var matrixStandingRefusals = []int{942550, 600201, 920420, 949110}

// matrixDocument returns the document for one cell — a substitution
// member or identifier-shaped members, its members marked for the
// member-marks step — nested one document per depth level.
func matrixDocument(member, value string, step int, depth int) string {
	mark := "\ufeff"
	if step == 2 { // the member-marks step
		member = mark + member
		value = " " + mark + value
	}
	inner := `{"` + member + `":"` + value + `"}`
	document := inner
	for d := 1; d < depth; d++ {
		document = `{"k` + strconv.Itoa(d) + `":"` + matrixEscape(document) + `"}`
	}
	return document
}

// matrixWrap applies the carrier-level steps: the mark and white-space run
// around the carrier, spelled with white space a strict JSON parser refuses.
func matrixWrap(step int, document string) string {
	if step != 1 { // the marks step
		return document
	}
	return " \ufeff\v\f " + document + " \ufeff"
}

// matrixEscape renders s as the text of a JSON string member.
func matrixEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return r.Replace(s)
}

// matrixJSONString renders s as a complete JSON string literal, control
// characters included, so any payload is a deliverable body member.
func matrixJSONString(s string) string {
	encoded, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

// matrixEncode percent-encodes text once per layer, the reading a consumer
// that decodes the text that many times receives.
func matrixEncode(text string, layers int) string {
	for i := 0; i < layers; i++ {
		text = url.QueryEscape(text)
	}
	return text
}

// matrixRequest carries one document through one placement: the wire
// spelling adds one layer where a request parser decodes the placement
// once before the channel reads it.
func matrixRequest(placement matrixPlacement, layers int, document string) *http.Request {
	wire := layers
	if placement.parser {
		wire++
	}
	text := matrixEncode(document, wire)
	switch placement.name {
	case "query value":
		return decodeRequest("GET", "/collect?f="+text, "", "", nil)
	case "query name":
		return decodeRequest("GET", "/collect?"+text+"=1", "", "", nil)
	case "form value":
		return beaconRequest("application/x-www-form-urlencoded", "f="+text, nil)
	case "form name":
		return beaconRequest("application/x-www-form-urlencoded", text+"=1", nil)
	case "header value":
		return beaconRequest(beaconType, "x=1", map[string]string{"X-Context": text})
	case "header name":
		return beaconRequest(beaconType, "x=1", map[string]string{text: "v"})
	case "cookie value":
		return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": "s=" + text})
	case "cookie name":
		return beaconRequest(beaconType, "x=1", map[string]string{"Cookie": text + "=1"})
	case "path segment":
		return decodeRequest("GET", "/files/"+url.PathEscape(matrixEncode(document, layers)), "", "", nil)
	case "multipart field content":
		return multipartField("b9", `form-data; name="f"`, text)
	case "json string value":
		return beaconRequest("application/json", `{"a":`+matrixJSONString(text)+`}`, nil)
	case "json body key":
		return beaconRequest("application/json", `{`+matrixJSONString(text)+`:1}`, nil)
	case "plain-text field value":
		return beaconRequest("text/plain", "f="+text+"\n", nil)
	case "plain-text field name":
		return beaconRequest("text/plain", text+"=1\n", nil)
	case "raw body":
		return beaconRequest("application/octet-stream", text, nil)
	}
	panic("unknown placement " + placement.name)
}

func TestCarriedDocumentReaderMatrix(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	// inspect runs one request through the engine and returns the body to
	// the pool the inspection reserved for it, the way a forwarded request
	// releases it when its body is consumed.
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
	for _, placement := range matrixPlacements {
		for step, matrixStep := range matrixSteps {
			for depth := 1; depth <= jsonDocumentMaxDepth; depth++ {
				for _, attack := range []bool{true, false} {
					member, value := "`id`", "x"
					if !attack {
						member, value = "userName", "a"
					}
					document := matrixWrap(step, matrixDocument(member, value, step, depth))
					request := matrixRequest(placement, matrixStep.layers, document)
					result, blocked := inspect(request)
					cell := placement.name + " / " + matrixStep.name + " / depth " + strconv.Itoa(depth)
					if attack {
						if !blocked || !slices.Contains(result.RuleIDs, 600200) {
							t.Errorf("%s, attack: blocked=%v rules=%v; want the code-span rule on the read document", cell, blocked, result.RuleIDs)
						}
						continue
					}
					if !blocked {
						continue
					}
					if slices.Contains(result.RuleIDs, 600200) || result.Inspection != "complete" {
						t.Errorf("%s, ordinary: blocked=%v rules=%v inspection=%s; want no refusal the reader causes", cell, blocked, result.RuleIDs, result.Inspection)
						continue
					}
					for _, rule := range result.RuleIDs {
						if !slices.Contains(matrixStandingRefusals, rule) {
							t.Errorf("%s, ordinary: blocked=%v rules=%v; rule %d is not a standing refusal of the shape", cell, blocked, result.RuleIDs, rule)
						}
					}
				}
			}
		}
	}
}
