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
// with one attack document and one ordinary document per cell. The
// placements cover every text a request body and a multipart part carry:
// a form, plain-text, JSON or XML body's names and values, a multipart
// part's name, file name and content, and an XML body's element text and
// attribute values. A document nested inside an XML body's text spends one
// of the shared depth levels on the XML document itself, so those
// placements sweep one nesting level less; their mark run skips the
// characters an XML parser refuses, which a body carrying them refuses
// outright (rule 200002) on both trees.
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
// one more layer on the wire. xml marks the placements that read their
// document through an XML document's text values, which spends one of the
// shared depth levels on the XML document itself. standing names the rules
// beyond matrixStandingRefusals that refuse the placement's shape —
// quoted-string names and file names a document's quotes break (200002,
// 200003, 922130) and file names a decode reads the quotes of (920120) —
// on both trees, attack and ordinary documents alike.
type matrixPlacement struct {
	name     string
	parser   bool
	xml      bool
	standing []int
}

var matrixPlacements = []matrixPlacement{
	{"query value", true, false, nil},
	{"query name", true, false, nil},
	{"form value", true, false, nil},
	{"form name", true, false, nil},
	{"header value", false, false, nil},
	{"header name", false, false, nil},
	{"cookie value", false, false, nil},
	{"cookie name", false, false, nil},
	{"path segment", true, false, nil},
	{"multipart field content", false, false, nil},
	{"multipart field name", false, false, []int{200002, 200003, 922130}},
	{"multipart file name", false, false, []int{200002, 200003, 922130, 920120}},
	{"multipart file filename", false, false, []int{200002, 200003, 922130, 920120}},
	{"json string value", false, false, nil},
	{"json body key", false, false, nil},
	{"plain-text field value", true, false, nil},
	{"plain-text field name", true, false, nil},
	{"xml element text", false, true, nil},
	{"xml attribute value", false, true, nil},
	{"raw body", false, false, nil},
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

// matrixStanding returns every rule a document in one placement can be
// refused by without the channel having caused it.
func matrixStanding(placement matrixPlacement) []int {
	return append(slices.Clone(matrixStandingRefusals), placement.standing...)
}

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

// matrixMarks is the mark and white-space run the marks step wraps the
// carrier with, spelled with white space a strict JSON parser refuses. A
// placement that reads its document through an XML document's text values
// wraps with the marks and white space an XML parser accepts instead,
// because a body carrying the others is refused outright.
func matrixMarks(placement matrixPlacement) string {
	if placement.xml {
		return " \ufeff "
	}
	return " \ufeff\v\f "
}

// matrixWrap applies the carrier-level steps: the mark and white-space run
// around the carrier.
func matrixWrap(step int, document string, marks string) string {
	if step != 1 { // the marks step
		return document
	}
	return marks + document + " \ufeff"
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
	case "multipart field name":
		return multipartField("b9", `form-data; name="`+text+`"`, "x")
	case "multipart file name":
		return multipartField("b9", `form-data; name="`+text+`"; filename="a.txt"`, "x")
	case "multipart file filename":
		return multipartField("b9", `form-data; name="f"; filename="`+text+`"`, "x")
	case "xml element text":
		return beaconRequest("application/xml", "<r>"+text+"</r>", nil)
	case "xml attribute value":
		return beaconRequest("application/xml", `<r a='`+text+`'/>`, nil)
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
		standing := matrixStanding(placement)
		// A document read through an XML document's text values spends one
		// of the shared depth levels on the XML document itself.
		levels := jsonDocumentMaxDepth
		if placement.xml {
			levels--
		}
		for step, matrixStep := range matrixSteps {
			for depth := 1; depth <= levels; depth++ {
				for _, attack := range []bool{true, false} {
					member, value := "`id`", "x"
					if !attack {
						member, value = "userName", "a"
					}
					document := matrixWrap(step, matrixDocument(member, value, step, depth), matrixMarks(placement))
					request := matrixRequest(placement, matrixStep.layers, document)
					result, blocked := inspect(request)
					cell := placement.name + " / " + matrixStep.name + " / depth " + strconv.Itoa(depth)
					if attack {
						if !blocked {
							t.Errorf("%s, attack: blocked=%v rules=%v; want the code-span rule on the read document", cell, blocked, result.RuleIDs)
							continue
						}
						if slices.Contains(result.RuleIDs, 600200) {
							continue
						}
						// A spelling the placement's own shape refuses
						// without the channel — a quoted name or file name
						// a document's quotes break — pins that refusal
						// instead, so the shape losing it fails the cell.
						refused := true
						for _, rule := range result.RuleIDs {
							if !slices.Contains(standing, rule) {
								refused = false
							}
						}
						if !refused {
							t.Errorf("%s, attack: blocked=%v rules=%v; want the code-span rule on the read document or the placement's standing refusal", cell, blocked, result.RuleIDs)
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
						if !slices.Contains(standing, rule) {
							t.Errorf("%s, ordinary: blocked=%v rules=%v; rule %d is not a standing refusal of the shape", cell, blocked, result.RuleIDs, rule)
						}
					}
				}
			}
		}
	}
}
