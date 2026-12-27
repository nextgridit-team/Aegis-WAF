package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// homoglyphHostRule is the detection pack rule for a URL host written in
// Unicode enclosed or fullwidth alphanumerics.
const homoglyphHostRule = 600130

// homoglyphMixedHostAttacks are host values whose labels mix homoglyph
// letters (circled Latin, fullwidth Latin) with ordinary ASCII labels, and
// homoglyph labels with tab glue, without a URL scheme in front: the bare
// dotted shape a lookup command takes. A label may carry fullwidth digits
// behind its letters, and the fullwidth full stop separates labels like
// the ASCII dot, because IDNA mapping folds both; the first label may
// start with a digit, ASCII or fullwidth, when it carries the homoglyph
// letter inside it. IDNA mapping folds the
// homoglyph labels to ordinary ASCII, so the host resolves at the
// resolver. Hosts and labels are made up; nothing contacts any host.
var homoglyphMixedHostAttacks = []string{
	"ｍａｄｅｕｐｌａｂｅｌ123456789.webhook.site",
	"ｍａｄｅｕｐｌａｂｅｌ123456789.example.com",
	"Ⓜⓐⓓⓔⓤⓟⓛⓐⓑⓔⓛ.example.com",
	"Ⓜⓐⓓⓔⓤⓟⓛⓐⓑⓔⓛ.requestbin.net",
	"client.ｍａｄｅｕｐｌａｂｅｌ.pipedream.net",
	"callback1234567890ab.ｂｕｒｐｃｏｌｌａｂｏｒａｔｏｒ.net",
	"madeuplabel0123456789abcdef.webhook.ｓｉｔｅ",
	"madeuplabel0123456789abcdef.example.ｃｏｍ",
	"ｍａｄｅｕｐｌａｂｅｌ.sub.example.co.uk",
	"ｍａｄｅｕｐ\tｌａｂｅｌ.example.com",
	"ｍａｄｅｕｐｌａｂｅｌ\t.example.com",
	"ｍａｄｅｕｐｌａｂｅｌ.\texample.com",
	"exa\tmple.ｍａｄｅｕｐｌａｂｅｌ",
	"madeuplabel0123456789abcdef.webhook.siｔe",
	"abｃdef0123456789.example.com",
	"ｅｘａｍｐｌｅ.ｊｐ",
	"ｗｏｒｄ.ｗｏｒｄ.ｗｏｒｄ",
	"ｅｘａｍｐｌｅ．ｃｏｍ",
	"ｍａｄｅｕｐｌａｂｅｌ123456789．webhook.site",
	"ｃａｌｌｂａｃｋ１２３.example.com",
	"ｗｅｂ１.example.com",
	"ab１ｃdef.example.com",
	"123ａｂｃ.webhook.site",
	"1ａ.example.com",
	"1234567890123456ａｂｃ.webhook.site",
	"１２３ａｂｃ.example.com",
	"http://client.ｍａｄｅｕｐｌａｂｅｌ.example.com/x",
}

// homoglyphMixedHostOrdinaryText carries no host shape: circled and
// fullwidth prose with spaces, circled list markers, homoglyphs in the
// path or query of an ASCII-host URL, a dotted fullwidth word inside a
// URL path, query value, quoted filename (single or double quotes) or
// Windows path component, a fullwidth word separated from an ASCII
// domain by a space, dotted version numbers with a fullwidth letter
// inside a label, and an ordinary ASCII host.
var homoglyphMixedHostOrdinaryText = []string{
	"ⓥⓐ⓯ ⓐ ⓜⓘⓒ ⓓⓐⓨ ⓣⓞⓓⓐⓨ",
	"ＴＯＫＹＯ 駅 まで 歩いて ５分",
	"① check the box ② press start ③ wait",
	"http://example.com/tags/Ⓒⓤⓢⓤⓣⓞⓜ",
	"http://example.com/?style=Ⓐⓥ",
	"詳細は Ｗｅｂ example.com を参照してください",
	"ｖ1.2.3",
	"Ｘ1.2",
	"ｌａｂｅｌ.123",
	"sub.example.com",
	"madeuplabel0123456789abcdef.example.com",
	"https://example.com/images/ｌｏｇｏ.png",
	"https://example.com/photos/photo.ｎａｍｅ.jpg",
	"https://example.com/files/設定ﾌｧｲﾙ.ｌｏｇ.txt",
	"https://example.com/?file=ｌｏｇｏ.png",
	"https://example.com/downloads/ｌｏｇｏ．ｐｎｇ",
	"attachment; filename=\"ｌｏｇｏ.png\"",
	"attachment; filename='ｌｏｇｏ.png'",
	"C:\\Users\\madeup\\ｌｏｇｏ.png",
	"1.2.3ａ",
	"12ａ.2",
	"２.０.ｒc1",
}

// homoglyphMixedHostRequests returns one request per placement for the
// value: a query parameter, a form field, a JSON body field, an XML body
// element and attribute, the User-Agent header and an
// application-defined header.
func homoglyphMixedHostRequests(t testing.TB, value string) []struct {
	name string
	r    *http.Request
} {
	t.Helper()
	escaped := url.QueryEscape(value)
	document, e := json.Marshal(map[string]string{"host": value})
	if e != nil {
		t.Fatal(e)
	}
	attribute := strings.ReplaceAll(value, "\"", "&quot;")
	xmlDocument := "<?xml version=\"1.0\"?><report><host>" + value + "</host><meta ref=\"" + attribute + "\"/></report>"
	body := "host=" + escaped
	return []struct {
		name string
		r    *http.Request
	}{
		{"query", decodeRequest("GET", "/lookup?host="+escaped, "", "", nil)},
		{"form", decodeRequest("POST", "/lookup", "application/x-www-form-urlencoded", body, nil)},
		{"json", decodeRequest("POST", "/api/lookup", "application/json", string(document), nil)},
		{"xml element", decodeRequest("POST", "/api/report", "application/xml", xmlDocument, nil)},
		{"user agent", decodeRequest("GET", "/", "", "", map[string]string{"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) " + value})},
		{"header", decodeRequest("GET", "/api/status", "", "", map[string]string{"X-Host-Ref": value})},
	}
}

// TestHomoglyphMixedHostsRefused: a dotted host whose labels mix homoglyph
// letters with ordinary ASCII labels — a homoglyph label in front of ASCII
// labels, an ASCII label in front of a homoglyph label, a homoglyph label
// at the end, and a first label starting with a digit that carries the
// homoglyph letter inside it — with tab glue inside, fullwidth digits behind
// a label's letters and the fullwidth full stop between labels, is refused
// in every placement without a URL scheme in front, with the detection pack
// rule in the rule IDs, together with the all-homoglyph and
// scheme-prefixed shapes the rule already reads.
func TestHomoglyphMixedHostsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphMixedHostAttacks {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, homoglyphHostRule) {
				t.Errorf("%q, %s: rule weight left out: %v", value, request.name, result.ProseWaived)
			}
		}
	}
}

// TestHomoglyphMixedHostSingleQuotedAttributeRefused: a homoglyph-labelled
// host inside a single-quoted XML attribute value is refused through the
// XML processor's standalone view of the attribute, beside the double
// quoted attribute the request helper covers.
func TestHomoglyphMixedHostSingleQuotedAttributeRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	document := "<?xml version=\"1.0\"?><report><meta ref='ｅｘａｍｐｌｅ.webhook.site'/></report>"
	request := decodeRequest("POST", "/api/report", "application/xml", document, nil)
	result, blocked := inspectAdvisory(t, a, runtime, options, request)
	if !blocked || !slices.Contains(result.RuleIDs, homoglyphHostRule) {
		t.Errorf("blocked=%v rules=%v", blocked, result.RuleIDs)
	}
	if slices.Contains(result.ProseWaived, homoglyphHostRule) {
		t.Errorf("rule weight left out: %v", result.ProseWaived)
	}
}

// TestHomoglyphMixedHostOrdinaryTextPasses: circled and fullwidth prose,
// homoglyphs in the path or query of an ASCII-host URL, a dotted fullwidth
// word inside a URL path, query value, quoted filename of either quote
// kind or Windows path component, a fullwidth word separated from an
// ASCII domain by a space, dotted version numbers with a fullwidth
// letter inside a label, and ordinary ASCII hosts keep passing in every
// placement, without the detection pack rule.
func TestHomoglyphMixedHostOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range homoglyphMixedHostOrdinaryText {
		for _, request := range homoglyphMixedHostRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, homoglyphHostRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}
