package app

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// homoglyphHostRule is the detection pack rule for a URL host written in
// Unicode enclosed or fullwidth alphanumerics.
const homoglyphHostRule = 600130

// homoglyphMixedHostAttacks are host values whose labels mix homoglyph
// letters (circled Latin, fullwidth Latin) with ordinary ASCII labels, and
// homoglyph labels with tab glue, without a URL scheme in front: the bare
// dotted shape a lookup command takes. IDNA mapping folds the homoglyph
// labels to ordinary ASCII, so the host resolves at the resolver. Hosts and
// labels are made up; nothing contacts any host.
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
	"http://client.ｍａｄｅｕｐｌａｂｅｌ.example.com/x",
}

// homoglyphMixedHostOrdinaryText carries no host shape: circled and
// fullwidth prose with spaces, circled list markers, homoglyphs in the path
// or query of an ASCII-host URL, a fullwidth word separated from an ASCII
// domain by a space, and an ordinary ASCII host.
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
}

// homoglyphMixedHostRequests returns one request per placement for the
// value: a query parameter, a form field, a JSON body field, an XML body
// element and attribute, the User-Agent header and an application-defined
// header.
func homoglyphMixedHostRequests(t testing.TB, value string) []struct {
	name string
	r    *http.Request
} {
	t.Helper()
	escaped := url.QueryEscape(value)
	xmlDocument := "<?xml version=\"1.0\"?><report><host>" + value + "</host><meta ref=\"" + value + "\"/></report>"
	body := "host=" + escaped
	return []struct {
		name string
		r    *http.Request
	}{
		{"query", decodeRequest("GET", "/lookup?host="+escaped, "", "", nil)},
		{"form", decodeRequest("POST", "/lookup", "application/x-www-form-urlencoded", body, nil)},
		{"xml element", decodeRequest("POST", "/api/report", "application/xml", xmlDocument, nil)},
		{"user agent", decodeRequest("GET", "/", "", "", map[string]string{"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) " + value})},
		{"header", decodeRequest("GET", "/api/status", "", "", map[string]string{"X-Host-Ref": value})},
	}
}

// TestHomoglyphMixedHostsRefused: a dotted host whose labels mix homoglyph
// letters with ordinary ASCII labels — a homoglyph label in front of ASCII
// labels, an ASCII label in front of a homoglyph label, and a homoglyph label
// at the end — with tab glue inside, is refused in every placement without a
// URL scheme in front, with the detection pack rule in the rule IDs, together
// with the all-homologph and scheme-prefixed shapes the rule already reads.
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

// TestHomoglyphMixedHostOrdinaryTextPasses: circled and fullwidth prose,
// homoglyphs in the path or query of an ASCII-host URL, a fullwidth word
// separated from an ASCII domain by a space, and ordinary ASCII hosts keep
// passing in every placement, without the detection pack rule.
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
