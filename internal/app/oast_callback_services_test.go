package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// oastServiceCallbackRule is the detection pack rule for a callback host
// label under the further public interaction services.
const oastServiceCallbackRule = 600181

// oastServiceCallbackAttacks are callback-host values under the three further
// public interaction services, in the spellings the rule reads: a plain label
// of sixteen or more letters and digits, a hyphenated label, a label split
// across dots, tab glue between label characters, tab glue in place of the
// dot and between the letters of the service domain, mixed case, a trailing
// root dot, an ordinary subdomain in front of the label, and the fullwidth
// full stop between labels and inside the service domain. Labels are made
// up; nothing contacts any host.
var oastServiceCallbackAttacks = []string{
	"madeuplabel0123456789abcdef.webhook.site",
	"madeuplabel0123456789abcdef.requestbin.net",
	"madeuplabel0123456789abcdef.pipedream.net",
	"made-up-label-0123456789abcdef.webhook.site",
	"madeup.label0123456789abcde.webhook.site",
	"madeuplabel0123456\t789abcdef.webhook.site",
	"madeuplabel0123456789abcdef\twebhook.site",
	"madeuplabel0123456789abcdef.w\tebhook.site",
	"madeuplabel0123456789abcdef.requestbin\t.net",
	"madeuplabel0123456789abcdef.pipedream.\tnet",
	"MADEUPLABEL0123456789ABCDEF.WEBHOOK.SITE",
	"madeuplabel0123456789abcdef.requestbin.net.",
	"client.madeuplabel0123456789abcdef.pipedream.net",
	"madeuplabel0123456789abcdef．webhook.site",
	"callback1234567890ab.webhook．site",
	"madeuplabel0123456789abcdef.requestbin．net",
}

// oastServiceCallbackOrdinaryText carries no callback host: prose naming the
// services (webhook is an ordinary English word), a short label under the
// domain, a long label under any other domain, the service domain as an
// inner label of another host, and the same with a fullwidth full stop
// inside.
var oastServiceCallbackOrdinaryText = []string{
	"register the endpoint at webhook site today",
	"integration services such as webhook.site and requestbin.net",
	"pipedream.net workflows and webhook.site captures",
	"abc.webhook.site",
	"short.requestbin.net",
	"madeuplabel0123456789abcdef.example.com",
	"madeuplabel0123456789abcdef.webhook.example.com",
	"madeuplabel0123456789abcdef.requestbin.example.org",
	"madeuplabel0123456789abcdef.pipedream.example.net",
	"https://example.com/webhook.site/docs",
	"madeuplabel0123456789abcdef.webhook.site．evil.com",
	"madeuplabel0123456789abcdef.webhook．site.evil.com",
}

// oastServiceCallbackRequests returns one request per placement for the
// value: a query parameter, a form field, a JSON body field, a multipart part
// (plain and percent-encoded), an XML body element and attribute, the
// User-Agent header and an application-defined header.
func oastServiceCallbackRequests(t testing.TB, value string) []struct {
	name string
	r    *http.Request
} {
	t.Helper()
	escaped := url.QueryEscape(value)
	document, e := json.Marshal(map[string]string{"user": value, "pass": "x"})
	if e != nil {
		t.Fatal(e)
	}
	xmlDocument := "<?xml version=\"1.0\"?><report><host>" + value + "</host><meta ref=\"" + value + "\"/></report>"
	body := "user=" + escaped + "&pass=x"
	return []struct {
		name string
		r    *http.Request
	}{
		{"query", decodeRequest("GET", "/login?user="+escaped+"&pass=x", "", "", nil)},
		{"form", decodeRequest("POST", "/login", "application/x-www-form-urlencoded", body, nil)},
		{"json", decodeRequest("POST", "/api/login", "application/json", string(document), nil)},
		{"multipart", multipartField("b7", `form-data; name="user"`, value)},
		{"multipart encoded", multipartField("b7", `form-data; name="user"`, escaped)},
		{"xml element", decodeRequest("POST", "/api/report", "application/xml", xmlDocument, nil)},
		{"user agent", decodeRequest("GET", "/", "", "", map[string]string{"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) " + value})},
		{"header", decodeRequest("GET", "/api/status", "", "", map[string]string{"X-Callback-Ref": "https://" + value + "/hit"})},
	}
}

// TestOastServiceCallbackHostsRefused: a label of sixteen or more letters and
// digits under the further public interaction services is refused in every
// placement, with the detection pack rule in the rule IDs, with prose
// confirmation on (the default) and off.
func TestOastServiceCallbackHostsRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range oastServiceCallbackAttacks {
		for _, request := range oastServiceCallbackRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if !blocked || !slices.Contains(result.RuleIDs, oastServiceCallbackRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v waived=%v", value, request.name, blocked, result.RuleIDs, result.ProseWaived)
			}
			if slices.Contains(result.ProseWaived, oastServiceCallbackRule) {
				t.Errorf("%q, %s: rule weight left out: %v", value, request.name, result.ProseWaived)
			}
		}
	}
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	offOptions := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, ProseConfirmation: "off"}
	off, offOptions, e := compilePackRuntime(t, set, offOptions, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := off.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	for _, value := range oastServiceCallbackAttacks {
		request := decodeRequest("POST", "/login", "application/x-www-form-urlencoded", "user="+url.QueryEscape(value)+"&pass=x", nil)
		if _, blocked := inspectAdvisory(t, a, off, offOptions, request); !blocked {
			t.Errorf("%q, prose off: passed", value)
		}
	}
}

// TestOastServiceCallbackOrdinaryTextPasses: prose naming the services, a
// short label under the domain, a long label under any other domain and the
// service domain as an inner label keep passing in every placement, without
// the detection pack rule.
func TestOastServiceCallbackOrdinaryTextPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range oastServiceCallbackOrdinaryText {
		for _, request := range oastServiceCallbackRequests(t, value) {
			result, blocked := inspectAdvisory(t, a, runtime, options, request.r)
			if blocked || slices.Contains(result.RuleIDs, oastServiceCallbackRule) {
				t.Errorf("%q, %s: blocked=%v rules=%v", value, request.name, blocked, result.RuleIDs)
			}
		}
	}
}
