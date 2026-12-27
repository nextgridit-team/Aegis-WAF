package app

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const beaconType = "text/plain;charset=UTF-8"

// beaconRequest builds one POST to the collect endpoint for the default site.
func beaconRequest(contentType, body string, headers map[string]string) *http.Request {
	r := decodeRequest("POST", "/collect", contentType, body, headers)
	r.Host = "example.com"
	return r
}

// inspectBeacon runs one POST through the pipeline with the default policy.
func inspectBeacon(t testing.TB, change func(*managedSignatureOptions), contentType, body string, headers map[string]string) (managedSignatureResult, bool) {
	t.Helper()
	a, runtime, options := decodeRuntime(t, "block", change)
	return inspectBeaconWith(a, runtime, options, beaconRequest(contentType, body, headers))
}

// inspectBeaconWith runs one POST through a runtime the caller compiled.
func inspectBeaconWith(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, r *http.Request) (managedSignatureResult, bool) {
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

func TestBrowserBodiesPass(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, test := range map[string]struct{ contentType, body string }{
		"csp report":     {"application/csp-report", `{"csp-report":{"document-uri":"https://example.com/","blocked-uri":"inline","original-policy":"default-src 'self'"}}`},
		"json object":    {beaconType, `{"event":"page_view","path":"/pricing"}`},
		"json array":     {"text/plain", ` [{"event":"a"},{"event":"b"}]`},
		"json lines":     {beaconType, "{\"a\":1}\n{\"a\":2}"},
		"query string":   {beaconType, "v=2&en=page_view&dl=https%3A%2F%2Fexample.com%2F"},
		"one per line":   {beaconType, "en=page_view&n=1\r\nen=scroll&n=2"},
		"text":           {beaconType, "Widget loaded in 412 ms"},
		"empty":          {beaconType, ""},
		"percent, no =":  {beaconType, "progress 90% done"},
		"upper case":     {"Text/Plain", "ready"},
		"spaced charset": {"text/plain ; charset=utf-8", "ready"},
	} {
		if result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(test.contentType, test.body, nil)); blocked {
			t.Errorf("%s: must pass: %v %s", name, result.RuleIDs, result.Inspection)
		}
	}
}

// TestPlainTextRefusesOtherFormats: a body that is not plain text is refused
// with its own reason, even when it holds nothing the detectors know.
func TestPlainTextRefusesOtherFormats(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, body := range map[string]string{
		"xml":              "<r>1</r>",
		"xml after space":  "\r\n <r>1</r>",
		"broken json":      `{"a":1,}`,
		"json then text":   `{"a":1} x`,
		"json then broken": "{\"a\":1}\n{\"a\":2,}",
		"json string":      `"a"`,
		"multipart":        "--b\r\n\r\n1\r\n--b--",
		"json escape":      `x \u0031`,
		"hex escape":       `x \x31`,
		"character ref":    "x &#49;",
		"byte order mark":  "\ufeffx",
		"control":          "x\x00y",
		"not utf-8":        "x\xff",
		"json, byte order": "\ufeff{\"a\":1}",
	} {
		result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(beaconType, body, nil))
		if !blocked || !slices.Contains(result.RuleIDs, plainRefusedRule) || result.RequestBodyError == "" {
			t.Errorf("%s: blocked=%v %v %q", name, blocked, result.RuleIDs, result.RequestBodyError)
		}
	}
	for name, body := range map[string]string{"too many fields": strings.Repeat("a=1&", 1001)} {
		if result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(beaconType, body, nil)); !blocked || !slices.Contains(result.RuleIDs, 200002) {
			t.Errorf("%s: blocked=%v %v", name, blocked, result.RuleIDs)
		}
	}
	for _, contentType := range []string{"text/plain; boundary=b", "text/plain; charset=utf-8; x=y", "text/plainer", "x-text/plain"} {
		if result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(contentType, "ready", nil)); !blocked || !slices.Contains(result.RuleIDs, 920420) {
			t.Errorf("%s: blocked=%v %v", contentType, blocked, result.RuleIDs)
		}
	}
}

// TestPlainTextWithoutBody: the media type alone is no reason to refuse.
func TestPlainTextWithoutBody(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	r := decodeRequest("GET", "/status", "text/plain", "", nil)
	r.Body = http.NoBody
	if result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
		t.Fatalf("refused: %v", result.RuleIDs)
	}
}

// TestPlainTextInspected: each view of the body reaches the detectors.
func TestPlainTextInspected(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, test := range map[string]struct {
		contentType, body string
		from              int
	}{
		"json value":       {beaconType, `{"q":"7\u0027 OR \u00271\u0027=\u00271"}`, 942000},
		"form value":       {beaconType, "v=2&q=7%27%20OR%20%271%27%3D%271", 942000},
		"value over lines": {beaconType, "v=2&q=7' OR\n'1'='1", 942000},
		"field per line":   {beaconType, "v=2\r\nq=7' OR '1'='1\r\nw=3", 942000},
		"field name":       {beaconType, "v=2&%3Csvg%20onload%3Dalert(1)%3E=1", 941000},
		"text":             {beaconType, "failed <svg onload=alert(1)>", 941000},
		"text without =":   {beaconType, "failed <script>alert(1)</script>", 941000},
		"csp report":       {"application/csp-report", `{"csp-report":{"blocked-uri":"\u003csvg onload=alert(1)\u003e"}}`, 941000},
	} {
		result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(test.contentType, test.body, nil))
		if !blocked || !hasRuleIn(result.RuleIDs, test.from, test.from+1000) || slices.Contains(result.RuleIDs, 920420) {
			t.Errorf("%s: blocked=%v %v", name, blocked, result.RuleIDs)
		}
	}
}

func TestPlainTextCrossSite(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	const body = `{"email":"a@example.net"}`
	for name, test := range map[string]struct {
		site, origin string
		blocked      bool
	}{
		"same origin":                 {"same-origin", "https://example.com", false},
		"same site":                   {"same-site", "https://www.example.com", false},
		"typed address":               {"none", "", false},
		"cross-site":                  {"cross-site", "https://example.com", true},
		"unknown value":               {"other", "", true},
		"no metadata, own origin":     {"", "https://EXAMPLE.com:8443", false},
		"no metadata, other origin":   {"", "https://example.org", true},
		"no metadata, null origin":    {"", "null", true},
		"no metadata, broken origin":  {"", "://", true},
		"no metadata, prefix of host": {"", "https://example.com.example.org", true},
		"neither":                     {"", "", false},
	} {
		headers := map[string]string{}
		if test.site != "" {
			headers["Sec-Fetch-Site"] = test.site
		}
		if test.origin != "" {
			headers["Origin"] = test.origin
		}
		if result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(beaconType, body, headers)); blocked != test.blocked {
			t.Errorf("%s: blocked=%v %v", name, blocked, result.RuleIDs)
		}
	}
}

// TestBrowserBodiesOptions: the setting restores the refusal, and a media-type
// list set by the operator is final.
func TestBrowserBodiesOptions(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*managedSignatureOptions){
		"off":           func(o *managedSignatureOptions) { o.TextMediaTypes = "off" },
		"operator list": func(o *managedSignatureOptions) { o.AllowedContentTypes = []string{"application/x-ndjson"} },
	} {
		a, runtime, options := decodeRuntime(t, "block", change)
		for _, contentType := range []string{beaconType, "application/csp-report"} {
			if result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(contentType, `{"a":1}`, nil)); !blocked || !slices.Contains(result.RuleIDs, 920420) {
				t.Errorf("%s, %s: blocked=%v %v", name, contentType, blocked, result.RuleIDs)
			}
		}
	}
	// A listed type is forwarded without decoding, as before this change.
	listed := func(o *managedSignatureOptions) { o.AllowedContentTypes = []string{"text/plain"} }
	if result, blocked := inspectBeacon(t, listed, beaconType, "<r>1</r>", nil); blocked {
		t.Errorf("operator allows text/plain: %v", result.RuleIDs)
	}
}

// TestPlainRefusedByDefault: without the look at the body, the processor the
// rule selects refuses it. The shared engine is DetectionOnly (issue #236),
// so the denial is not an interruption here — the body-phase rule match is
// what the request path reads to refuse.
func TestPlainRefusedByDefault(t *testing.T) {
	t.Parallel()
	_, runtime, _ := decodeRuntime(t, "block", nil)
	tx := runtime.WAF.NewTransaction()
	defer tx.Close()
	tx.AddRequestHeader("Content-Type", "text/plain")
	tx.AddRequestHeader("Host", "example.com")
	tx.ProcessURI("/collect", "POST", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, _, e := tx.WriteRequestBody([]byte("ready")); e != nil {
		t.Fatal(e)
	}
	if _, e := tx.ProcessRequestBody(); e != nil {
		t.Fatal(e)
	}
	if id := matchedEngineDeny(tx); id != plainRefusedRule {
		t.Fatalf("not refused: rule %d", id)
	}
}

func TestPlainTextFields(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]plainTextField{
		"no fields & none": nil,
		"a=1&b&c=%27+x":    {{"a", "1"}, {"c", "' x"}},
		"a=1\r\nb=2=3":     {{"a", "1\r\nb=2=3"}, {"a", "1"}, {"b", "2=3"}},
	} {
		if got, e := plainTextFields(text, 10); e != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q %v", text, got, e)
		}
	}
}

func FuzzPlainTextFields(f *testing.F) {
	for _, seed := range []string{"a=1&b=2", "a=%27\r\nb=1", "=", "&&=&", "a=%zz", "Score = 94%; pass mark 80%.", "72% (n=84)", "a=%4&b=%", "%"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		fields, e := plainTextFields(text, 50)
		if e != nil {
			return
		}
		if len(fields) > 100 {
			t.Fatalf("%d fields", len(fields))
		}
		for _, field := range fields {
			if len(field.name)+len(field.value) >= len(text) {
				t.Fatalf("field longer than the text: %q", field)
			}
		}
	})
}

// BenchmarkPlainText compares a beacon with the same data under the media type
// the baseline already accepts.
func BenchmarkPlainText(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	batch := "[" + strings.Repeat(`{"event":"click","target":"basket","n":1},`, 100) + `{"event":"end"}]`
	form := strings.Repeat("event=click&target=basket&", 50) + "n=1"
	for _, test := range []struct{ name, contentType, body string }{
		{"json/beacon", beaconType, batch}, {"json/declared", "application/json", batch},
		{"form/beacon", beaconType, form}, {"form/declared", "application/x-www-form-urlencoded", form},
	} {
		b.Run(fmt.Sprintf("%s/%dB", test.name, len(test.body)), func(b *testing.B) {
			for b.Loop() {
				r := decodeRequest("POST", "/collect", test.contentType, test.body, nil)
				if result, blocked, _ := a.inspectManaged(runtime, options, r, ip); blocked {
					b.Fatal(result.RuleIDs)
				}
				_ = r.Body.Close()
			}
		})
	}
	b.Run("other request", func(b *testing.B) {
		tx := runtime.WAF.NewTransaction()
		defer tx.Close()
		r := decodeRequest("POST", "/collect", "application/json", batch, nil)
		for b.Loop() {
			selectPlainTextProcessor(tx, r, []byte(batch), len(batch))
		}
	})
}
