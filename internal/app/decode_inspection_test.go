package app

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestDecodeBase64Text(t *testing.T) {
	for _, test := range []struct {
		name, raw, want string
		ok              bool
	}{
		{name: "padded standard", raw: b64("<b onclick=x()>"), want: "<b onclick=x()>", ok: true},
		{name: "unpadded standard", raw: strings.TrimRight(b64("a' or 'b'='b"), "="), want: "a' or 'b'='b", ok: true},
		{name: "url-safe", raw: base64.RawURLEncoding.EncodeToString([]byte("?>>>~~~ ok")), want: "?>>>~~~ ok", ok: true},
		{name: "plus read as space", raw: strings.ReplaceAll(b64("<a>?>>~>"), "+", " "), want: "<a>?>>~>", ok: b64("<a>?>>~>") != ""},
		{name: "NUL inside text", raw: b64("<scr\x00ipt>x</script>"), want: "<scr\x00ipt>x</script>", ok: true},
		{name: "control bytes only", raw: base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})},
		{name: "binary digest", raw: "9AiDTeCQ/vy+ZdEyAOOHzk6OHMSuRyNOr9Wf2NxbAig="},
		{name: "short", raw: b64("ok")},
		{name: "plain word", raw: "administrator"},
		{name: "jwt", raw: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln"},
		{name: "mixed alphabets", raw: "abc+def_ghi-jkl/"},
		{name: "too much padding", raw: "YWJjZGVmZ2hpams==="},
		{name: "prose", raw: "hello there world"},
	} {
		got, ok := decodeBase64Text(test.raw)
		if ok != test.ok || (ok && got != test.want) {
			t.Errorf("%s: decodeBase64Text(%q) = %q, %v; want %q, %v", test.name, test.raw, got, ok, test.want, test.ok)
		}
	}
}

func TestUnwrapEncoded(t *testing.T) {
	value, chain, over := unwrapEncoded(b64(b64("<svg onload=x>")))
	if over || value != "<svg onload=x>" || !slices.Equal(chain, []string{"base64", "base64"}) {
		t.Fatalf("double layer: %q %v %v", value, chain, over)
	}
	value, chain, over = unwrapEncoded(b64(url.QueryEscape("<svg onload=x>")))
	if over || value != "<svg+onload=x>" && value != "<svg onload=x>" || !slices.Equal(chain, []string{"base64", "url"}) {
		t.Fatalf("url layer: %q %v %v", value, chain, over)
	}
	if _, _, over = unwrapEncoded(b64(b64(b64("<svg onload=x>")))); !over {
		t.Fatal("a third printable layer must report the depth bound")
	}
	if _, chain, _ = unwrapEncoded("plain-value-123"); len(chain) != 0 {
		t.Fatal("plain value treated as encoded")
	}
}

func decodeRuntime(t testing.TB, mode string, mutate func(*managedSignatureOptions)) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: mode, BodyLimit: 1 << 20}
	if mutate != nil {
		mutate(&options)
	}
	runtime, validated, e := testRuntimeFor(set, options, nil)
	if e != nil {
		t.Fatal(e)
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, validated
}

func decodeRequest(method, target, contentType, body string, headers map[string]string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://app.test"+target, strings.NewReader(body))
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	return r
}

func TestDecodeInspectionBlocksEncodedAttacks(t *testing.T) {
	a, runtime, options := decodeRuntime(t, "block", nil)
	if options.DecodeInspection != "on" || runtime.DecodeWAF == nil {
		t.Fatal("decode inspection must default to on")
	}
	xss := b64(`<img src=x onerror=alert(document.domain)>`)
	sqli := b64(`1' UNION SELECT login, secret FROM staff-- -`)
	for _, test := range []struct {
		name, method, target, contentType, body, field string
		headers                                        map[string]string
	}{
		{name: "query", method: "GET", target: "/s?q=" + url.QueryEscape(xss), field: "ARGS:q"},
		{name: "query plus as space", method: "GET", target: "/s?q=" + xss, field: "ARGS:q"},
		{name: "NUL-split tag", method: "GET", target: "/s?q=" + url.QueryEscape(b64("<scr\x00ipt>alert(document.cookie)</script>")), field: "ARGS:q"},
		{name: "form", method: "POST", target: "/f", contentType: "application/x-www-form-urlencoded", body: "t=" + url.QueryEscape(sqli), field: "ARGS:t"},
		{name: "json", method: "POST", target: "/api", contentType: "application/json", body: `{"a":{"b":["` + sqli + `"]}}`, field: "ARGS:json.a.b.0"},
		{name: "header", method: "GET", target: "/", headers: map[string]string{"X-Context": xss}, field: "REQUEST_HEADERS:x-context"},
		{name: "cookie", method: "GET", target: "/", headers: map[string]string{"Cookie": "tpl=" + b64("../../../../etc/passwd")}, field: "REQUEST_COOKIES:tpl"},
		{name: "path segment", method: "GET", target: "/files/" + base64.RawURLEncoding.EncodeToString([]byte(`"><script>alert(1)</script>`)), field: "REQUEST_FILENAME:segment 2"},
		{name: "json string body", method: "POST", target: "/raw", contentType: "application/json", body: `"` + xss + `"`, field: "ARGS:json.0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := decodeRequest(test.method, test.target, test.contentType, test.body, test.headers)
			result, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if !blocked || status != http.StatusForbidden {
				t.Fatalf("encoded attack passed: blocked=%v status=%d result=%+v", blocked, status, result)
			}
			if len(result.Decoded) == 0 || result.Decoded[0].Field != test.field || result.Decoded[0].Chain[0] != "base64" || len(result.Decoded[0].RuleIDs) == 0 {
				t.Fatalf("decoded evidence missing or misattributed: %+v", result.Decoded)
			}
			if !slices.Contains(result.RuleIDs, result.Decoded[0].RuleIDs[0]) {
				t.Fatalf("decoded rule ids not reported with the signature result: %+v", result)
			}
			if len(a.managedSlots) != 0 {
				t.Fatal("inspection reservation leaked")
			}
		})
	}
}

func TestDecodeInspectionPassesBenignEncodedValues(t *testing.T) {
	a, runtime, options := decodeRuntime(t, "block", nil)
	for _, test := range []struct {
		name, method, target, contentType, body string
		headers                                 map[string]string
	}{
		{name: "pagination cursor", method: "GET", target: "/orders?cursor=" + url.QueryEscape(b64(`{"after":"2026-01-02T03:04:05Z","id":17}`))},
		{name: "binary signature", method: "GET", target: "/i?sig=" + url.QueryEscape("9AiDTeCQ/vy+ZdEyAOOHzk6OHMSuRyNOr9Wf2NxbAig=")},
		{name: "relay ids", method: "POST", target: "/batch", contentType: "application/json", body: `{"ids":["` + b64("Order:1") + `","` + b64("Order:2") + `"]}`},
		{name: "text", method: "POST", target: "/m", contentType: "application/x-www-form-urlencoded", body: "m=" + url.QueryEscape(b64("Lunch moved to 1pm; bring the slides (v2) & notes."))},
		{name: "basic credentials are not decoded", method: "GET", target: "/me", headers: map[string]string{"Authorization": "Basic " + b64(`dana:<script>alert(1)</script>`)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := decodeRequest(test.method, test.target, test.contentType, test.body, test.headers)
			result, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
			if blocked || len(result.Decoded) > 0 {
				t.Fatalf("benign encoded value blocked: status=%d result=%+v", status, result)
			}
			if test.body != "" {
				forwarded, _ := io.ReadAll(r.Body)
				if string(forwarded) != test.body {
					t.Fatal("forwarded body changed")
				}
			}
		})
	}
}

func TestDecodeInspectionBoundsFailClosed(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	deep := b64(b64(b64("<svg onload=alert(1)>")))
	r := decodeRequest("GET", "/s?q="+url.QueryEscape(deep), "", "", nil)
	result, blocked, status := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked || status != http.StatusForbidden || result.Inspection != "decode_limit" {
		t.Fatalf("over-depth value not failed closed: %v %d %+v", blocked, status, result)
	}
	long := b64(strings.Repeat("plain readable text ", 4000))
	r = decodeRequest("POST", "/f", "application/x-www-form-urlencoded", "doc="+url.QueryEscape(long), nil)
	result, blocked, _ = a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if !blocked || result.Inspection != "decode_limit" {
		t.Fatalf("over-long encoded text not failed closed: %v %+v", blocked, result)
	}
	image := base64.StdEncoding.EncodeToString(append([]byte{0x89, 'P', 'N', 'G', 0, 1, 2, 0xff}, make([]byte, 80<<10)...))
	r = decodeRequest("POST", "/f", "application/x-www-form-urlencoded", "img="+url.QueryEscape(image), nil)
	if result, blocked, _ = a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4")); blocked {
		t.Fatalf("over-long encoded binary must be skipped, not blocked: %+v", result)
	}
	observer, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	r = decodeRequest("GET", "/s?q="+url.QueryEscape(deep), "", "", nil)
	if result, blocked, _ = observer.inspectManaged(observeRuntime, observeOptions, r, netip.MustParseAddr("203.0.113.4")); blocked || result.Inspection != "decode_limit" {
		t.Fatalf("observe must record, not block, a decode limit: %v %+v", blocked, result)
	}
}

func TestDecodeInspectionSettingsAndExceptions(t *testing.T) {
	attack := "/s?q=" + url.QueryEscape(b64(`<img src=x onerror=alert(1)>`))
	off, offRuntime, offOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.DecodeInspection = "off" })
	if offRuntime.DecodeWAF != nil {
		t.Fatal("decode engine compiled while off")
	}
	if result, blocked, _ := off.inspectManaged(offRuntime, offOptions, decodeRequest("GET", attack, "", "", nil), netip.MustParseAddr("203.0.113.4")); blocked || len(result.Decoded) > 0 {
		t.Fatalf("decode inspection ran while off: %+v", result)
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", DecodeInspection: "maybe"}); e == nil {
		t.Fatal("invalid decode inspection value accepted")
	}
	observer, observeRuntime, observeOptions := decodeRuntime(t, "observe", nil)
	result, blocked, _ := observer.inspectManaged(observeRuntime, observeOptions, decodeRequest("GET", attack, "", "", nil), netip.MustParseAddr("203.0.113.4"))
	if blocked || len(result.Decoded) == 0 {
		t.Fatalf("observe must record decoded matches without blocking: %v %+v", blocked, result)
	}
	// A scoped exception for the parameter covers its decoded form too.
	ids := []int{}
	for _, field := range result.Decoded {
		ids = append(ids, field.RuleIDs...)
	}
	scoped, scopedRuntime, scopedOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) {
		o.ScopedExclusions = []signatureException{{RuleIDs: ids, PathPrefix: "/s", Parameters: []string{"q"}}}
	})
	if result, blocked, _ = scoped.inspectManaged(scopedRuntime, scopedOptions, decodeRequest("GET", attack, "", "", nil), netip.MustParseAddr("203.0.113.4")); blocked {
		t.Fatalf("scoped parameter exception ignored by the decode layer: %+v", result)
	}
	if result, blocked, _ = scoped.inspectManaged(scopedRuntime, scopedOptions, decodeRequest("GET", strings.Replace(attack, "?q=", "?r=", 1), "", "", nil), netip.MustParseAddr("203.0.113.4")); !blocked {
		t.Fatalf("scoped exception leaked to another parameter: %+v", result)
	}
}

func BenchmarkDecodeInspection(b *testing.B) {
	values := url.Values{}
	values.Set("cursor", b64(`{"after":"2026-01-02T03:04:05Z","id":17}`))
	values.Set("state", b64(`{"return_to":"/dashboard?tab=billing"}`))
	values.Set("sig", "9AiDTeCQ/vy+ZdEyAOOHzk6OHMSuRyNOr9Wf2NxbAig=")
	values.Set("q", "office chair")
	targets := map[string]string{
		"encoded": "/orders?" + values.Encode(),
		"plain":   "/orders?q=office+chair&page=2&sort=price_asc&in_stock=true",
	}
	for _, name := range []string{"encoded", "plain"} {
		for _, mode := range []string{"on", "off"} {
			b.Run(name+"/decode="+mode, func(b *testing.B) {
				a, runtime, options := decodeRuntime(b, "block", func(o *managedSignatureOptions) { o.DecodeInspection = mode })
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if _, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("GET", targets[name], "", "", nil), netip.MustParseAddr("203.0.113.4")); blocked {
						b.Fatal("benign request blocked")
					}
				}
			})
		}
	}
}
