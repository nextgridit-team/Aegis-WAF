package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xhtml "golang.org/x/net/html"
)

const honeypotTestHTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Contact</title></head>
<body>
<main>
<form action="/contact" method="post">
<label>Name<input type="text" name="name"></label>
<label>Message<textarea name="message"></textarea></label>
<button type="submit">Send</button>
</form>
</main>
</body>
</html>
`

// honeypotApp builds an app fixture routing managed.test to upstreamURL with a
// policy carrying the compiled honeypot field option.
func honeypotApp(t testing.TB, upstreamURL string, field *compiledHoneypotField, options managedSignatureOptions, profile string) *App {
	t.Helper()
	target, e := url.Parse(upstreamURL)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	policy.honeypotField = field
	options, e = normalizeManagedSignatures(options)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 1024), cfg: Config{Key: []byte("honeypot-test-installation-key")}}
	site := Site{ID: 1, Name: "Honeypot", Hostnames: []string{"managed.test"}, Upstream: upstreamURL, TrafficProfile: profile}
	s := &snapshot{routes: map[string]*route{"managed.test": {site: site, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "Honeypot", Priority: 10000, Protection: policy, ManagedOptions: options}}}}
	a.active.Store(s)
	return a
}

// honeypotRoutes compiles the root-page honeypot route used by the fixtures.
func honeypotRoutes(t testing.TB) *compiledHoneypotField {
	t.Helper()
	normalized, e := normalizeHoneypotFieldRoute("/", "exact")
	if e != nil {
		t.Fatal(e)
	}
	return &compiledHoneypotField{Routes: []compiledHoneypotRoute{{Pattern: normalized.PathPattern, Exact: true}}}
}

// readTestRequestBody reads one request body in a test handler and reports a
// read failure instead of discarding it.
func readTestRequestBody(t testing.TB, r io.Reader) []byte {
	t.Helper()
	data, e := io.ReadAll(r)
	if e != nil {
		t.Errorf("read request body: %v", e)
	}
	return data
}

// honeypotCall is one request specification for honeypotProbe.
type honeypotCall struct {
	method  string
	target  string
	body    io.Reader
	headers map[string]string
}

// honeypotProbe drives one request through Public and returns the recorder and
// its access event.
func honeypotProbe(t testing.TB, a *App, call honeypotCall) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), call.method, "http://managed.test"+call.target, call.body)
	r.Host = "managed.test"
	r.RemoteAddr = "198.51.100.20:4000"
	r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
	r.Header.Set("Accept", "text/html")
	for name, value := range call.headers {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return w, event
	case <-time.After(time.Second):
		t.Fatal("missing access event")
	}
	return nil, accessEvent{}
}

// TestHoneypotFieldInjectionCore pins the happy path: a complete UTF-8
// text/html 200 GET on a selected route receives one hidden field inside each
// eligible form, with honest Content-Length and a weak ETag.
func TestHoneypotFieldInjectionCore(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		writeTestString(t, w, honeypotTestHTML)
	}))
	defer up.Close()
	a := honeypotApp(t, up.URL, honeypotRoutes(t), managedSignatureOptions{}, "web")
	w, event := honeypotProbe(t, a, honeypotCall{method: http.MethodGet, target: "/"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	name := a.honeypotFieldName()
	markup := string(honeypotFieldMarkup(name))
	if !strings.Contains(body, markup) {
		t.Fatalf("hidden field missing from page: %s", body)
	}
	if !strings.Contains(body, markup+"</form>") {
		t.Fatalf("field must sit directly before </form>: %s", body)
	}
	if got := w.Header().Get("Content-Length"); got != fmt.Sprint(len(body)) {
		t.Fatalf("Content-Length = %q, want %d", got, len(body))
	}
	if got := w.Header().Get("ETag"); got != `W/"v1"` {
		t.Fatalf("ETag = %q, want weak", got)
	}
	if event.blocked {
		t.Fatal("injected field must not block")
	}
}

// TestHoneypotFieldNoEligibleFormLeavesHeadersAndBytesAlone proves a page with
// no eligible form keeps its strong ETag and bytes unchanged.
func TestHoneypotFieldNoEligibleFormLeavesHeadersAndBytesAlone(t *testing.T) {
	page := `<!doctype html><html><body><form method="get" action="/search"><input name="q"></form></body></html>`
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"strong"`)
		writeTestString(t, w, page)
	}))
	defer up.Close()
	a := honeypotApp(t, up.URL, honeypotRoutes(t), managedSignatureOptions{}, "web")
	w, _ := honeypotProbe(t, a, honeypotCall{method: http.MethodGet, target: "/"})
	if w.Body.String() != page {
		t.Fatalf("page with no eligible form changed: %q", w.Body.String())
	}
	if w.Header().Get("ETag") != `"strong"` || w.Header().Get("Content-Length") != fmt.Sprint(len(page)) {
		t.Fatalf("headers changed with no eligible form: %v", w.Header())
	}
}

// TestHoneypotFieldWithHiddenLinkBoth proves both page options apply together
// in one response rewrite without disturbing each other's markup.
func TestHoneypotFieldWithHiddenLinkBoth(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, honeypotTestHTML)
	}))
	defer up.Close()
	a := hiddenLinkApp(t, up.URL, hiddenLinkRoutes(t), managedSignatureOptions{}, "web")
	a.active.Load().policyBindings[1][0].Protection.honeypotField = honeypotRoutes(t)
	w, _ := honeypotProbe(t, a, honeypotCall{method: http.MethodGet, target: "/"})
	body := w.Body.String()
	if !strings.Contains(body, a.hiddenLinkPath()) || !strings.Contains(body, a.honeypotFieldName()) {
		t.Fatalf("both page options must apply: %s", body)
	}
	if !strings.Contains(body, string(hiddenLinkMarkup(a.hiddenLinkPath()))+`</body>`) {
		t.Fatalf("hidden link placement lost: %s", body)
	}
	if !strings.Contains(body, string(honeypotFieldMarkup(a.honeypotFieldName()))+`</form>`) {
		t.Fatalf("honeypot field placement lost: %s", body)
	}
	if w.Header().Get("Content-Length") != fmt.Sprint(len(body)) {
		t.Fatalf("Content-Length = %q, want %d", w.Header().Get("Content-Length"), len(body))
	}
}

// TestHoneypotFieldOffIsByteIdentical proves that with the option off the
// response bytes and headers are exactly the upstream's.
func TestHoneypotFieldOffIsByteIdentical(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		writeTestString(t, w, honeypotTestHTML)
	}))
	defer up.Close()
	a := honeypotApp(t, up.URL, nil, managedSignatureOptions{}, "web")
	w, _ := honeypotProbe(t, a, honeypotCall{method: http.MethodGet, target: "/"})
	if w.Code != http.StatusOK || w.Body.String() != honeypotTestHTML {
		t.Fatalf("option off changed bytes: %d %q", w.Code, w.Body.String())
	}
	if w.Header().Get("ETag") != `"v1"` || w.Header().Get("Content-Length") != fmt.Sprint(len(honeypotTestHTML)) {
		t.Fatalf("option off changed headers: %v", w.Header())
	}
}

// TestHoneypotFieldIneligibleResponsesPassThrough pins the pass-through list:
// non-HTML, non-200, non-GET, compressed, streamed, API, partial, download,
// no-transform, digest/signature-protected, non-UTF-8 and oversized pages are
// byte-identical with their headers untouched.
func TestHoneypotFieldIneligibleResponsesPassThrough(t *testing.T) {
	gzipped := func() []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		if _, e := io.WriteString(z, honeypotTestHTML); e != nil {
			t.Fatal(e)
		}
		if e := z.Close(); e != nil {
			t.Fatal(e)
		}
		return b.Bytes()
	}()
	for _, test := range []struct {
		name         string
		method       string
		path         string
		status       int
		contentType  string
		encoding     string
		body         []byte
		extraHeaders map[string]string
		accept       string
		profile      string
		limit        int
	}{
		{name: "route mismatch", method: http.MethodGet, path: "/other", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML)},
		{name: "not found", method: http.MethodGet, path: "/", status: 404, contentType: "text/html", body: []byte(honeypotTestHTML)},
		{name: "post", method: http.MethodPost, path: "/", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML)},
		{name: "plain", method: http.MethodGet, path: "/", status: 200, contentType: "text/plain", body: []byte(honeypotTestHTML)},
		{name: "iso charset", method: http.MethodGet, path: "/", status: 200, contentType: "text/html; charset=iso-8859-1", body: []byte(honeypotTestHTML)},
		{name: "invalid utf8", method: http.MethodGet, path: "/", status: 200, contentType: "text/html; charset=utf-8", body: []byte("<html><body>\xff</body></html>")},
		{name: "gzip", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", encoding: "gzip", body: gzipped, accept: "gzip"},
		{name: "streaming profile", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML), profile: "streaming"},
		{name: "api profile", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML), profile: "api"},
		{name: "partial status", method: http.MethodGet, path: "/", status: 206, contentType: "text/html", body: []byte(honeypotTestHTML)},
		{name: "content range", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML), extraHeaders: map[string]string{"Content-Range": "bytes 0-10/20"}},
		{name: "download", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML), extraHeaders: map[string]string{"Content-Disposition": "attachment; filename=page.html"}},
		{name: "no-transform", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML), extraHeaders: map[string]string{"Cache-Control": "public, no-transform"}},
		{name: "digest", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML), extraHeaders: map[string]string{"Digest": "sha-256=abc"}},
		{name: "signature", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(honeypotTestHTML), extraHeaders: map[string]string{"Signature": "sig1=:abc:"}},
		{name: "oversized", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte("<html><body><form method=\"post\"></form>" + strings.Repeat("a", 5000) + "</body></html>"), limit: 4096},
	} {
		t.Run(test.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.accept != "" && r.Header.Get("Accept-Encoding") != test.accept {
					t.Errorf("request Accept-Encoding = %q, want unchanged %q", r.Header.Get("Accept-Encoding"), test.accept)
				}
				w.Header().Set("Content-Type", test.contentType)
				if test.encoding != "" {
					w.Header().Set("Content-Encoding", test.encoding)
				}
				for name, value := range test.extraHeaders {
					w.Header().Set(name, value)
				}
				w.WriteHeader(test.status)
				writeTestBytes(t, w, test.body)
			}))
			defer up.Close()
			options := managedSignatureOptions{}
			if test.limit > 0 {
				options.ResponseBodyLimit = test.limit
			}
			a := honeypotApp(t, up.URL, honeypotRoutes(t), options, test.profile)
			headers := map[string]string{}
			if test.accept != "" {
				headers["Accept-Encoding"] = test.accept
			}
			w, _ := honeypotProbe(t, a, honeypotCall{method: test.method, target: test.path, headers: headers})
			if w.Code != test.status {
				t.Fatalf("status = %d, want %d", w.Code, test.status)
			}
			if !bytes.Equal(w.Body.Bytes(), test.body) {
				t.Fatalf("ineligible response changed: got %q want %q", w.Body.Bytes(), test.body)
			}
			if w.Header().Get("Content-Encoding") != test.encoding {
				t.Fatalf("encoding header changed: %q", w.Header().Get("Content-Encoding"))
			}
		})
	}
}

// TestHoneypotFieldFormEligibility pins which forms receive the field: only
// complete, static, same-application POST forms with a safe enctype and no
// sign-in or payment fields, and the original page whenever the structure is
// uncertain.
func TestHoneypotFieldFormEligibility(t *testing.T) {
	name := honeypotFieldNameFor([]byte("eligibility-key"))
	field := string(honeypotFieldMarkup(name))
	eligible := []string{
		`<form method="post" action="/contact"><input name="name"></form>`,
		`<form method="POST" action="https://managed.test/contact"><input name="name"></form>`,
		`<form method="post"><input name="name"></form>`,
		`<form method="post" action="/contact" enctype="application/x-www-form-urlencoded"><input name="name"></form>`,
		`<form method="post" action="/contact" enctype="multipart/form-data"><input name="name"></form>`,
	}
	for _, form := range eligible {
		page := "<!doctype html><html><body>" + form + "</body></html>"
		updated, changed, ok := injectHoneypotFields([]byte(page), name, "managed.test", "443")
		if !ok || !changed {
			t.Fatalf("eligible form was not changed: %q", form)
		}
		if !strings.Contains(string(updated), `<input name="name">`+field+`</form>`) {
			t.Fatalf("field not placed inside eligible form: %s", updated)
		}
	}
	ineligible := []string{
		`<form action="/contact"><input name="name"></form>`,
		`<form method="get" action="/contact"><input name="name"></form>`,
		`<form method="dialog"><input name="name"></form>`,
		`<form method="post" action="https://other.example/contact"><input name="name"></form>`,
		`<form method="post" action="//other.example/contact"><input name="name"></form>`,
		`<form method="post" action="https://managed.test:8443/contact"><input name="name"></form>`,
		`<form method="post" action="https://managed.test:8080/contact"><input name="name"></form>`,
		`<form method="post" action="//managed.test:9000/contact"><input name="name"></form>`,
		`<form method="post" action="javascript:void(0)"><input name="name"></form>`,
		`<form method="post" action="\\other.example/contact"><input name="name"></form>`,
		`<form method="post" action="/contact" enctype="text/plain"><input name="name"></form>`,
		`<form method="post" action="/contact" enctype="application/json"><input name="name"></form>`,
		`<form method="post" action="/contact"><input type="password" name="secret"></form>`,
		`<form method="post" action="/contact"><input name="username" autocomplete="username"></form>`,
		`<form method="post" action="/contact"><input name="password"></form>`,
		`<form method="post" action="/contact"><input name="card_number" autocomplete="cc-number"></form>`,
		`<form method="post" action="/contact"><input name="cvv"></form>`,
		`<form method="post" action="/contact"><input type="file" name="upload"></form>`,
		`<svg><form method="post" action="/contact"></form></svg>`,
		`<form method="post" action="/contact"><script>document.write("x")</script><input name="name"></form>`,
		`<form method="post" action="/contact"><button formaction="/elsewhere">Send</button></form>`,
		`<form method="post" action="/contact"><input name="name" form="other"></form>`,
		`<form method="post" action="/contact"></form><input name="x" form="contact">`,
		`<template><form method="post" action="/contact"></form></template>`,
		`<noscript><form method="post" action="/contact"></form></noscript>`,
		`<form method="post" action="/contact"><input name="` + name + `"></form>`,
		`<form method="post" action="/contact"><input name="name">`,
		`<form method="post" action="/contact"><form method="post" action="/x"></form></form>`,
		`<form method="post" action="/contact"/>`,
		`<base href="https://other.example/"><form method="post" action="/contact"></form>`,
		`<script>var f = '<form method="post" action="/contact"></form>';</script>`,
	}
	for _, form := range ineligible {
		page := "<!doctype html><html><body>" + form + "</body></html>"
		updated, changed, ok := injectHoneypotFields([]byte(page), name, "managed.test", "443")
		if changed || (ok && !bytes.Equal(updated, []byte(page))) {
			t.Fatalf("ineligible form was changed (ok=%v): %q -> %q", ok, form, updated)
		}
	}
	for _, uncertain := range []string{
		"<html><body><form method=\"post\"><p>x</p><plaintext></form></body></html>",
		"<html><body><base href=\"/\"><form method=\"post\"></form></body></html>",
		"<html><body><form id=\"a\" method=\"post\" action=\"/contact\"><input type=\"password\" name=\"secret\" form=\"b\"></form><form id=\"b\" method=\"post\" action=\"/contact\"><input name=\"name\"></form></body></html>",
	} {
		if _, changed, ok := injectHoneypotFields([]byte(uncertain), name, "managed.test", "443"); ok || changed {
			t.Fatalf("uncertain page must be left unchanged: %q", uncertain)
		}
	}
}

// TestHoneypotFieldSameApplicationPort pins the same-application check on the
// request's own port: an explicit action port must match it, an absent port is
// the action scheme's default, and a scheme-relative URL inherits the request
// port.
func TestHoneypotFieldSameApplicationPort(t *testing.T) {
	for _, test := range []struct {
		name   string
		action string
		host   string
		port   string
		want   bool
	}{
		{name: "https default matches https request", action: "https://managed.test/contact", host: "managed.test", port: "443", want: true},
		{name: "explicit default port matches", action: "https://managed.test:443/contact", host: "managed.test", port: "443", want: true},
		{name: "leading zero port spelling", action: "https://managed.test:0443/contact", host: "managed.test", port: "443", want: true},
		{name: "https default against http request", action: "https://managed.test/contact", host: "managed.test", port: "80", want: false},
		{name: "http default against https request", action: "http://managed.test/contact", host: "managed.test", port: "443", want: false},
		{name: "http default against http request", action: "http://managed.test/contact", host: "managed.test", port: "80", want: true},
		{name: "other https port refused", action: "https://managed.test:8443/contact", host: "managed.test", port: "443", want: false},
		{name: "explicit port matches request", action: "https://managed.test:8443/contact", host: "managed.test", port: "8443", want: true},
		{name: "scheme relative port matches", action: "//managed.test:8443/contact", host: "managed.test", port: "8443", want: true},
		{name: "scheme relative other port refused", action: "//managed.test:9000/contact", host: "managed.test", port: "443", want: false},
		{name: "scheme relative inherits request port", action: "//managed.test/contact", host: "managed.test", port: "8443", want: true},
		{name: "relative action is same application", action: "/contact", host: "managed.test", port: "8443", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := sameApplicationFormAction(test.action, test.host, test.port); got != test.want {
				t.Fatalf("sameApplicationFormAction(%q, %q, %q) = %v, want %v", test.action, test.host, test.port, got, test.want)
			}
		})
	}
}

// TestHoneypotFieldMultipleFormsAndBound pins that only eligible forms change,
// every other byte stays identical, and the number of added fields is bounded.
func TestHoneypotFieldMultipleFormsAndBound(t *testing.T) {
	name := honeypotFieldNameFor([]byte("multi-key"))
	page := `<!doctype html><html><body>
<form method="post" action="/a"><input name="name"></form>
<form method="get" action="/skip"><input name="q"></form>
<form method="post" action="/b"><input name="email"></form>
</body></html>`
	updated, changed, ok := injectHoneypotFields([]byte(page), name, "managed.test", "443")
	if !ok || !changed {
		t.Fatal("eligible forms were not changed")
	}
	expected := `<!doctype html><html><body>
<form method="post" action="/a"><input name="name">` + string(honeypotFieldMarkup(name)) + `</form>
<form method="get" action="/skip"><input name="q"></form>
<form method="post" action="/b"><input name="email">` + string(honeypotFieldMarkup(name)) + `</form>
</body></html>`
	if string(updated) != expected {
		t.Fatalf("unexpected page rewrite:\n%s\nwant:\n%s", updated, expected)
	}
	var many strings.Builder
	many.WriteString("<!doctype html><html><body>")
	for i := 0; i < maxHoneypotForms+5; i++ {
		fmt.Fprintf(&many, "<form method=\"post\" action=\"/f%d\"></form>", i)
	}
	many.WriteString("</body></html>")
	bounded, changed, ok := injectHoneypotFields([]byte(many.String()), name, "managed.test", "443")
	if !ok || !changed {
		t.Fatal("bounded page was not changed")
	}
	if got := strings.Count(string(bounded), string(honeypotFieldMarkup(name))); got != maxHoneypotForms {
		t.Fatalf("injected fields = %d, want %d", got, maxHoneypotForms)
	}
}

// TestHoneypotFieldAccessibility pins that the injected input is hidden from
// assistive technology and autofill: hidden, aria-hidden, tabindex -1,
// autocomplete off, no inline script or style, and inside the form.
func TestHoneypotFieldAccessibility(t *testing.T) {
	name := honeypotFieldNameFor([]byte("accessibility-key"))
	updated, changed, ok := injectHoneypotFields([]byte(honeypotTestHTML), name, "managed.test", "443")
	if !ok || !changed {
		t.Fatal("eligible page was not injected")
	}
	doc, e := xhtml.Parse(bytes.NewReader(updated))
	if e != nil {
		t.Fatal(e)
	}
	var input *xhtml.Node
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "input" {
			for _, attr := range node.Attr {
				if attr.Key == "name" && attr.Val == name {
					input = node
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if input == nil {
		t.Fatal("injected input missing")
	}
	attrs := map[string]string{}
	for _, attr := range input.Attr {
		attrs[attr.Key] = attr.Val
		if strings.HasPrefix(attr.Key, "on") || attr.Key == "style" {
			t.Fatalf("inline script or style attribute present: %q", attr.Key)
		}
	}
	if attrs["type"] != "text" || attrs["autocomplete"] != "off" || attrs["tabindex"] != "-1" || attrs["aria-hidden"] != "true" {
		t.Fatalf("autofill/accessibility attributes incomplete: %v", attrs)
	}
	if _, ok := attrs["hidden"]; !ok {
		t.Fatal("field needs the hidden attribute")
	}
	if parent := input.Parent; parent == nil || parent.Data != "form" {
		t.Fatalf("injected input must be a direct child of the form, got %v", input.Parent)
	}
	if strings.Contains(string(updated), "style=") || strings.Contains(string(updated), "<script") {
		t.Fatal("injection must not add inline script or style")
	}
}

// TestHoneypotFieldNamePerInstallation pins that the field name is stable,
// ordinary-looking, and differs between installations.
func TestHoneypotFieldNamePerInstallation(t *testing.T) {
	first := honeypotFieldNameFor([]byte("key-a"))
	second := honeypotFieldNameFor([]byte("key-b"))
	if first == second || first != honeypotFieldNameFor([]byte("key-a")) {
		t.Fatalf("field name must be stable and per-installation: %q %q", first, second)
	}
	for _, candidate := range []string{first, second} {
		if len(candidate) < 8 || len(candidate) > 40 || !strings.Contains(candidate, "_") {
			t.Fatalf("field name does not look ordinary: %q", candidate)
		}
		for _, r := range candidate {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
				t.Fatalf("field name has an unexpected character %q", r)
			}
		}
	}
}

// TestHoneypotFieldSubmissionStrippedAndScored drives a real upstream: a
// filled field is removed before forwarding, records honeypot_field without
// blocking, and scores client risk at the default weight.
func TestHoneypotFieldSubmissionStrippedAndScored(t *testing.T) {
	var received []byte
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		received = readTestRequestBody(t, r.Body)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, honeypotTestHTML)
	}))
	defer up.Close()
	a := honeypotApp(t, up.URL, honeypotRoutes(t), managedSignatureOptions{}, "web")
	name := a.honeypotFieldName()
	body := "name=Ada&" + name + "=bot-filled&message=hello+world"
	w, event := honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: strings.NewReader(body), headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
	if w.Code != http.StatusOK || event.blocked {
		t.Fatalf("submission must forward without blocking: code=%d blocked=%v", w.Code, event.blocked)
	}
	if string(received) != "name=Ada&message=hello+world" {
		t.Fatalf("forwarded body = %q, want the other fields unchanged", received)
	}
	if !containsSignal(event.signals, "honeypot_field") {
		t.Fatalf("honeypot_field signal missing: %v", event.signals)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d", hits.Load())
	}
	// A body without the field reaches the upstream byte for byte and scores
	// nothing.
	received = nil
	plain := "name=Ada&message=hello+world"
	w, event = honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: strings.NewReader(plain), headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
	if w.Code != http.StatusOK || string(received) != plain || containsSignal(event.signals, "honeypot_field") {
		t.Fatalf("other request changed or scored: code=%d body=%q signals=%v", w.Code, received, event.signals)
	}
	// An empty value is removed without scoring.
	received = nil
	empty := "name=Ada&" + name + "=&message=hi"
	w, event = honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: strings.NewReader(empty), headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
	if w.Code != http.StatusOK || string(received) != "name=Ada&message=hi" || containsSignal(event.signals, "honeypot_field") {
		t.Fatalf("empty field: code=%d body=%q signals=%v", w.Code, received, event.signals)
	}
}

// TestHoneypotFieldRemovalBodyTypes pins urlencoded and multipart removal,
// preserved other-part bytes, and untouched non-form bodies.
func TestHoneypotFieldRemovalBodyTypes(t *testing.T) {
	name := "website_abcdef"
	updated, present, filled := stripURLEncodedField([]byte("a=1&"+name+"=bot&b=2&"+name+"="), name)
	if !present || !filled || string(updated) != "a=1&b=2" {
		t.Fatalf("urlencoded strip = %q present=%v filled=%v", updated, present, filled)
	}
	updated, present, filled = stripURLEncodedField([]byte("a=1&b=2"), name)
	if present || filled || string(updated) != "a=1&b=2" {
		t.Fatalf("urlencoded without field changed: %q", updated)
	}
	// Encoded field name decodes to the same pair.
	updated, present, filled = stripURLEncodedField([]byte("a=1&website%5Fabcdef=bot"), name)
	if !present || !filled || string(updated) != "a=1" {
		t.Fatalf("encoded field name not handled: %q present=%v filled=%v", updated, present, filled)
	}
	body, contentType := multipartHoneypotBody(t, name, "bot-filled")
	updated, present, filled, ok := stripMultipartField(body, contentType, name)
	if !ok || !present || !filled {
		t.Fatalf("multipart strip failed: ok=%v present=%v filled=%v", ok, present, filled)
	}
	if !bytes.Contains(updated, []byte("other-value")) || !bytes.Contains(updated, []byte("file-content")) || bytes.Contains(updated, []byte("bot-filled")) {
		t.Fatalf("multipart body after strip = %q", updated)
	}
	if _, err := readMultipartHoneypotFields(t, updated, contentType); err != nil {
		t.Fatalf("stripped multipart body is not valid: %v", err)
	}
	// Unfilled part is removed without a filled report.
	body, contentType = multipartHoneypotBody(t, name, "")
	updated, present, filled, ok = stripMultipartField(body, contentType, name)
	if !ok || !present || filled {
		t.Fatalf("unfilled multipart strip = ok=%v present=%v filled=%v", ok, present, filled)
	}
	if bytes.Contains(updated, []byte(name)) {
		t.Fatalf("unfilled field still present: %q", updated)
	}
	// Malformed multipart leaves the body untouched.
	if _, _, _, ok := stripMultipartField([]byte("--bad\r\nno headers"), "multipart/form-data; boundary=bad", name); ok {
		t.Fatal("malformed multipart must not be reported handled")
	}
}

// multipartHoneypotBody builds a multipart form body with a text part, the
// honeypot part and a file part.
func multipartHoneypotBody(t *testing.T, name, value string) ([]byte, string) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	if e := w.WriteField("name", "Ada"); e != nil {
		t.Fatal(e)
	}
	if e := w.WriteField("message", "other-value"); e != nil {
		t.Fatal(e)
	}
	if e := w.WriteField(name, value); e != nil {
		t.Fatal(e)
	}
	part, e := w.CreateFormFile("upload", "notes.txt")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := io.WriteString(part, "file-content"); e != nil {
		t.Fatal(e)
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	return body.Bytes(), w.FormDataContentType()
}

// readMultipartHoneypotFields parses a multipart body with the standard reader.
func readMultipartHoneypotFields(t *testing.T, body []byte, contentType string) (map[string]string, error) {
	t.Helper()
	mediaType, params, e := mime.ParseMediaType(contentType)
	if e != nil || mediaType != "multipart/form-data" {
		return nil, fmt.Errorf("content type %q", contentType)
	}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	fields := map[string]string{}
	for {
		part, e := reader.NextPart()
		if errors.Is(e, io.EOF) {
			return fields, nil
		}
		if e != nil {
			return nil, e
		}
		data, e := io.ReadAll(part)
		if e != nil {
			return nil, e
		}
		fields[part.FormName()] = string(data)
	}
}

// TestHoneypotFieldMultipartSubmission drives a multipart form submission
// through Public: the honeypot part is removed, the other parts and their
// bytes reach the upstream, and the signal records once.
func TestHoneypotFieldMultipartSubmission(t *testing.T) {
	var received []byte
	var receivedType string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = readTestRequestBody(t, r.Body)
		receivedType = r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, honeypotTestHTML)
	}))
	defer up.Close()
	a := honeypotApp(t, up.URL, honeypotRoutes(t), managedSignatureOptions{}, "web")
	name := a.honeypotFieldName()
	body, contentType := multipartHoneypotBody(t, name, "bot-filled")
	w, event := honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: bytes.NewReader(body), headers: map[string]string{"Content-Type": contentType}})
	if w.Code != http.StatusOK || event.blocked {
		t.Fatalf("multipart submission: code=%d blocked=%v", w.Code, event.blocked)
	}
	if !containsSignal(event.signals, "honeypot_field") {
		t.Fatalf("honeypot_field signal missing: %v", event.signals)
	}
	fields, e := readMultipartHoneypotFields(t, received, receivedType)
	if e != nil {
		t.Fatalf("forwarded multipart body invalid: %v", e)
	}
	if fields["name"] != "Ada" || fields["message"] != "other-value" || fields["upload"] != "file-content" {
		t.Fatalf("forwarded multipart fields = %v", fields)
	}
	if _, present := fields[name]; present || bytes.Contains(received, []byte("bot-filled")) {
		t.Fatalf("honeypot part reached the upstream: %q", received)
	}
}

// TestHoneypotFieldLedgerRiskSignal pins the client-risk weight defaults and
// the evidence key for the honeypot_field signal.
func TestHoneypotFieldLedgerRiskSignal(t *testing.T) {
	if riskContributionNames[riskSignalHoneypotField] != "honeypot_fields" {
		t.Fatalf("evidence key = %q", riskContributionNames[riskSignalHoneypotField])
	}
	if defaultHoneypotFieldWeight != 8 || defaultClientRiskWeights().array()[riskSignalHoneypotField] != 8 {
		t.Fatalf("default honeypot_field weight = %d, want 8", defaultClientRiskWeights().array()[riskSignalHoneypotField])
	}
	var old clientRiskWeights
	if e := json.Unmarshal([]byte(`{"managed_rule_hit":2,"scanner_path":1,"upstream_4xx":1,"challenge_failure":8,"rate_denial":1,"trap_path":8,"canary_trip":100,"robots_ignored":4}`), &old); e != nil {
		t.Fatal(e)
	}
	if old.array()[riskSignalHoneypotField] != 8 {
		t.Fatal("a stored weights object without honeypot_field must default to 8")
	}
	zero := 0
	base := defaultClientRiskWeights()
	base.HoneypotField = &zero
	normalized, e := normalizeClientRisk(&clientRiskSettings{Mode: "observe", Weights: base})
	if e != nil || normalized.Weights.array()[riskSignalHoneypotField] != 0 || normalized.Weights.array()[riskSignalTrapPaths] != 8 {
		t.Fatalf("explicit zero honeypot_field weight must stay disabled and leave trap_path alone: %+v %v", normalized, e)
	}
	counts := clientRiskRequestCounts("/contact", 0, []string{"honeypot_field"})
	if counts[riskSignalHoneypotField] != 1 || counts[riskSignalTrapPaths] != 0 {
		t.Fatalf("request counts = %v", counts)
	}
}

// TestHoneypotFieldManagedResponseInspectionOrdering proves managed response
// inspection sees the application page before the field is added, and a block
// verdict answers without the field.
func TestHoneypotFieldManagedResponseInspectionOrdering(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, "<html><body><form method=\"post\" action=\"/go\"><p>"+sqlLeak+"</p></form></body></html>")
	}))
	defer up.Close()
	for _, mode := range []string{"observe", "block"} {
		t.Run(mode, func(t *testing.T) {
			a := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", ResponseMode: mode})
			s := a.active.Load()
			binding := &s.policyBindings[1][0]
			binding.Protection.honeypotField = honeypotRoutes(t)
			r := httptest.NewRequestWithContext(context.Background(), "GET", "http://managed.test/", nil)
			r.Header.Set("User-Agent", "browser")
			w := httptest.NewRecorder()
			a.Public(w, r)
			event := <-a.access
			if mode == "block" {
				if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "autocomplete=\"off\"") {
					t.Fatalf("blocked response must not carry the field: %d %s", w.Code, w.Body.String())
				}
				return
			}
			found := false
			for _, id := range event.managed.RuleIDs {
				found = found || id == 951120
			}
			if !found {
				t.Fatalf("managed inspection did not see the original page: %+v", event.managed)
			}
			if !strings.Contains(w.Body.String(), a.honeypotFieldName()) {
				t.Fatalf("observe response missing the injected field: %s", w.Body.String())
			}
		})
	}
}

// TestHoneypotFieldRequestIntegration drives a real replica through the policy
// API: the page carries the installation field, a filled submission is
// stripped and records the risk contribution at weight 8.
func TestHoneypotFieldRequestIntegration(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	var lastBody atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastBody.Store(string(readTestRequestBody(t, r.Body)))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, honeypotTestHTML)
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Honeypot app", "hostnames": []string{"honeypot.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	risk := map[string]any{"mode": "observe", "thresholds": map[string]any{"log": 8, "challenge": 25, "block": 50, "long_block": 100}}
	deception := map[string]any{"honeypot_field": map[string]any{"routes": []any{map[string]any{"path_pattern": "/contact", "match": "exact"}}}}
	api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("Honeypot policy", map[string]any{"deception": deception}, risk), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://honeypot.test/contact", nil)
	r.TLS = &tls.ConnectionState{ServerName: "honeypot.test"}
	r.RemoteAddr = "198.51.100.31:4100"
	r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
	w := httptest.NewRecorder()
	a.Public(w, r)
	<-a.access
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), a.honeypotFieldName()) {
		t.Fatalf("page did not carry the honeypot field: code=%d body=%s", w.Code, w.Body.String())
	}
	form := url.Values{}
	form.Set("name", "Ada")
	form.Set(a.honeypotFieldName(), "bot-filled")
	post := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://honeypot.test/contact", strings.NewReader(form.Encode()))
	post.TLS = &tls.ConnectionState{ServerName: "honeypot.test"}
	post.RemoteAddr = "198.51.100.31:4100"
	post.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pw := httptest.NewRecorder()
	a.Public(pw, post)
	event := <-a.access
	if pw.Code != http.StatusOK || event.blocked {
		t.Fatalf("submission blocked: code=%d blocked=%v", pw.Code, event.blocked)
	}
	got, ok := lastBody.Load().(string)
	if !ok || got != "name=Ada" {
		t.Fatalf("upstream body = %q, want name=Ada", got)
	}
	if !containsSignal(event.signals, "honeypot_field") {
		t.Fatalf("honeypot_field signal missing: %v", event.signals)
	}
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 || listing.Clients[0].Contributions["honeypot_fields"].Count != 1 || listing.Clients[0].Contributions["honeypot_fields"].Points != 8 {
		t.Fatalf("honeypot risk contribution unexpected: %+v", listing.Clients)
	}
}

// TestHoneypotFieldPolicyRoundTrip pins the API contract: honeypot_field
// normalizes its route list, round-trips, an empty route list is off, and
// invalid forms are rejected by name.
func TestHoneypotFieldPolicyRoundTrip(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Honeypot RT app", "hostnames": []string{"honeypotrt.test"}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false}, 200))
	deception := map[string]any{"honeypot_field": map[string]any{"routes": []any{map[string]any{"path_pattern": "/contact/"}, map[string]any{"path_pattern": "/", "match": "exact"}}}}
	spec := trapPolicySpec("Honeypot RT policy", map[string]any{"deception": deception}, nil)
	policy := mustID(t, api.call("POST", "/api/policies", map[string]any{"spec": spec, "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200))
	var stored []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	var view *policyView
	for i := range stored {
		if stored[i].ID == policy {
			view = &stored[i]
		}
	}
	if view == nil || view.Spec.Deception == nil || view.Spec.Deception.HoneypotField == nil || len(view.Spec.Deception.HoneypotField.Routes) != 2 {
		t.Fatalf("honeypot_field did not round-trip: %+v", view)
	}
	if view.Spec.Deception.HoneypotField.Routes[0].PathPattern != "/contact/" || view.Spec.Deception.HoneypotField.Routes[0].Match != "prefix" {
		t.Fatalf("route defaults not materialized: %+v", view.Spec.Deception.HoneypotField.Routes[0])
	}
	for name, bad := range map[string]map[string]any{
		"unknown honeypot_field key": {"honeypot_field": map[string]any{"routes": []any{}, "surprise": true}},
		"unknown route key":          {"honeypot_field": map[string]any{"routes": []any{map[string]any{"path_pattern": "/contact", "surprise": true}}}},
		"all pages prefix":           {"honeypot_field": map[string]any{"routes": []any{map[string]any{"path_pattern": "/"}}}},
		"relative route":             {"honeypot_field": map[string]any{"routes": []any{map[string]any{"path_pattern": "contact"}}}},
		"bad route match":            {"honeypot_field": map[string]any{"routes": []any{map[string]any{"path_pattern": "/contact", "match": "glob"}}}},
	} {
		body := map[string]any{"revision": view.Revision, "spec": trapPolicySpec("Honeypot RT policy", map[string]any{"deception": bad}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}
		api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), body, 400)
		t.Logf("%s: rejected as expected", name)
	}
	over := make([]any, maxHoneypotRoutes+1)
	for i := range over {
		over[i] = map[string]any{"path_pattern": fmt.Sprintf("/p%d", i)}
	}
	body := map[string]any{"revision": view.Revision, "spec": trapPolicySpec("Honeypot RT policy", map[string]any{"deception": map[string]any{"honeypot_field": map[string]any{"routes": over}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), body, 400)
	empty := map[string]any{"revision": view.Revision, "spec": trapPolicySpec("Honeypot RT policy", map[string]any{"deception": map[string]any{"honeypot_field": map[string]any{"routes": []any{}}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), empty, 200)
	stored = nil
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	for i := range stored {
		if stored[i].ID == policy && stored[i].Spec.Deception != nil && stored[i].Spec.Deception.HoneypotField != nil {
			t.Fatalf("empty honeypot_field list must compose to off: %+v", stored[i].Spec.Deception.HoneypotField)
		}
	}
}

// TestHoneypotFieldValidationAndComposition pins option validation, unknown
// keys, cache validation, name stability and stacked-scope route composition.
func TestHoneypotFieldValidationAndComposition(t *testing.T) {
	if field, e := normalizeHoneypotField(nil); e != nil || field != nil {
		t.Fatalf("absent option must be off: %+v %v", field, e)
	}
	if field, e := normalizeHoneypotField(&honeypotFieldSettingsInput{Routes: []honeypotFieldRouteInput{}}); e != nil || field != nil {
		t.Fatalf("empty route list must be off: %+v %v", field, e)
	}
	if _, e := normalizeHoneypotField(&honeypotFieldSettingsInput{Routes: []honeypotFieldRouteInput{{PathPattern: "/", Match: "prefix"}}}); e == nil {
		t.Fatal("prefix / must be refused as the all-pages choice")
	}
	if field, e := normalizeHoneypotField(&honeypotFieldSettingsInput{Routes: []honeypotFieldRouteInput{{PathPattern: "/", Match: "exact"}}}); e != nil || len(field.Routes) != 1 {
		t.Fatalf("exact / must be accepted: %+v %v", field, e)
	}
	if _, e := normalizeHoneypotField(&honeypotFieldSettingsInput{Routes: []honeypotFieldRouteInput{{PathPattern: "/a", Match: "glob"}}}); e == nil {
		t.Fatal("unknown match mode must be refused")
	}
	if _, e := normalizeHoneypotField(&honeypotFieldSettingsInput{Routes: []honeypotFieldRouteInput{{PathPattern: "relative"}}}); e == nil {
		t.Fatal("relative route must be refused")
	}
	tooMany := make([]honeypotFieldRouteInput, maxHoneypotRoutes+1)
	for i := range tooMany {
		tooMany[i] = honeypotFieldRouteInput{PathPattern: fmt.Sprintf("/p%d", i)}
	}
	if _, e := normalizeHoneypotField(&honeypotFieldSettingsInput{Routes: tooMany}); e == nil {
		t.Fatal("route cap must be enforced")
	}
	if e := rejectUnknownHoneypotFieldKeys([]byte(`{"routes":[],"extra":1}`)); e == nil || !strings.Contains(e.Error(), `unknown key "extra"`) {
		t.Fatalf("unknown honeypot_field key not named: %v", e)
	}
	if e := rejectUnknownHoneypotFieldKeys([]byte(`{"routes":[{"path_pattern":"/a","extra":1}]}`)); e == nil || !strings.Contains(e.Error(), `unknown key "extra"`) {
		t.Fatalf("unknown route key not named: %v", e)
	}
	settings, e := normalizeDeception(&deceptionSettingsInput{HoneypotField: &honeypotFieldSettingsInput{Routes: []honeypotFieldRouteInput{{PathPattern: "/contact"}}}})
	if e != nil || settings.HoneypotField == nil || settings.HoneypotField.Routes[0].PathPattern != "/contact" || settings.HoneypotField.Routes[0].Match != "prefix" {
		t.Fatalf("honeypot_field-only deception did not normalize: %+v %v", settings, e)
	}
	if _, _, _, _, field, e := compileDeception(settings); e != nil || field == nil || len(field.Routes) != 1 {
		t.Fatalf("honeypot_field-only deception did not compile: %+v %v", field, e)
	}
	if _, e := validateCachedHoneypotField(&compiledHoneypotField{Routes: []compiledHoneypotRoute{{Pattern: "/", Exact: false}}}); e == nil {
		t.Fatal("cached all-pages prefix must be refused")
	}
	if _, e := validateCachedHoneypotField(&compiledHoneypotField{Routes: []compiledHoneypotRoute{{Pattern: "bad"}}}); e == nil {
		t.Fatal("cached invalid route must be refused")
	}
	if _, e := validateCachedHoneypotField(&compiledHoneypotField{Routes: []compiledHoneypotRoute{{Pattern: "/contact"}}}); e != nil {
		t.Fatal(e)
	}
	first := &honeypotFieldSettings{Routes: []honeypotFieldRoute{{PathPattern: "/lead", Match: "prefix"}}}
	second := &honeypotFieldSettings{Routes: []honeypotFieldRoute{{PathPattern: "/lead", Match: "prefix"}, {PathPattern: "/extra", Match: "exact"}}}
	composed, e := composeHoneypotField(first, second)
	if e != nil || len(composed.Routes) != 2 {
		t.Fatalf("composeHoneypotField = %+v %v", composed, e)
	}
}

// TestHoneypotFieldMultipartContinuationHeaders pins that a part whose
// Content-Disposition is written over continuation lines is removed like an
// unfolded one.
func TestHoneypotFieldMultipartContinuationHeaders(t *testing.T) {
	name := "website_abcdef"
	bodies := [][]byte{
		[]byte("--b\r\nContent-Disposition: form-data;\r\n name=\"" + name + "\"\r\n\r\nbot\r\n--b--\r\n"),
		[]byte("--b\r\nContent-Disposition:\r\n form-data;\r\n name=\"" + name + "\"\r\n\r\nbot\r\n--b--\r\n"),
		[]byte("--b\r\nX-Note: one\r\n two\r\nContent-Disposition: form-data;\r\n name=\"" + name + "\"\r\n\r\nbot\r\n--b--\r\n"),
	}
	for i, body := range bodies {
		updated, present, filled, ok := stripMultipartField(body, "multipart/form-data; boundary=b", name)
		if !ok || !present || !filled {
			t.Fatalf("continuation body %d: ok=%v present=%v filled=%v", i, ok, present, filled)
		}
		if bytes.Contains(updated, []byte(name)) || !bytes.Contains(updated, []byte("--b--")) {
			t.Fatalf("continuation body %d after strip = %q", i, updated)
		}
	}
	// A continuation line before any header line is not a header of its own;
	// the remaining headers still parse and the field is simply absent.
	stray := []byte("--b\r\n stray line\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nv\r\n--b--\r\n")
	updated, present, filled, ok := stripMultipartField(stray, "multipart/form-data; boundary=b", name)
	if !ok || present || filled || !bytes.Equal(updated, stray) {
		t.Fatalf("leading continuation body: ok=%v present=%v updated=%q", ok, present, updated)
	}
}

// TestHoneypotFieldMultipartContinuationSubmission drives a submission whose
// part header is written over continuation lines through Public: the part is
// removed and the signal records.
func TestHoneypotFieldMultipartContinuationSubmission(t *testing.T) {
	var received []byte
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = readTestRequestBody(t, r.Body)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, honeypotTestHTML)
	}))
	defer up.Close()
	a := honeypotApp(t, up.URL, honeypotRoutes(t), managedSignatureOptions{}, "web")
	name := a.honeypotFieldName()
	body := []byte("--b\r\nContent-Disposition: form-data;\r\n name=\"" + name + "\"\r\n\r\nbot-filled\r\n--b--\r\n")
	w, event := honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: bytes.NewReader(body), headers: map[string]string{"Content-Type": "multipart/form-data; boundary=b"}})
	if w.Code != http.StatusOK || event.blocked {
		t.Fatalf("continuation submission: code=%d blocked=%v", w.Code, event.blocked)
	}
	if !containsSignal(event.signals, "honeypot_field") {
		t.Fatalf("honeypot_field signal missing: %v", event.signals)
	}
	if bytes.Contains(received, []byte(name)) || bytes.Contains(received, []byte("bot-filled")) {
		t.Fatalf("honeypot part reached the upstream: %q", received)
	}
}

// TestHoneypotFieldUnrewrittenSubmissionStillScored pins that a form
// submission whose body is left untouched still records the signal when its
// bytes visibly carry a filled field, while an unfilled field in the same
// situation does not.
func TestHoneypotFieldUnrewrittenSubmissionStillScored(t *testing.T) {
	var received []byte
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = readTestRequestBody(t, r.Body)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, honeypotTestHTML)
	}))
	defer up.Close()
	a := honeypotApp(t, up.URL, honeypotRoutes(t), managedSignatureOptions{}, "web")
	name := a.honeypotFieldName()
	pad := string(bytes.Repeat([]byte("x"), 1<<20))
	cases := []struct {
		label       string
		body        string
		contentType string
		wantSignal  bool
	}{
		{"oversized urlencoded filled", name + "=bot&pad=" + pad, "application/x-www-form-urlencoded", true},
		{"oversized urlencoded unfilled", name + "=&pad=" + pad, "application/x-www-form-urlencoded", false},
		{"oversized multipart filled", "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\nbot\r\n--b\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n" + pad + "\r\n--b--\r\n", "multipart/form-data; boundary=b", true},
		{"oversized multipart unfilled", "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n\r\n--b\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n" + pad + "\r\n--b--\r\n", "multipart/form-data; boundary=b", false},
		{"unterminated multipart filled", "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\nbot\r\n", "multipart/form-data; boundary=b", true},
		{"unterminated multipart without field", "--b\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nv\r\n", "multipart/form-data; boundary=b", false},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			received = nil
			w, event := honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: strings.NewReader(tc.body), headers: map[string]string{"Content-Type": tc.contentType}})
			if w.Code != http.StatusOK || event.blocked {
				t.Fatalf("%s: code=%d blocked=%v", tc.label, w.Code, event.blocked)
			}
			if !bytes.Equal(received, []byte(tc.body)) {
				t.Fatalf("%s: body must be forwarded byte for byte, got %d bytes", tc.label, len(received))
			}
			if containsSignal(event.signals, "honeypot_field") != tc.wantSignal {
				t.Fatalf("%s: honeypot_field signal=%v, want %v (signals %v)", tc.label, containsSignal(event.signals, "honeypot_field"), tc.wantSignal, event.signals)
			}
		})
	}
}

// TestHoneypotFieldDispositionSpellingsBothPaths pins that every parameter
// spelling the Content-Disposition reader accepts records the same signal
// whether the submission body is rewritten or passes through unchanged.
func TestHoneypotFieldDispositionSpellingsBothPaths(t *testing.T) {
	var received []byte
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = readTestRequestBody(t, r.Body)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, honeypotTestHTML)
	}))
	defer up.Close()
	a := honeypotApp(t, up.URL, honeypotRoutes(t), managedSignatureOptions{}, "web")
	name := a.honeypotFieldName()
	for _, spelling := range []string{
		`name="` + name + `"`,
		"name=" + name,
		`NAME="` + name + `"`,
		`Name="` + name + `"`,
		"name*=UTF-8''" + name,
	} {
		for _, filled := range []bool{true, false} {
			label := fmt.Sprintf("%s/filled=%v", spelling, filled)
			content := ""
			if filled {
				content = "bot-filled"
			}
			headers := "--b\r\nContent-Disposition: form-data; " + spelling + "\r\n\r\n"
			// Rewritten path: the framed body loses the part and records the
			// signal only when the part carried a value.
			framed := []byte(headers + content + "\r\n--b--\r\n")
			w, event := honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: bytes.NewReader(framed), headers: map[string]string{"Content-Type": "multipart/form-data; boundary=b"}})
			if w.Code != http.StatusOK || event.blocked {
				t.Fatalf("%s framed: code=%d blocked=%v", label, w.Code, event.blocked)
			}
			if bytes.Contains(received, []byte(name)) {
				t.Fatalf("%s framed: the field still reached the application: %q", label, received)
			}
			if containsSignal(event.signals, "honeypot_field") != filled {
				t.Fatalf("%s framed: signal=%v, want %v (signals %v)", label, containsSignal(event.signals, "honeypot_field"), filled, event.signals)
			}
			// Unrewritten path: the same part in a body the rewriter
			// declines forwards byte for byte and records the same signal.
			declined := []byte(headers + content)
			w, event = honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: bytes.NewReader(declined), headers: map[string]string{"Content-Type": "multipart/form-data; boundary=b"}})
			if w.Code != http.StatusOK || event.blocked {
				t.Fatalf("%s declined: code=%d blocked=%v", label, w.Code, event.blocked)
			}
			if !bytes.Equal(received, declined) {
				t.Fatalf("%s declined: body must forward byte for byte, got %d bytes", label, len(received))
			}
			if containsSignal(event.signals, "honeypot_field") != filled {
				t.Fatalf("%s declined: signal=%v, want %v (signals %v)", label, containsSignal(event.signals, "honeypot_field"), filled, event.signals)
			}
		}
	}
	// A part filename equal to the field name does not record the signal on
	// either path.
	for _, body := range [][]byte{
		[]byte("--b\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"" + name + "\"\r\n\r\nbot\r\n--b--\r\n"),
		[]byte("--b\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"" + name + "\"\r\n\r\nbot\r\n"),
	} {
		w, event := honeypotProbe(t, a, honeypotCall{method: http.MethodPost, target: "/contact", body: bytes.NewReader(body), headers: map[string]string{"Content-Type": "multipart/form-data; boundary=b"}})
		if w.Code != http.StatusOK || containsSignal(event.signals, "honeypot_field") {
			t.Fatalf("filename spelling must not signal: code=%d signals=%v", w.Code, event.signals)
		}
	}
}

// TestHoneypotFieldUnrewrittenScanWorkBound pins that the read-only scan over
// an unrewritten form body stays linear: whatever the body's shape, it
// examines a bounded number of lines for the lines the body holds.
func TestHoneypotFieldUnrewrittenScanWorkBound(t *testing.T) {
	name := "website_abcdef"
	disposition := "Content-Disposition: form-data; name=\"" + name + "\"\r\n"
	shapes := []struct {
		label string
		body  []byte
		want  bool
	}{
		{"repeated filled parts", []byte(strings.Repeat("--b\r\n"+disposition+"\r\nbot\r\n", 4000)), true},
		{"repeated unfilled parts", []byte(strings.Repeat("--b\r\n"+disposition+"\r\n", 4000)), false},
		{"header lines without blank line", []byte(strings.Repeat(disposition, 20000)), false},
		{"parameter runs without framing", []byte(strings.Repeat(";name=\""+name+"\"", 40000)), false},
	}
	for _, shape := range shapes {
		var steps int
		got := formdataNameVisiblyFilled(shape.body, name, &steps)
		if got != shape.want {
			t.Fatalf("%s: signal=%v, want %v", shape.label, got, shape.want)
		}
		lines := bytes.Count(shape.body, []byte("\n")) + 1
		if steps == 0 {
			t.Fatalf("%s: scan recorded no work", shape.label)
		}
		if steps > 2*lines {
			t.Fatalf("%s: scan examined %d lines for a %d-line body", shape.label, steps, lines)
		}
	}
}
