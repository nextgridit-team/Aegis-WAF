package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/html"
)

const hiddenLinkTestHTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Page</title></head>
<body>
<main><p>Ordinary page.</p></main>
</body>
</html>
`

// writeTestString writes body bytes to a test response handler and reports a
// write failure instead of discarding it.
func writeTestString(t testing.TB, w http.ResponseWriter, value string) {
	t.Helper()
	if _, e := io.WriteString(w, value); e != nil {
		t.Errorf("write test body: %v", e)
	}
}

// writeTestBytes writes body bytes to a test response handler and reports a
// write failure instead of discarding it.
func writeTestBytes(t testing.TB, w http.ResponseWriter, value []byte) {
	t.Helper()
	if _, e := w.Write(value); e != nil {
		t.Errorf("write test body: %v", e)
	}
}

// hiddenLinkApp builds an app fixture routing managed.test to upstreamURL with
// a policy that carries the compiled hidden-link option and managed-signature
// options. The site uses the given traffic profile.
func hiddenLinkApp(t testing.TB, upstreamURL string, link *compiledHiddenLink, options managedSignatureOptions, profile string) *App {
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
	policy.hiddenLink = link
	options, e = normalizeManagedSignatures(options)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 1024), cfg: Config{Key: []byte("hidden-link-test-installation-key")}}
	site := Site{ID: 1, Name: "Hidden", Hostnames: []string{"managed.test"}, Upstream: upstreamURL, TrafficProfile: profile}
	s := &snapshot{routes: map[string]*route{"managed.test": {site: site, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "Hidden", Priority: 10000, Protection: policy, ManagedOptions: options}}}}
	a.active.Store(s)
	return a
}

// hiddenLinkRequest drives one request through Public and returns the recorder
// after draining its access row.
func hiddenLinkRequest(t testing.TB, a *App, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, "http://managed.test"+path, nil)
	r.Host = "managed.test"
	r.Header.Set("User-Agent", "browser")
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case <-a.access:
	case <-time.After(time.Second):
		t.Fatal("missing access event")
	}
	return w
}

// hiddenLinkRoutes compiles the root-page hidden-link route used by the
// request-path fixtures.
func hiddenLinkRoutes(t testing.TB) *compiledHiddenLink {
	t.Helper()
	normalized, e := normalizeHiddenLinkRoute("/", "exact")
	if e != nil {
		t.Fatal(e)
	}
	return &compiledHiddenLink{Routes: []compiledLinkRoute{{Pattern: normalized.PathPattern, Exact: true}}}
}

// TestHiddenLinkInjectionCore pins the happy path: a complete UTF-8 text/html
// 200 GET on a selected route receives one hidden link before the last
// </body>, with honest Content-Length and a weak ETag.
func TestHiddenLinkInjectionCore(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		writeTestString(t, w, hiddenLinkTestHTML)
	}))
	defer up.Close()
	a := hiddenLinkApp(t, up.URL, hiddenLinkRoutes(t), managedSignatureOptions{}, "web")
	w := hiddenLinkRequest(t, a, http.MethodGet, "/", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	href := a.hiddenLinkPath()
	link := string(hiddenLinkMarkup(href))
	if !strings.Contains(body, link) {
		t.Fatalf("hidden link missing from page: %s", body)
	}
	if !strings.Contains(body, link+"</body>") {
		t.Fatalf("link must sit directly before </body>: %s", body)
	}
	if got := w.Header().Get("Content-Length"); got != fmt.Sprint(len(body)) {
		t.Fatalf("Content-Length = %q, want %d", got, len(body))
	}
	if got := w.Header().Get("ETag"); got != `W/"v1"` {
		t.Fatalf("ETag = %q, want weak", got)
	}
}

// TestHiddenLinkOptionOffIsByteIdentical proves that with the option off the
// response bytes and headers are exactly the upstream's.
func TestHiddenLinkOptionOffIsByteIdentical(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		writeTestString(t, w, hiddenLinkTestHTML)
	}))
	defer up.Close()
	a := hiddenLinkApp(t, up.URL, nil, managedSignatureOptions{}, "web")
	w := hiddenLinkRequest(t, a, http.MethodGet, "/", nil)
	if w.Code != http.StatusOK || w.Body.String() != hiddenLinkTestHTML {
		t.Fatalf("option off changed bytes: %d %q", w.Code, w.Body.String())
	}
	if w.Header().Get("ETag") != `"v1"` || w.Header().Get("Content-Length") != fmt.Sprint(len(hiddenLinkTestHTML)) {
		t.Fatalf("option off changed headers: %v", w.Header())
	}
}

// TestHiddenLinkIneligibleResponsesPassThrough pins the pass-through list:
// non-HTML, non-200, non-GET, compressed, streamed, partial, download,
// no-transform, digest/signature-protected, non-UTF-8 and oversized pages are
// byte-identical with their headers untouched.
func TestHiddenLinkIneligibleResponsesPassThrough(t *testing.T) {
	gzipped := func() []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		if _, e := io.WriteString(z, hiddenLinkTestHTML); e != nil {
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
		{name: "route mismatch", method: http.MethodGet, path: "/other", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML)},
		{name: "not found", method: http.MethodGet, path: "/", status: 404, contentType: "text/html", body: []byte(hiddenLinkTestHTML)},
		{name: "post", method: http.MethodPost, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML)},
		{name: "plain", method: http.MethodGet, path: "/", status: 200, contentType: "text/plain", body: []byte(hiddenLinkTestHTML)},
		{name: "json", method: http.MethodGet, path: "/", status: 200, contentType: "application/json", body: []byte(`{"html":"</body>"}`)},
		{name: "iso charset", method: http.MethodGet, path: "/", status: 200, contentType: "text/html; charset=iso-8859-1", body: []byte(hiddenLinkTestHTML)},
		{name: "invalid utf8", method: http.MethodGet, path: "/", status: 200, contentType: "text/html; charset=utf-8", body: []byte("<html><body>\xff</body></html>")},
		{name: "gzip", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", encoding: "gzip", body: gzipped, accept: "gzip"},
		{name: "br", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", encoding: "br", body: []byte("compressed"), accept: "br"},
		{name: "streaming profile", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML), profile: "streaming"},
		{name: "partial status", method: http.MethodGet, path: "/", status: 206, contentType: "text/html", body: []byte(hiddenLinkTestHTML)},
		{name: "content range", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML), extraHeaders: map[string]string{"Content-Range": "bytes 0-10/20"}},
		{name: "download", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML), extraHeaders: map[string]string{"Content-Disposition": "attachment; filename=page.html"}},
		{name: "no-transform", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML), extraHeaders: map[string]string{"Cache-Control": "public, no-transform"}},
		{name: "digest", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML), extraHeaders: map[string]string{"Digest": "sha-256=abc"}},
		{name: "content digest", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML), extraHeaders: map[string]string{"Content-Digest": "sha-256=:abc:"}},
		{name: "repr digest", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML), extraHeaders: map[string]string{"Repr-Digest": "sha-256=:abc:"}},
		{name: "signature", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte(hiddenLinkTestHTML), extraHeaders: map[string]string{"Signature": "sig1=:abc:"}},
		{name: "oversized", method: http.MethodGet, path: "/", status: 200, contentType: "text/html", body: []byte("<html><body>" + strings.Repeat("a", 5000) + "</body></html>"), limit: 4096},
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
			link := hiddenLinkRoutes(t)
			options := managedSignatureOptions{}
			if test.limit > 0 {
				options.ResponseBodyLimit = test.limit
			}
			a := hiddenLinkApp(t, up.URL, link, options, test.profile)
			headers := map[string]string{}
			if test.accept != "" {
				headers["Accept-Encoding"] = test.accept
			}
			w := hiddenLinkRequest(t, a, test.method, test.path, headers)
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

// TestHiddenLinkChunkedAndOverLimitReplay pins unknown-length (chunked)
// answers: one within the limit receives the link and a Content-Length, and
// one over the limit is replayed byte-identical.
func TestHiddenLinkChunkedAndOverLimitReplay(t *testing.T) {
	for _, test := range []struct {
		name   string
		body   string
		limit  int
		inject bool
	}{
		{name: "chunked injected", body: hiddenLinkTestHTML, limit: 256 << 10, inject: true},
		{name: "chunked oversized", body: "<html><body>" + strings.Repeat("a", 5000) + "</body></html>", limit: 4096, inject: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				http.NewResponseController(w).Flush()
				writeTestString(t, w, test.body)
			}))
			defer up.Close()
			a := hiddenLinkApp(t, up.URL, hiddenLinkRoutes(t), managedSignatureOptions{ResponseBodyLimit: test.limit}, "web")
			w := hiddenLinkRequest(t, a, http.MethodGet, "/", nil)
			if !test.inject {
				if w.Body.String() != test.body {
					t.Fatalf("oversized chunked response changed: got %d bytes want %d", w.Body.Len(), len(test.body))
				}
				return
			}
			if !strings.Contains(w.Body.String(), a.hiddenLinkPath()) {
				t.Fatalf("chunked page missing link: %s", w.Body.String())
			}
			if w.Header().Get("Content-Length") != fmt.Sprint(w.Body.Len()) {
				t.Fatalf("Content-Length = %q, want %d", w.Header().Get("Content-Length"), w.Body.Len())
			}
		})
	}
}

// TestHiddenLinkPlacementSkipsScriptCommentTemplate pins the </body> scanner:
// the link goes before the last real closing body tag, ignoring body strings
// inside scripts, comments, templates and attributes; uncertain pages stay.
func TestHiddenLinkPlacementSkipsScriptCommentTemplate(t *testing.T) {
	body := `<!doctype html><html><body>
<script>var close = "</body>";</script>
<!-- </body> -->
<template><body></body></template>
<div data-x="</body>">x</div>
<p>end</p>
</body ></html>`
	updated, ok := injectHiddenLink([]byte(body), "/_aegis/link/x")
	if !ok {
		t.Fatal("certain page must be injected")
	}
	link := string(hiddenLinkMarkup("/_aegis/link/x"))
	if !strings.Contains(string(updated), link+"</body >") {
		t.Fatalf("link not before the real last </body>: %s", updated)
	}
	if strings.Index(string(updated), link) < strings.Index(string(updated), "<template>") {
		t.Fatal("link must follow the template")
	}
	uncertain := []string{
		"<html><body><p>no closing body</p></html>",
		"<html><body><!-- unclosed </body></html>",
		"<html><body><script>unclosed </body></html>",
		"<html><body><template><div></body></html>",
		"<html><body><script>\"</body>\"</script></html>",
		"<html><body><p>x</p><plaintext></body></html>",
		"<html><body><p>x</p><PLAINTEXT></body></html>",
	}
	for _, page := range uncertain {
		if _, ok := injectHiddenLink([]byte(page), "/_aegis/link/x"); ok {
			t.Fatalf("uncertain page must stay unchanged: %q", page)
		}
	}
	casePage := "<html><BODY><p>x</p></BODY></html>"
	updated, ok = injectHiddenLink([]byte(casePage), "/_aegis/link/x")
	if !ok || !strings.Contains(string(updated), link+"</BODY>") {
		t.Fatalf("case-insensitive closing body not handled: %q", updated)
	}
}

// TestHiddenLinkHeadersHonest pins Content-Length replacement, strong-to-weak
// ETag, unchanged weak ETag and conditional request handling.
func TestHiddenLinkHeadersHonest(t *testing.T) {
	for _, etag := range []string{`"strong"`, `W/"weak"`} {
		t.Run(strings.Trim(etag, `"W/`), func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("If-None-Match") == `W/"strong"` || r.Header.Get("If-None-Match") == `W/"weak"` {
					w.Header().Set("ETag", etag)
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("ETag", etag)
				writeTestString(t, w, hiddenLinkTestHTML)
			}))
			defer up.Close()
			a := hiddenLinkApp(t, up.URL, hiddenLinkRoutes(t), managedSignatureOptions{}, "web")
			w := hiddenLinkRequest(t, a, http.MethodGet, "/", nil)
			want := etag
			if !strings.HasPrefix(etag, "W/") {
				want = "W/" + etag
			}
			if got := w.Header().Get("ETag"); got != want {
				t.Fatalf("ETag = %q, want %q", got, want)
			}
			conditional := hiddenLinkRequest(t, a, http.MethodGet, "/", map[string]string{"If-None-Match": want})
			if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
				t.Fatalf("conditional response = %d %q", conditional.Code, conditional.Body.String())
			}
		})
	}
}

// TestHiddenLinkAccessibility pins that the injected link is hidden from
// assistive technology and carries no inline script or style.
func TestHiddenLinkAccessibility(t *testing.T) {
	updated, ok := injectHiddenLink([]byte(hiddenLinkTestHTML), "/_aegis/link/token")
	if !ok {
		t.Fatal("eligible page was not injected")
	}
	doc, e := html.Parse(bytes.NewReader(updated))
	if e != nil {
		t.Fatal(e)
	}
	var anchor *html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "a" {
			anchor = node
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if anchor == nil {
		t.Fatal("injected link element missing")
	}
	attrs := map[string]string{}
	for _, attr := range anchor.Attr {
		attrs[attr.Key] = attr.Val
		if strings.HasPrefix(attr.Key, "on") || attr.Key == "style" {
			t.Fatalf("inline script or style attribute present: %q", attr.Key)
		}
	}
	if _, ok := attrs["hidden"]; !ok {
		t.Fatal("link needs the hidden attribute")
	}
	if attrs["aria-hidden"] != "true" || attrs["tabindex"] != "-1" || attrs["rel"] != "nofollow" {
		t.Fatalf("hidden/accessibility attributes incomplete: %v", attrs)
	}
	if attrs["href"] != "/_aegis/link/token" {
		t.Fatalf("href = %q", attrs["href"])
	}
	if strings.Contains(string(updated), "<script") || strings.Contains(string(updated), "style=") {
		t.Fatal("injection must not add inline script or style")
	}
}

// TestHiddenLinkValidationAndComposition pins option validation, unknown keys,
// cache validation, path stability and stacked-scope route composition.
func TestHiddenLinkValidationAndComposition(t *testing.T) {
	if link, e := normalizeHiddenLink(nil); e != nil || link != nil {
		t.Fatalf("absent option must be off: %+v %v", link, e)
	}
	if link, e := normalizeHiddenLink(&hiddenLinkSettingsInput{Routes: []hiddenLinkRouteInput{}}); e != nil || link != nil {
		t.Fatalf("empty route list must be off: %+v %v", link, e)
	}
	if _, e := normalizeHiddenLink(&hiddenLinkSettingsInput{Routes: []hiddenLinkRouteInput{{PathPattern: "/", Match: "prefix"}}}); e == nil {
		t.Fatal("prefix / must be refused as the all-pages choice")
	}
	if link, e := normalizeHiddenLink(&hiddenLinkSettingsInput{Routes: []hiddenLinkRouteInput{{PathPattern: "/", Match: "exact"}}}); e != nil || len(link.Routes) != 1 {
		t.Fatalf("exact / must be accepted: %+v %v", link, e)
	}
	if _, e := normalizeHiddenLink(&hiddenLinkSettingsInput{Routes: []hiddenLinkRouteInput{{PathPattern: "/a", Match: "glob"}}}); e == nil {
		t.Fatal("unknown match mode must be refused")
	}
	if _, e := normalizeHiddenLink(&hiddenLinkSettingsInput{Routes: []hiddenLinkRouteInput{{PathPattern: "relative"}}}); e == nil {
		t.Fatal("relative route must be refused")
	}
	tooMany := make([]hiddenLinkRouteInput, maxHiddenLinkRoutes+1)
	for i := range tooMany {
		tooMany[i] = hiddenLinkRouteInput{PathPattern: fmt.Sprintf("/p%d", i)}
	}
	if _, e := normalizeHiddenLink(&hiddenLinkSettingsInput{Routes: tooMany}); e == nil {
		t.Fatal("route cap must be enforced")
	}
	if e := rejectUnknownHiddenLinkKeys([]byte(`{"routes":[],"extra":1}`)); e == nil || !strings.Contains(e.Error(), `unknown key "extra"`) {
		t.Fatalf("unknown hidden_link key not named: %v", e)
	}
	if e := rejectUnknownHiddenLinkKeys([]byte(`{"routes":[{"path_pattern":"/a","extra":1}]}`)); e == nil || !strings.Contains(e.Error(), `unknown key "extra"`) {
		t.Fatalf("unknown route key not named: %v", e)
	}
	settings, e := normalizeDeception(&deceptionSettingsInput{HiddenLink: &hiddenLinkSettingsInput{Routes: []hiddenLinkRouteInput{{PathPattern: "/docs/"}}}})
	if e != nil || settings.HiddenLink == nil || settings.HiddenLink.Routes[0].PathPattern != "/docs/" || settings.HiddenLink.Routes[0].Match != "prefix" {
		t.Fatalf("hidden_link-only deception did not normalize: %+v %v", settings, e)
	}
	if _, _, _, hidden, _, e := compileDeception(settings); e != nil || hidden == nil || len(hidden.Routes) != 1 {
		t.Fatalf("hidden_link-only deception did not compile: %+v %v", hidden, e)
	}
	if _, e := validateCachedHiddenLink(&compiledHiddenLink{Routes: []compiledLinkRoute{{Pattern: "/", Exact: false}}}); e == nil {
		t.Fatal("cached all-pages prefix must be refused")
	}
	if _, e := validateCachedHiddenLink(&compiledHiddenLink{Routes: []compiledLinkRoute{{Pattern: "bad"}}}); e == nil {
		t.Fatal("cached invalid route must be refused")
	}
	if _, e := validateCachedHiddenLink(&compiledHiddenLink{Routes: []compiledLinkRoute{{Pattern: "/docs"}}}); e != nil {
		t.Fatal(e)
	}
	first := &hiddenLinkSettings{Routes: []hiddenLinkRoute{{PathPattern: "/lead", Match: "prefix"}}}
	second := &hiddenLinkSettings{Routes: []hiddenLinkRoute{{PathPattern: "/lead", Match: "prefix"}, {PathPattern: "/extra", Match: "exact"}}}
	composed, e := composeHiddenLink(first, second)
	if e != nil || len(composed.Routes) != 2 {
		t.Fatalf("composeHiddenLink = %+v %v", composed, e)
	}
	pathA := hiddenLinkPathFor([]byte("key-a"))
	pathB := hiddenLinkPathFor([]byte("key-b"))
	if pathA == pathB || !strings.HasPrefix(pathA, hiddenLinkPrefix) || hiddenLinkPathFor([]byte("key-a")) != pathA {
		t.Fatalf("hidden link path must be stable and per-installation: %q %q", pathA, pathB)
	}
}

// TestHiddenLinkOffLegitimateCorpus pins that the per-installation trap path
// cannot collide with any legitimate-corpus request path (the option adds no
// false positive for ordinary traffic).
func TestHiddenLinkOffLegitimateCorpus(t *testing.T) {
	raw, e := os.ReadFile("../../tests/efficacy/legit/corpus.json")
	if e != nil {
		t.Skipf("legitimate corpus unavailable: %v", e)
	}
	var corpus struct {
		Requests []struct {
			Path string `json:"path"`
		} `json:"requests"`
	}
	if e := json.Unmarshal(raw, &corpus); e != nil {
		t.Fatal(e)
	}
	paths := map[string]bool{}
	for _, request := range corpus.Requests {
		paths[strings.SplitN(request.Path, "?", 2)[0]] = true
	}
	digest := sha256.Sum256([]byte("hidden-link-corpus-probe"))
	for _, key := range [][]byte{digest[:], []byte("installation-key-two")} {
		path := hiddenLinkPathFor(key)
		if paths[path] {
			t.Fatalf("generated hidden link path %q collides with the legitimate corpus", path)
		}
	}
}

// TestHiddenLinkVisitAddsRiskOnly drives a real replica: a page carries the
// link, a visit to that link never forwards upstream, records trap_path without
// blocking, and scores client risk by the trap weight only.
func TestHiddenLinkVisitAddsRiskOnly(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	var upstreamHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, hiddenLinkTestHTML)
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Link app", "hostnames": []string{"link.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	risk := map[string]any{"mode": "observe", "thresholds": map[string]any{"log": 8, "challenge": 25, "block": 50, "long_block": 100}}
	api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("Link policy", map[string]any{"deception": map[string]any{"hidden_link": map[string]any{"routes": []any{map[string]any{"path_pattern": "/page", "match": "exact"}}}}}, risk), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	w, _ := trapProbe(t, a, "link.test", "/page")
	if w.Code != http.StatusOK {
		t.Fatalf("page status = %d", w.Code)
	}
	body := w.Body.String()
	start := strings.Index(body, `href="`)
	if start < 0 {
		t.Fatalf("page carries no injected link: %s", body)
	}
	href := body[start+len(`href="`):]
	href = href[:strings.IndexByte(href, '"')]
	if !strings.HasPrefix(href, hiddenLinkPrefix) {
		t.Fatalf("injected href = %q", href)
	}
	w, event := trapProbe(t, a, "link.test", href)
	if w.Code != http.StatusNotFound || event.blocked {
		t.Fatalf("hidden link visit must be a non-blocking decoy: code=%d blocked=%v", w.Code, event.blocked)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("hidden link visit reached the upstream: hits=%d", upstreamHits.Load())
	}
	if !containsSignal(event.signals, "trap_path") || !containsSignal(event.signals, "risk_elevated") {
		t.Fatalf("hidden link visit must carry trap_path and risk_elevated: %v", event.signals)
	}
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 || listing.Clients[0].Contributions["trap_paths"].Count != 1 || listing.Clients[0].Score != 8 {
		t.Fatalf("hidden link visit risk record unexpected: %+v", listing.Clients)
	}
}

// TestHiddenLinkResponseInspectionSeesOriginalPage proves managed response
// inspection sees the application page before the link is added, and a block
// verdict answers without the link.
func TestHiddenLinkResponseInspectionSeesOriginalPage(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestString(t, w, "<html><body><p>"+sqlLeak+"</p></body></html>")
	}))
	defer up.Close()
	for _, mode := range []string{"observe", "block"} {
		t.Run(mode, func(t *testing.T) {
			a := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", ResponseMode: mode})
			s := a.active.Load()
			binding := &s.policyBindings[1][0]
			binding.Protection.hiddenLink = hiddenLinkRoutes(t)
			r := httptest.NewRequestWithContext(context.Background(), "GET", "http://managed.test/", nil)
			r.Header.Set("User-Agent", "browser")
			w := httptest.NewRecorder()
			a.Public(w, r)
			event := <-a.access
			if mode == "block" {
				if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), hiddenLinkPrefix) {
					t.Fatalf("blocked response must not carry the link: %d %s", w.Code, w.Body.String())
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
			if !strings.Contains(w.Body.String(), a.hiddenLinkPath()) {
				t.Fatalf("observe response missing the injected link: %s", w.Body.String())
			}
		})
	}
}

// TestHiddenLinkPolicyRoundTrip pins the API contract: hidden_link normalizes
// its route list, round-trips through the policy read view, an empty route
// list is the off state, and invalid forms are rejected by name.
func TestHiddenLinkPolicyRoundTrip(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Link RT app", "hostnames": []string{"linkrt.test"}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false}, 200))
	deception := map[string]any{"hidden_link": map[string]any{"routes": []any{map[string]any{"path_pattern": "/docs/"}, map[string]any{"path_pattern": "/", "match": "exact"}}}}
	spec := trapPolicySpec("Link RT policy", map[string]any{"deception": deception}, nil)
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
	if view == nil || view.Spec.Deception == nil || view.Spec.Deception.HiddenLink == nil || len(view.Spec.Deception.HiddenLink.Routes) != 2 {
		t.Fatalf("hidden_link did not round-trip: %+v", view)
	}
	first := view.Spec.Deception.HiddenLink.Routes[0]
	if first.PathPattern != "/docs/" || first.Match != "prefix" {
		t.Fatalf("route defaults not materialized: %+v", first)
	}
	second := view.Spec.Deception.HiddenLink.Routes[1]
	if second.PathPattern != "/" || second.Match != "exact" {
		t.Fatalf("exact root route not preserved: %+v", second)
	}
	for name, bad := range map[string]map[string]any{
		"unknown hidden_link key": {"hidden_link": map[string]any{"routes": []any{}, "surprise": true}},
		"unknown route key":       {"hidden_link": map[string]any{"routes": []any{map[string]any{"path_pattern": "/docs", "surprise": true}}}},
		"all pages prefix":        {"hidden_link": map[string]any{"routes": []any{map[string]any{"path_pattern": "/"}}}},
		"relative route":          {"hidden_link": map[string]any{"routes": []any{map[string]any{"path_pattern": "docs"}}}},
		"bad route match":         {"hidden_link": map[string]any{"routes": []any{map[string]any{"path_pattern": "/docs", "match": "glob"}}}},
	} {
		body := map[string]any{"revision": view.Revision, "spec": trapPolicySpec("Link RT policy", map[string]any{"deception": bad}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}
		api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), body, 400)
		t.Logf("%s: rejected as expected", name)
	}
	over := make([]any, maxHiddenLinkRoutes+1)
	for i := range over {
		over[i] = map[string]any{"path_pattern": fmt.Sprintf("/p%d", i)}
	}
	body := map[string]any{"revision": view.Revision, "spec": trapPolicySpec("Link RT policy", map[string]any{"deception": map[string]any{"hidden_link": map[string]any{"routes": over}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), body, 400)
	// An empty route list is the off state the editor writes when the last
	// route is removed; with no other deception option the block is omitted.
	empty := map[string]any{"revision": view.Revision, "spec": trapPolicySpec("Link RT policy", map[string]any{"deception": map[string]any{"hidden_link": map[string]any{"routes": []any{}}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), empty, 200)
	stored = nil
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	for i := range stored {
		if stored[i].ID == policy && stored[i].Spec.Deception != nil && stored[i].Spec.Deception.HiddenLink != nil {
			t.Fatalf("empty hidden_link list must compose to off: %+v", stored[i].Spec.Deception.HiddenLink)
		}
	}
}

// TestHiddenLinkPreviewAgentsAreAllowListed pins that common link-preview and
// prefetch agents following the hidden link are not scored as trap hits.
func TestHiddenLinkPreviewAgentsAreAllowListed(t *testing.T) {
	for _, ua := range []string{"Slackbot-LinkExpanding 1.0", "facebookexternalhit/1.1", "WhatsApp/2.23"} {
		if !isLinkPreviewUserAgent(ua) {
			t.Fatalf("preview agent not allow-listed: %q", ua)
		}
	}
	for _, ua := range []string{"", "Mozilla/5.0 Chrome/144", "curl/8"} {
		if isLinkPreviewUserAgent(ua) {
			t.Fatalf("ordinary user agent allow-listed: %q", ua)
		}
	}
	var upstreamHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		writeTestString(t, w, "application")
	}))
	defer up.Close()
	a := hiddenLinkApp(t, up.URL, hiddenLinkRoutes(t), managedSignatureOptions{}, "web")
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://managed.test/"+a.hiddenLinkPath(), nil)
	r.Host = "managed.test"
	r.Header.Set("User-Agent", "Slackbot-LinkExpanding 1.0")
	w := httptest.NewRecorder()
	a.Public(w, r)
	event := <-a.access
	if w.Code != http.StatusOK || upstreamHits.Load() != 1 {
		t.Fatalf("preview agent visit must pass through: code=%d hits=%d", w.Code, upstreamHits.Load())
	}
	if containsSignal(event.signals, "trap_path") {
		t.Fatalf("preview agent visit must not score trap_path: %v", event.signals)
	}
}
