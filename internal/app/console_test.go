package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

const consoleTestIndex = `<!doctype html>
<html lang="en">
  <head>
    <link rel="stylesheet" href="/style.css" />
    <script type="module" src="/app.js"></script>
  </head>
  <body><div id="app"></div></body>
</html>`

func testConsole(t *testing.T, appJS, styleCSS string) *consoleServer {
	t.Helper()
	handler, err := newConsoleHandler(fstest.MapFS{
		"index.html": {Data: []byte(consoleTestIndex)},
		"app.js":     {Data: []byte(appJS)},
		"style.css":  {Data: []byte(styleCSS)},
		"help.html":  {Data: []byte("<html></html>")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func consoleDigest(content string) (string, string) {
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	return digest[:consoleHashLength], `"` + digest + `"`
}

func consoleGet(ctx context.Context, handler http.Handler, target string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestConsolePageAndAssetCaching(t *testing.T) {
	t.Parallel()
	const appJS = "console.log('one');\n"
	const styleCSS = "body { color: black; }\n"
	handler := testConsole(t, appJS, styleCSS)
	appHash, appETag := consoleDigest(appJS)
	styleHash, styleETag := consoleDigest(styleCSS)
	appPath := "/static/" + appHash + "/app.js"
	stylePath := "/static/" + styleHash + "/style.css"

	page := consoleGet(t.Context(), handler, "/", nil)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-cache" || page.Header().Get("ETag") == "" || page.Header().Get("Last-Modified") != "" {
		t.Fatalf("page status=%d headers=%v", page.Code, page.Header())
	}
	if !strings.Contains(page.Body.String(), `href="`+stylePath+`"`) || !strings.Contains(page.Body.String(), `src="`+appPath+`"`) {
		t.Fatalf("page does not use content-hash asset paths: %s", page.Body.String())
	}
	pageETag := page.Header().Get("ETag")
	if got := consoleGet(t.Context(), handler, "/", map[string]string{"If-None-Match": pageETag}); got.Code != http.StatusNotModified || got.Body.Len() != 0 {
		t.Fatalf("page conditional status=%d body=%q", got.Code, got.Body.String())
	}
	if got := consoleGet(t.Context(), handler, "/", map[string]string{"If-None-Match": `"other"`}); got.Code != http.StatusOK {
		t.Fatalf("page with stale validator status=%d", got.Code)
	}
	if index := consoleGet(t.Context(), handler, "/index.html", nil); index.Code != http.StatusOK || index.Body.String() != page.Body.String() {
		t.Fatalf("/index.html status=%d body=%q", index.Code, index.Body.String())
	}

	for name, tc := range map[string]struct {
		path, content, etag string
	}{
		"plain app.js":    {"/app.js", appJS, appETag},
		"plain style.css": {"/style.css", styleCSS, styleETag},
		"plain help.html": {"/help.html", "<html></html>", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := consoleGet(t.Context(), handler, tc.path, nil)
			if got.Code != http.StatusOK || got.Body.String() != tc.content {
				t.Fatalf("status=%d body=%q", got.Code, got.Body.String())
			}
			if got.Header().Get("Cache-Control") != "no-cache" || got.Header().Get("ETag") == "" || got.Header().Get("Last-Modified") != "" {
				t.Fatalf("headers=%v", got.Header())
			}
			if tc.etag != "" && got.Header().Get("ETag") != tc.etag {
				t.Fatalf("etag=%q want %q", got.Header().Get("ETag"), tc.etag)
			}
			conditional := consoleGet(t.Context(), handler, tc.path, map[string]string{"If-None-Match": got.Header().Get("ETag")})
			if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
				t.Fatalf("conditional status=%d body=%q", conditional.Code, conditional.Body.String())
			}
		})
	}

	for name, tc := range map[string]struct {
		path, content, etag string
	}{
		"app.js":    {appPath, appJS, appETag},
		"style.css": {stylePath, styleCSS, styleETag},
	} {
		t.Run("hashed "+name, func(t *testing.T) {
			got := consoleGet(t.Context(), handler, tc.path, nil)
			if got.Code != http.StatusOK || got.Body.String() != tc.content {
				t.Fatalf("status=%d body=%q", got.Code, got.Body.String())
			}
			if got.Header().Get("Cache-Control") != consoleAssetCache || got.Header().Get("ETag") != tc.etag || got.Header().Get("Last-Modified") != "" {
				t.Fatalf("headers=%v", got.Header())
			}
			conditional := consoleGet(t.Context(), handler, tc.path, map[string]string{"If-None-Match": tc.etag})
			if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
				t.Fatalf("conditional status=%d body=%q", conditional.Code, conditional.Body.String())
			}
		})
	}

	for _, target := range []string{"/static/0000000000000000/app.js", "/static/" + appHash + "/style.css", "/static/" + appHash + "/index.html", "/missing", "/static/" + appHash + "/../app.js"} {
		if got := consoleGet(t.Context(), handler, target, nil); got.Code != http.StatusNotFound {
			t.Errorf("%s: status=%d", target, got.Code)
		}
	}
}

func TestConsoleContentHashAddressChanges(t *testing.T) {
	t.Parallel()
	pageURLs := regexp.MustCompile(`/static/[0-9a-f]+/(?:app\.js|style\.css)`)
	addresses := func(handler *consoleServer) (string, string, string) {
		page := consoleGet(t.Context(), handler, "/", nil)
		if page.Code != http.StatusOK {
			t.Fatalf("page status=%d", page.Code)
		}
		urls := pageURLs.FindAllString(page.Body.String(), -1)
		if len(urls) != 2 {
			t.Fatalf("page urls=%v body=%s", urls, page.Body.String())
		}
		app, style := "", ""
		for _, u := range urls {
			if strings.HasSuffix(u, "/app.js") {
				app = u
			} else {
				style = u
			}
		}
		return app, style, page.Header().Get("ETag")
	}

	first := testConsole(t, "app one", "style one")
	appOne, styleOne, etagOne := addresses(first)
	second := testConsole(t, "app two", "style one")
	appTwo, styleTwo, etagTwo := addresses(second)
	if appOne == appTwo || styleOne != styleTwo {
		t.Fatalf("app %q -> %q, style %q -> %q", appOne, appTwo, styleOne, styleTwo)
	}
	if etagOne == etagTwo {
		t.Fatal("page ETag did not change with a referenced asset")
	}
	third := testConsole(t, "app two", "style two")
	_, styleThree, _ := addresses(third)
	if styleThree == styleTwo {
		t.Fatalf("style address did not change: %q", styleThree)
	}
}

func TestConsoleHandlerRejectsIncompleteAssets(t *testing.T) {
	t.Parallel()
	cases := map[string]fstest.MapFS{
		"missing index": {"app.js": {Data: []byte("x")}, "style.css": {Data: []byte("y")}},
		"missing app":   {"index.html": {Data: []byte(consoleTestIndex)}, "style.css": {Data: []byte("y")}},
		"missing style": {"index.html": {Data: []byte(consoleTestIndex)}, "app.js": {Data: []byte("x")}},
		"missing link":  {"index.html": {Data: []byte("<html></html>")}, "app.js": {Data: []byte("x")}, "style.css": {Data: []byte("y")}},
	}
	for name, fsys := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := newConsoleHandler(fsys); err == nil {
				t.Fatal("accepted incomplete console assets")
			}
		})
	}
}

func TestManagementConsoleKeepsSecurityHeaders(t *testing.T) {
	t.Parallel()
	const csp = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	handler := (&App{}).Management()
	page := consoleGet(t.Context(), handler, "/", nil)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-cache" || page.Header().Get("ETag") == "" {
		t.Fatalf("page status=%d headers=%v", page.Code, page.Header())
	}
	for name, value := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": csp,
	} {
		if got := page.Header().Get(name); got != value {
			t.Errorf("%s=%q want %q", name, got, value)
		}
	}
	assetPath := regexp.MustCompile(`/static/[0-9a-f]+/app\.js`).FindString(page.Body.String())
	notModified := consoleGet(t.Context(), handler, "/", map[string]string{"If-None-Match": page.Header().Get("ETag")})
	if notModified.Code != http.StatusNotModified || notModified.Header().Get("Content-Security-Policy") != csp {
		t.Fatalf("304 status=%d headers=%v", notModified.Code, notModified.Header())
	}
	if assetPath == "" {
		// A source copy without the generated dashboard serves the placeholder page.
		if !strings.Contains(page.Body.String(), "make dashboard") {
			t.Fatalf("page has no hashed app.js and is not the placeholder: %s", page.Body.String())
		}
		link := regexp.MustCompile(`<link rel="stylesheet" href="([^"]+\.css)"`).FindStringSubmatch(page.Body.String())
		if len(link) != 2 {
			t.Fatalf("placeholder page has no same-origin stylesheet: %s", page.Body.String())
		}
		stylePath := link[1]
		if !strings.HasPrefix(stylePath, "/") {
			stylePath = "/" + stylePath
		}
		style := consoleGet(t.Context(), handler, stylePath, nil)
		if style.Code != http.StatusOK || style.Header().Get("Cache-Control") != consolePageCache || style.Header().Get("Content-Security-Policy") != csp {
			t.Fatalf("placeholder stylesheet %s status=%d headers=%v", stylePath, style.Code, style.Header())
		}
		return
	}
	asset := consoleGet(t.Context(), handler, assetPath, nil)
	if asset.Code != http.StatusOK || asset.Header().Get("Cache-Control") != consoleAssetCache || asset.Header().Get("ETag") == "" {
		t.Fatalf("asset status=%d headers=%v", asset.Code, asset.Header())
	}
	if asset.Header().Get("Content-Security-Policy") != csp || asset.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("asset lost security headers: %v", asset.Header())
	}
	plain := consoleGet(t.Context(), handler, "/app.js", nil)
	if plain.Code != http.StatusOK || plain.Header().Get("Cache-Control") != "no-cache" || plain.Header().Get("ETag") != asset.Header().Get("ETag") {
		t.Fatalf("plain asset status=%d headers=%v", plain.Code, plain.Header())
	}
}

func TestConsoleServesPlaceholderUntilDashboardIsBuilt(t *testing.T) {
	t.Parallel()
	const placeholder = `<!doctype html><html><body><p>Run <code>make dashboard</code> to build the dashboard.</p></body></html>`
	const placeholderStyle = "body { margin: 0; }"
	handler, err := newConsoleHandler(fstest.MapFS{
		consolePlaceholder:    {Data: []byte(placeholder)},
		consolePlaceholderCSS: {Data: []byte(placeholderStyle)},
	})
	if err != nil {
		t.Fatalf("placeholder assets rejected: %v", err)
	}
	for _, target := range []string{"/", "/index.html"} {
		page := consoleGet(t.Context(), handler, target, nil)
		if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != consolePageCache || page.Header().Get("ETag") == "" {
			t.Fatalf("%s: status=%d headers=%v", target, page.Code, page.Header())
		}
		if page.Body.String() != placeholder {
			t.Fatalf("%s body=%q", target, page.Body.String())
		}
	}
	page := consoleGet(t.Context(), handler, "/", nil)
	conditional := consoleGet(t.Context(), handler, "/", map[string]string{"If-None-Match": page.Header().Get("ETag")})
	if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
		t.Fatalf("placeholder conditional status=%d body=%q", conditional.Code, conditional.Body.String())
	}
	style := consoleGet(t.Context(), handler, "/"+consolePlaceholderCSS, nil)
	if style.Code != http.StatusOK || style.Header().Get("Cache-Control") != consolePageCache || style.Header().Get("ETag") == "" {
		t.Fatalf("placeholder style status=%d headers=%v", style.Code, style.Header())
	}
	if style.Body.String() != placeholderStyle {
		t.Fatalf("placeholder style body=%q", style.Body.String())
	}
	for _, target := range []string{"/placeholder.html", "/app.js", "/style.css", "/static/0000000000000000/app.js"} {
		if got := consoleGet(t.Context(), handler, target, nil); got.Code != http.StatusNotFound {
			t.Errorf("%s: status=%d", target, got.Code)
		}
	}
}

func TestConsoleBuiltAssetsWinOverCommittedPlaceholder(t *testing.T) {
	t.Parallel()
	handler, err := newConsoleHandler(fstest.MapFS{
		consoleIndex:          {Data: []byte(consoleTestIndex)},
		"app.js":              {Data: []byte("console.log('built');\n")},
		"style.css":           {Data: []byte("body { color: black; }\n")},
		consolePlaceholder:    {Data: []byte("<!doctype html><title>placeholder</title>")},
		consolePlaceholderCSS: {Data: []byte("body { margin: 0; }")},
	})
	if err != nil {
		t.Fatalf("built assets with the placeholder files rejected: %v", err)
	}
	page := consoleGet(t.Context(), handler, "/", nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "/static/") || strings.Contains(page.Body.String(), "placeholder") {
		t.Fatalf("built page status=%d body=%s", page.Code, page.Body.String())
	}
	for _, target := range []string{"/placeholder.html", "/" + consolePlaceholderCSS} {
		if got := consoleGet(t.Context(), handler, target, nil); got.Code != http.StatusNotFound {
			t.Fatalf("%s served beside built assets: status=%d", target, got.Code)
		}
	}
}
