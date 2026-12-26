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

func consoleGet(handler http.Handler, target string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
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

	page := consoleGet(handler, "/", nil)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-cache" || page.Header().Get("ETag") == "" || page.Header().Get("Last-Modified") != "" {
		t.Fatalf("page status=%d headers=%v", page.Code, page.Header())
	}
	if !strings.Contains(page.Body.String(), `href="`+stylePath+`"`) || !strings.Contains(page.Body.String(), `src="`+appPath+`"`) {
		t.Fatalf("page does not use content-hash asset paths: %s", page.Body.String())
	}
	pageETag := page.Header().Get("ETag")
	if got := consoleGet(handler, "/", map[string]string{"If-None-Match": pageETag}); got.Code != http.StatusNotModified || got.Body.Len() != 0 {
		t.Fatalf("page conditional status=%d body=%q", got.Code, got.Body.String())
	}
	if got := consoleGet(handler, "/", map[string]string{"If-None-Match": `"other"`}); got.Code != http.StatusOK {
		t.Fatalf("page with stale validator status=%d", got.Code)
	}
	if index := consoleGet(handler, "/index.html", nil); index.Code != http.StatusOK || index.Body.String() != page.Body.String() {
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
			got := consoleGet(handler, tc.path, nil)
			if got.Code != http.StatusOK || got.Body.String() != tc.content {
				t.Fatalf("status=%d body=%q", got.Code, got.Body.String())
			}
			if got.Header().Get("Cache-Control") != "no-cache" || got.Header().Get("ETag") == "" || got.Header().Get("Last-Modified") != "" {
				t.Fatalf("headers=%v", got.Header())
			}
			if tc.etag != "" && got.Header().Get("ETag") != tc.etag {
				t.Fatalf("etag=%q want %q", got.Header().Get("ETag"), tc.etag)
			}
			conditional := consoleGet(handler, tc.path, map[string]string{"If-None-Match": got.Header().Get("ETag")})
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
			got := consoleGet(handler, tc.path, nil)
			if got.Code != http.StatusOK || got.Body.String() != tc.content {
				t.Fatalf("status=%d body=%q", got.Code, got.Body.String())
			}
			if got.Header().Get("Cache-Control") != consoleAssetCache || got.Header().Get("ETag") != tc.etag || got.Header().Get("Last-Modified") != "" {
				t.Fatalf("headers=%v", got.Header())
			}
			conditional := consoleGet(handler, tc.path, map[string]string{"If-None-Match": tc.etag})
			if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
				t.Fatalf("conditional status=%d body=%q", conditional.Code, conditional.Body.String())
			}
		})
	}

	for _, target := range []string{"/static/0000000000000000/app.js", "/static/" + appHash + "/style.css", "/static/" + appHash + "/index.html", "/missing", "/static/" + appHash + "/../app.js"} {
		if got := consoleGet(handler, target, nil); got.Code != http.StatusNotFound {
			t.Errorf("%s: status=%d", target, got.Code)
		}
	}
}

func TestConsoleContentHashAddressChanges(t *testing.T) {
	t.Parallel()
	pageURLs := regexp.MustCompile(`/static/[0-9a-f]+/(?:app\.js|style\.css)`)
	addresses := func(handler *consoleServer) (string, string, string) {
		page := consoleGet(handler, "/", nil)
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
	page := consoleGet(handler, "/", nil)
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
	if assetPath == "" {
		t.Fatalf("page has no hashed app.js: %s", page.Body.String())
	}
	asset := consoleGet(handler, assetPath, nil)
	if asset.Code != http.StatusOK || asset.Header().Get("Cache-Control") != consoleAssetCache || asset.Header().Get("ETag") == "" {
		t.Fatalf("asset status=%d headers=%v", asset.Code, asset.Header())
	}
	if asset.Header().Get("Content-Security-Policy") != csp || asset.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("asset lost security headers: %v", asset.Header())
	}
	plain := consoleGet(handler, "/app.js", nil)
	if plain.Code != http.StatusOK || plain.Header().Get("Cache-Control") != "no-cache" || plain.Header().Get("ETag") != asset.Header().Get("ETag") {
		t.Fatalf("plain asset status=%d headers=%v", plain.Code, plain.Header())
	}
	notModified := consoleGet(handler, "/", map[string]string{"If-None-Match": page.Header().Get("ETag")})
	if notModified.Code != http.StatusNotModified || notModified.Header().Get("Content-Security-Policy") != csp {
		t.Fatalf("304 status=%d headers=%v", notModified.Code, notModified.Header())
	}
}
