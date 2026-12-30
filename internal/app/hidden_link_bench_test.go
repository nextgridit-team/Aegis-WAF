package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// BenchmarkHiddenLinkPageLatency measures one complete gateway round trip for
// a small text/html page with the hidden-link option off and on, so the
// page-rewrite delay is the difference between the two sub-benchmarks.
func BenchmarkHiddenLinkPageLatency(b *testing.B) {
	page := "<!doctype html><html><head><title>Bench</title></head><body><main><h1>Page</h1><p>" +
		strings.Repeat("ordinary content ", 200) + "</p></main></body></html>"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeTestBytes(b, w, []byte(page))
	}))
	defer up.Close()
	for _, test := range []struct {
		name string
		link *compiledHiddenLink
	}{
		{"option_off", nil},
		{"option_on", &compiledHiddenLink{Routes: []compiledLinkRoute{{Pattern: "/", Exact: true}}}},
	} {
		b.Run(test.name, func(b *testing.B) {
			a := hiddenLinkApp(b, up.URL, test.link, managedSignatureOptions{}, "web")
			href := a.hiddenLinkPath()
			if test.link != nil {
				if updated, ok := injectHiddenLink([]byte(page), href); !ok || !strings.Contains(string(updated), href) {
					b.Fatal("benchmark fixture is not injectable")
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://managed.test/", nil)
				r.Host = "managed.test"
				r.Header.Set("User-Agent", "browser")
				w := httptest.NewRecorder()
				a.Public(w, r)
				event := <-a.access
				if w.Code != http.StatusOK || event.blocked {
					b.Fatalf("status=%d blocked=%v", w.Code, event.blocked)
				}
				if test.link != nil && !strings.Contains(w.Body.String(), href) {
					b.Fatal("injected link missing")
				}
				if test.link == nil && w.Body.String() != page {
					b.Fatal("option off changed page")
				}
			}
		})
	}
}
