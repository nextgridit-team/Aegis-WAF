package app

import (
	"net/http"
	"net/netip"
	"testing"
)

// BenchmarkDeclarationWaiver measures the declaration waiver step (#230): a
// request whose declared field matches rules the content type waives, with the
// declaration set attached per request, so the per-match declaration
// bookkeeping stays measured beside BenchmarkProseConfirmation.
func BenchmarkDeclarationWaiver(b *testing.B) {
	declarations := []fieldDeclaration{
		{PathPrefix: "/kb/articles", Location: "form", FieldName: "body", ContentType: "markdown"},
		{PathPrefix: "/projects/12/snippets", Location: "json", FieldName: "content", ContentType: "shell"},
	}
	arms := []struct {
		name  string
		build func() *http.Request
	}{
		{"form", func() *http.Request {
			return proseRequest("POST", "/kb/articles/draft", richTextMarkdownBody)
		}},
		{"json", func() *http.Request {
			return jsonRequest("/projects/12/snippets", declarationShellBody)
		}},
	}
	a, runtime, options := richTextRuntime(b, "block")
	ip := netip.MustParseAddr("203.0.113.4")
	// inspect mirrors declared() and closes the request body the way the proxy
	// does: a buffered body holds its inspection slot until the body is closed,
	// so without this the 64-slot test pool runs dry and later calls fail closed.
	inspect := func(b *testing.B, build func() *http.Request) (managedSignatureResult, bool, int) {
		b.Helper()
		r := build()
		r = r.WithContext(withDeclarationWaivers(r.Context(), effectiveDeclarationWaivers(options, declarations, r.URL.Path)))
		result, blocked, status := a.inspectManaged(runtime, options, r, ip, true)
		if e := r.Body.Close(); e != nil {
			b.Fatalf("close body: %v", e)
		}
		return result, blocked, status
	}
	for _, arm := range arms {
		b.Run(arm.name, func(b *testing.B) {
			// Precondition: the arm's request matches rules its content type
			// waives, and the declaration set waives them.
			result, blocked, status := inspect(b, arm.build)
			if blocked || len(result.FieldDeclarationWaivers) == 0 {
				b.Fatalf("%s: declaration arm must waive matches: %d %+v", arm.name, status, result)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				inspect(b, arm.build)
			}
		})
	}
}
