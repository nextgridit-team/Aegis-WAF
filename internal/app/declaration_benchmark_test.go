package app

import (
	"net/http"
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
	for _, arm := range arms {
		b.Run(arm.name, func(b *testing.B) {
			// Precondition: the arm's request matches rules its content type
			// waives, and the declaration set waives them.
			result, blocked, status := a.declared(b, runtime, options, declarations, arm.build())
			if blocked || len(result.FieldDeclarationWaivers) == 0 {
				b.Fatalf("%s: declaration arm must waive matches: %d %+v", arm.name, status, result)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a.declared(b, runtime, options, declarations, arm.build())
			}
		})
	}
}
