package app

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// BenchmarkCanaryLookup measures the request-path canary stage at the
// supported ceiling: a compiled policy binding holding the 20-canary
// per-policy set and a request carrying 33 candidate strings across the
// Authorization header, other headers, cookies and a JSON body.
func BenchmarkCanaryLookup(b *testing.B) {
	set := make(map[[32]byte]canaryRef, canaryPerPolicyCap)
	for i := 0; i < canaryPerPolicyCap; i++ {
		value := "ak_live_benchmark_" + strconv.Itoa(i)
		set[sha256.Sum256([]byte(value))] = canaryRef{id: int64(i + 1), placement: "benchmark decoy"}
	}
	body := `{"password":"bench-body-0","token":"bench-body-1","nested":{"value":"bench-body-2","other":"bench-body-3"},"list":["bench-body-4","bench-body-5","bench-body-6","bench-body-7","bench-body-8","bench-body-9","bench-body-10","bench-body-11","bench-body-12"]}`
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.com/login", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer bench-auth-credential")
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i < 8; i++ {
		suffix := strconv.Itoa(i)
		r.Header.Set("X-Bench-"+suffix, "bench-header-"+suffix)
	}
	cookies := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		suffix := strconv.Itoa(i)
		cookies = append(cookies, "c"+suffix+"=bench-cookie-"+suffix)
	}
	r.Header.Set("Cookie", strings.Join(cookies, "; "))
	if candidates := canaryCandidates(r); len(candidates) != 33 {
		b.Fatalf("fixture carries %d candidates, want 33", len(candidates))
	}
	f := &requestFlow{selected: &compiledPolicyBinding{canaries: set}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f.r = r
		r.Body = io.NopCloser(strings.NewReader(body))
		f.signals = f.signals[:0]
		f.checkCanaryCredentials()
	}
}
