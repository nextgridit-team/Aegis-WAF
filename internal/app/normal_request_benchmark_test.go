package app

import (
	"context"
	"net/netip"
	"testing"

	"github.com/nextgridit-team/Aegis-WAF/internal/loadtest"
)

// BenchmarkNormalRequests measures managed inspection of the four normal
// request types the speed test reports, using the bundled rule set in Observe
// mode with no network or logging. Each request body is closed after inspection;
// otherwise the 64 inspection reservations fill up and later iterations measure
// skipped inspections instead of real work. Because the benchmark runs on one
// goroutine, its req/s metric is the per-one-CPU-core rate.
func BenchmarkNormalRequests(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "observe", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	for _, spec := range loadtest.Requests() {
		b.Run(spec.Name, func(b *testing.B) {
			warm, err := loadtest.NewRequest(context.Background(), spec)
			if err != nil {
				b.Fatalf("%s warm-up request: %v", spec.Name, err)
			}
			result, blocked, status := a.inspectManaged(runtime, options, warm, ip)
			if blocked || result.Inspection != "complete" {
				b.Fatalf("%s warm-up inspection did not complete: blocked=%v status=%d inspection=%q", spec.Name, blocked, status, result.Inspection)
			}
			if err := warm.Body.Close(); err != nil {
				b.Fatalf("%s warm-up body close failed: %v", spec.Name, err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, err := loadtest.NewRequest(context.Background(), spec)
				if err != nil {
					b.Fatalf("%s request: %v", spec.Name, err)
				}
				result, blocked, status := a.inspectManaged(runtime, options, r, ip)
				if blocked || result.Inspection != "complete" {
					b.Fatalf("%s inspection did not complete: blocked=%v status=%d inspection=%q", spec.Name, blocked, status, result.Inspection)
				}
				if err := r.Body.Close(); err != nil {
					b.Fatalf("%s body close failed: %v", spec.Name, err)
				}
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
		})
	}
}
