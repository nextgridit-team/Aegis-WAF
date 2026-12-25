package app

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"
)

// TestManagedEngineScaleMeasurement is the issue #236 scale measurement:
// 1, 50 and 500 applications, each carrying a distinct per-transaction
// tuning (inbound threshold, streaming window, allowed methods) at one
// paranoia level, must all share a single compiled engine. The run reports
// resident engine memory, steady-state policy refresh time and request
// latency through the live public path. Skipped unless
// AEGIS_SCALE_MEASUREMENT=1: it is a measurement, not a regression gate.
func TestManagedEngineScaleMeasurement(t *testing.T) {
	if os.Getenv("AEGIS_SCALE_MEASUREMENT") == "" {
		t.Skip("set AEGIS_SCALE_MEASUREMENT=1 to run the #236 scale measurements")
	}
	for _, apps := range []int{1, 50, 500} {
		t.Run(fmt.Sprintf("apps-%d", apps), func(t *testing.T) {
			cfg := testDB(t)
			cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
			a := newTestReplica(t, cfg)
			management := httptest.NewServer(a.Management())
			t.Cleanup(management.Close)
			jar, jarErr := cookiejar.New(nil)
			if jarErr != nil {
				t.Fatal(jarErr)
			}
			api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
			api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "scale measurement password", "secret": cfg.BootstrapSecret}, 201)
			var login map[string]string
			if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "scale measurement password"}, 200), &login); e != nil {
				t.Fatal(e)
			}
			api.csrf = login["csrf"]
			set, e := bundledSignatureSet()
			if e != nil {
				t.Fatal(e)
			}
			api.call("POST", "/api/signature-sets", map[string]string{"id": set.ID}, 200)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
			t.Cleanup(upstream.Close)
			// Every application gets one policy whose tuning differs from
			// every other's in at least one per-transaction field; paranoia,
			// the signature set and the engine body limits stay constant, so
			// the whole fleet must resolve to one engine key.
			for i := 0; i < apps; i++ {
				site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": fmt.Sprintf("App %d", i), "hostnames": []string{fmt.Sprintf("app%d.test", i)}, "upstream": upstream.URL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
				policy := capacityPolicy(fmt.Sprintf("Tuning %d", i), set.ID, site, 1+i%100, true)
				policy.Spec.Mode = "block"
				policy.Spec.ManagedSignatures.Mode = "block"
				policy.Spec.ManagedSignatures.Paranoia = 1
				policy.Spec.ManagedSignatures.Threshold = 1 + i%100
				policy.Spec.ManagedSignatures.StreamWindowBytes = 4096 * (4 + i%4)
				if i%2 == 1 {
					policy.Spec.ManagedSignatures.AllowedMethods = []string{"GET", "POST", "PUT"}
				}
				api.call("POST", "/api/policies", policy, 200)
			}
			// Steady-state refresh: one load to warm the path, one timed.
			if e := a.refresh(context.Background()); e != nil {
				t.Fatal(e)
			}
			refreshStart := time.Now()
			if e := a.refresh(context.Background()); e != nil {
				t.Fatal(e)
			}
			refresh := time.Since(refreshStart)
			// Warm the shared engine (compiled on demand by the first
			// request) before measuring.
			r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app0.test"+sqliPath(""), nil)
			r.RemoteAddr = "203.0.113.7:1234"
			r.Header.Set("User-Agent", "browser")
			r.Header.Set("Accept", "text/html")
			for i := 0; i < 50; i++ {
				w := httptest.NewRecorder()
				a.Public(w, r)
				if w.Code != 403 {
					t.Fatalf("warm-up request %d: status %d", i, w.Code)
				}
			}
			stats := a.engines.stats()
			if stats.Engines != 1 || stats.Compiles != 1 {
				t.Fatalf("distinct per-transaction tunings must share one engine: %+v", stats)
			}
			runtime.GC()
			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)
			const measured = 1000
			samples := make([]time.Duration, 0, measured)
			var total time.Duration
			for i := 0; i < measured; i++ {
				w := httptest.NewRecorder()
				start := time.Now()
				a.Public(w, r)
				elapsed := time.Since(start)
				samples = append(samples, elapsed)
				total += elapsed
				if w.Code != 403 {
					t.Fatalf("measured request %d: status %d", i, w.Code)
				}
			}
			sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
			pick := func(fraction float64) time.Duration {
				return samples[int(math.Ceil(fraction*float64(measured)))-1]
			}
			t.Logf("RESULT apps=%d engines=%d compiles=%d engine_bytes=%d heap_bytes=%d refresh_ms=%.1f mean_us=%.0f p50_us=%.0f p99_us=%.0f",
				apps, stats.Engines, stats.Compiles, stats.Bytes, mem.HeapAlloc,
				float64(refresh.Microseconds())/1000,
				float64(total.Microseconds())/measured,
				float64(pick(0.50).Microseconds()),
				float64(pick(0.99).Microseconds()))
		})
	}
}
