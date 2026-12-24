package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// managedMemoryConfig loads a Config through LoadConfig exactly like the
// container entrypoint, with the supplied MANAGED_ENGINE_MEMORY and the test
// database as backing store.
func managedMemoryConfig(t *testing.T, dsn, secret, memory string) (Config, error) {
	t.Helper()
	t.Setenv("DATABASE_URL", dsn)
	t.Setenv("BOOTSTRAP_SECRET", secret)
	t.Setenv("ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	if memory != "" {
		t.Setenv("MANAGED_ENGINE_MEMORY", memory)
	} else {
		t.Setenv("MANAGED_ENGINE_MEMORY", "")
	}
	return LoadConfig()
}

func TestManagedEngineMemoryConfigParsing(t *testing.T) {
	cases := []struct {
		name   string
		memory string
		want   int64
	}{
		{"unset defaults to four gibibytes", "", defaultManagedEngineMemory},
		{"minimum", strconv.FormatInt(minManagedEngineMemory, 10), minManagedEngineMemory},
		{"raised", "8589934592", 8589934592},
		{"maximum", strconv.FormatInt(maxManagedEngineMemory, 10), maxManagedEngineMemory},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, e := managedMemoryConfig(t, "postgres://configured", "bootstrap-secret-of-at-least-32-chars", tc.memory)
			if e != nil {
				t.Fatal(e)
			}
			if cfg.ManagedEngineMemory != tc.want {
				t.Fatalf("MANAGED_ENGINE_MEMORY=%q gave %d, want %d", tc.memory, cfg.ManagedEngineMemory, tc.want)
			}
		})
	}
	for _, raw := range []string{"0", strconv.FormatInt(minManagedEngineMemory-1, 10), strconv.FormatInt(maxManagedEngineMemory+1, 10), "-1", "2.5", "eight"} {
		t.Run("rejects "+raw, func(t *testing.T) {
			if _, e := managedMemoryConfig(t, "postgres://configured", "bootstrap-secret-of-at-least-32-chars", raw); e == nil {
				t.Fatalf("MANAGED_ENGINE_MEMORY=%q accepted", raw)
			}
		})
	}
}

// The engine-count budget is gone (issue #236): distinct configurations save
// freely, engines compile on demand inside a memory budget, and the LRU
// evicts and recompiles under pressure while inspection keeps working. This
// drives the whole lifecycle through the live data plane — save, refresh,
// proxied request, capacity surface.
func TestManagedEngineScalingEndToEnd(t *testing.T) {
	cfg := testDB(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	// A budget that fits exactly one bundled engine: the second compile
	// evicts the first, and re-requesting the first recompiles it.
	unit := engineEstimate(&set)
	if unit <= engineBaseBytes {
		t.Fatalf("bundled engine estimate %d too small to exercise eviction", unit)
	}
	budget := unit + engineBaseBytes
	if budget < minManagedEngineMemory {
		budget = minManagedEngineMemory
	}
	if unit*2 <= budget {
		t.Fatalf("budget %d must not fit two engines (unit %d)", budget, unit)
	}
	cfg.ManagedEngineMemory = budget
	cfg.Refresh = 25 * time.Millisecond
	api, setID, site, a := capacityFixtureWithConfig(t, cfg)
	// Two policies whose managed options differ only in compile-relevant
	// fields (paranoia), so they mint two distinct engine keys: scoped
	// posture one and the site default posture two.
	one := capacityPolicy("Posture one", setID, site, 21, false)
	one.Spec.Mode = "block"
	one.Spec.ManagedSignatures.Paranoia = 1
	one.Spec.ManagedSignatures.Mode = "block"
	one.Spec.ManagedSignatures.Threshold = 5
	two := capacityPolicy("Posture two", setID, site, 22, true)
	two.Spec.Mode = "block"
	two.Spec.ManagedSignatures.Paranoia = 2
	two.Spec.ManagedSignatures.Mode = "block"
	two.Spec.ManagedSignatures.Threshold = 5
	// The default posture must exist before a scoped policy can save.
	api.call("POST", "/api/policies", two, 200)
	api.call("POST", "/api/policies", one, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	probe := func(remote string) {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://capacity.test"+sqliPath(""), nil)
		r.RemoteAddr = remote + ":1234"
		r.Header.Set("User-Agent", "browser")
		r.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		a.Public(w, r)
		event := <-a.access
		if w.Code != 403 || len(event.managed.RuleIDs) == 0 {
			t.Fatalf("inspection must survive eviction churn: status %d event %+v", w.Code, event.managed)
		}
	}
	// First request compiles posture one's engine on demand.
	probe("198.51.100.21")
	stats := a.engines.stats()
	if stats.Engines != 1 || stats.Compiles != 1 {
		t.Fatalf("after first request: %+v, want 1 engine 1 compile", stats)
	}
	// A request for the default posture compiles the second engine, which
	// evicts the first under the budget.
	probe("203.0.113.7")
	stats = a.engines.stats()
	if stats.Engines != 1 || stats.Evictions != 1 {
		t.Fatalf("after second request: %+v, want 1 engine 1 eviction", stats)
	}
	// Re-requesting posture one recompiles its evicted engine.
	probe("198.51.100.21")
	stats = a.engines.stats()
	if stats.Engines != 1 || stats.Evictions != 2 || stats.Recompiles != 1 {
		t.Fatalf("after third request: %+v, want 1 engine 2 evictions 1 recompile", stats)
	}
	// The capacity surface reports the memory budget, the distinct engine
	// keys and the live pool counters as guidance.
	data := api.call("GET", "/api/policy-capacity", nil, 200)
	var report struct {
		MemoryBudget int64 `json:"memory_budget"`
		Estimated    int64 `json:"estimated_bytes"`
		Distinct     int   `json:"distinct"`
		Engines      int64 `json:"engines"`
		Evictions    int64 `json:"evictions"`
		Recompiles   int64 `json:"recompiles"`
	}
	if e := json.Unmarshal(data, &report); e != nil {
		t.Fatal(e)
	}
	if report.MemoryBudget != budget || report.Distinct != 2 || report.Engines != 1 || report.Evictions != 2 || report.Recompiles != 1 || report.Estimated != unit*2 {
		t.Fatalf("capacity report = %+v, want budget %d distinct 2 engines 1 evictions 2 recompiles 1 estimated %d", report, budget, unit*2)
	}
	// The scoped posture still routes by source address: a request from the
	// default scope selects posture two's engine — which the third probe's
	// recompile evicted — so it recompiles that engine rather than silently
	// reusing the resident posture-one engine.
	before := a.engines.stats()
	probe("203.0.113.8")
	if after := a.engines.stats(); after.Compiles != before.Compiles+1 || after.Recompiles != before.Recompiles+1 {
		t.Fatalf("default posture must recompile its own evicted engine, not reuse the scoped one: %+v -> %+v", before, after)
	}
}
