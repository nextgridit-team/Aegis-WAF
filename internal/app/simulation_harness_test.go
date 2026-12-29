package app

import (
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// simulationHarnessMemoryLimit bounds live-heap growth across the repeated
// simulation runs of TestSimulationRunsReleaseEngineFamilies. Leaving each
// payload's compiled family unclosed retained a memoized-pattern owner per
// pattern (issue #815); closing the per-run harness keeps the same run flat.
const simulationHarnessMemoryLimit = 256 << 10

// simulationHarnessTestSet is a small synthetic signature set whose 200
// distinct regex patterns make a retained WAF owner measurable.
func simulationHarnessTestSet(rules int) signatureSet {
	var files strings.Builder
	for i := 0; i < rules; i++ {
		fmt.Fprintf(&files, "SecRule ARGS \"@rx ^needle%04d$\" \"id:%d,phase:2,pass,nolog\"\n", i, 910000+i)
	}
	return signatureSet{ID: "simulation-harness-set", Digest: "simulation-harness-digest", Name: "Simulation harness set", Version: "0", RuleCount: rules, Files: signatureFS{
		"@coraza.conf-recommended":                               []byte(""),
		"@crs-setup.conf.example":                                []byte(""),
		"@owasp_crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf": []byte(files.String()),
	}}
}

// simulationHarnessTestSnapshot builds a one-site snapshot whose policy
// binding resolves the managed engine for set through the simulation harness.
func simulationHarnessTestSnapshot(t *testing.T, set *signatureSet, options managedSignatureOptions) *snapshot {
	t.Helper()
	validated, e := validateManagedOptions(*set, options)
	if e != nil {
		t.Fatal(e)
	}
	return &snapshot{
		routes: map[string]*route{"simulation-harness.test": {site: Site{ID: 1, Name: "Simulation harness"}}},
		policyBindings: map[int64][]compiledPolicyBinding{1: {{
			ID: 1, Name: "Managed", Priority: 10000,
			ManagedOptions: validated, ManagedKey: managedEngineKey(validated), ManagedSet: set,
		}}},
	}
}

// simulationHarnessTestRun evaluates one synthetic payload through a fresh
// per-run harness, exactly as a simulation run does for each test payload.
func simulationHarnessTestRun(t *testing.T, app *App, snap *snapshot, payload simulationPayload) {
	t.Helper()
	harness, release := app.newSimulationHarness()
	defer release()
	explanation, e := simulatePayloadExplanation(t.Context(), harness, snap, payload)
	if e != nil {
		t.Fatal(e)
	}
	for _, layer := range explanation.Layers {
		if layer.Layer == "managed_signatures" {
			return
		}
	}
	t.Fatalf("simulation did not evaluate the managed layer: %+v", explanation)
}

// simulationHarnessRestHeap forces collection and returns the live heap after
// it settles, so the memory assertion measures retained objects.
func simulationHarnessRestHeap() runtime.MemStats {
	for i := 0; i < 3; i++ {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats
}

// TestSimulationRunsReleaseEngineFamilies drives repeated simulation runs
// against a 200-rule set and asserts the live heap does not grow across them:
// every run's compiled engine family is closed when the run ends.
func TestSimulationRunsReleaseEngineFamilies(t *testing.T) {
	set := simulationHarnessTestSet(200)
	app := &App{}
	snap := simulationHarnessTestSnapshot(t, &set, managedSignatureOptions{SetID: set.ID, Mode: "observe", BodyLimit: 1 << 20})
	payload := simulationPayload{Host: "simulation-harness.test", Method: "GET", Path: "/", ClientIP: "198.51.100.1"}
	simulationHarnessTestRun(t, app, snap, payload)
	start := simulationHarnessRestHeap()
	const runs = 60
	for i := 0; i < runs; i++ {
		simulationHarnessTestRun(t, app, snap, payload)
	}
	end := simulationHarnessRestHeap()
	growth := int64(end.HeapAlloc) - int64(start.HeapAlloc)
	if growth > simulationHarnessMemoryLimit {
		t.Fatalf("repeated simulation runs retained %d bytes (limit %d): heap_alloc %d -> %d", growth, simulationHarnessMemoryLimit, start.HeapAlloc, end.HeapAlloc)
	}
	t.Logf("runs=%d heap_alloc_first=%d heap_alloc_last=%d growth=%d limit=%d", runs, start.HeapAlloc, end.HeapAlloc, growth, simulationHarnessMemoryLimit)
}

// TestSimulationHarnessSharesAndDrainsItsEngineCache proves one simulation
// run routes its payloads through one bounded per-run cache, sharing a
// compiled family across payloads and draining it when the run ends.
func TestSimulationHarnessSharesAndDrainsItsEngineCache(t *testing.T) {
	set := simulationHarnessTestSet(20)
	app := &App{}
	snap := simulationHarnessTestSnapshot(t, &set, managedSignatureOptions{SetID: set.ID, Mode: "observe", BodyLimit: 1 << 20})
	harness, release := app.newSimulationHarness()
	if harness.engines == nil {
		t.Fatal("production simulation harness has no engine cache")
	}
	for _, path := range []string{"/one", "/two"} {
		payload := simulationPayload{Host: "simulation-harness.test", Method: "GET", Path: path, ClientIP: "198.51.100.1"}
		if _, e := simulatePayloadExplanation(t.Context(), harness, snap, payload); e != nil {
			t.Fatal(e)
		}
	}
	stats := harness.engines.stats()
	if stats.Engines != 1 || stats.Compiles != 1 {
		t.Fatalf("simulation payloads did not share one cached engine: %+v", stats)
	}
	if stats.Budget != app.managedEngineMemoryBudget() {
		t.Fatalf("simulation engine cache budget = %d, want MANAGED_ENGINE_MEMORY %d", stats.Budget, app.managedEngineMemoryBudget())
	}
	release()
	after := harness.engines.stats()
	if after.Engines != 0 || after.Bytes != 0 {
		t.Fatalf("simulation harness did not drain its engine cache: %+v", after)
	}
}

// closeCountingWAF counts Close calls; the embedded nil WAF supplies the
// remaining methods, which these cleanup tests never call.
type closeCountingWAF struct {
	coraza.WAF
	closed atomic.Int64
}

func (w *closeCountingWAF) Close() error {
	w.closed.Add(1)
	return nil
}

// TestDrainedEngineCacheClosesEveryFamilyWAF proves the harness release path
// closes every WAF in a compiled family (main, stream, decode and literal),
// including when the family is empty.
func TestDrainedEngineCacheClosesEveryFamilyWAF(t *testing.T) {
	cache := newEngineCache(defaultManagedEngineMemory)
	mainWAF, streamWAF, decodeWAF, literalWAF := &closeCountingWAF{}, &closeCountingWAF{}, &closeCountingWAF{}, &closeCountingWAF{}
	cache.install("family", &managedSignatureRuntime{WAF: mainWAF, StreamWAF: streamWAF, DecodeWAF: decodeWAF, LiteralWAF: literalWAF}, 1)
	for _, runtime := range cache.drain() {
		closeManagedRuntime(runtime)
	}
	for name, waf := range map[string]*closeCountingWAF{"main": mainWAF, "stream": streamWAF, "decode": decodeWAF, "literal": literalWAF} {
		if waf.closed.Load() != 1 {
			t.Fatalf("%s WAF close count = %d, want 1", name, waf.closed.Load())
		}
	}
	if stats := cache.stats(); stats.Engines != 0 || stats.Bytes != 0 {
		t.Fatalf("drained cache retained state: %+v", stats)
	}
	closeManagedRuntime(nil)
}

// TestEngineCacheEvictionClosesReplacedAndEvictedFamilies proves the bounded
// budget releases a family's memoized-pattern ownership when the cache drops
// it, instead of only dropping the map reference.
func TestEngineCacheEvictionClosesReplacedAndEvictedFamilies(t *testing.T) {
	cache := newEngineCache(minManagedEngineMemory)
	cache.budget = 100
	first, second, replacement := &closeCountingWAF{}, &closeCountingWAF{}, &closeCountingWAF{}
	cache.install("first", &managedSignatureRuntime{WAF: first}, 60)
	cache.install("second", &managedSignatureRuntime{WAF: second}, 60)
	if first.closed.Load() != 1 || second.closed.Load() != 0 {
		t.Fatalf("evicted runtime close counts = %d,%d, want 1,0", first.closed.Load(), second.closed.Load())
	}
	cache.install("second", &managedSignatureRuntime{WAF: replacement}, 40)
	if second.closed.Load() != 1 || replacement.closed.Load() != 0 {
		t.Fatalf("replaced runtime close counts = %d,%d, want 1,0", second.closed.Load(), replacement.closed.Load())
	}
	if stats := cache.stats(); stats.Engines != 1 || stats.Bytes != 40 || stats.Evictions != 1 {
		t.Fatalf("cache accounting after eviction and replacement: %+v", stats)
	}
}

// TestSimulationHarnessLeavesSharedCachesAlone proves the harness honours the
// test seam: a shared cache is used as-is and never drained or closed by a
// simulation run.
func TestSimulationHarnessLeavesSharedCachesAlone(t *testing.T) {
	shared := newEngineCache(defaultManagedEngineMemory)
	recorder := &closeCountingWAF{}
	shared.install("shared", &managedSignatureRuntime{WAF: recorder}, 1)
	app := &App{simulationEngines: shared}
	harness, release := app.newSimulationHarness()
	if harness.engines != shared {
		t.Fatal("harness did not use the configured shared engine cache")
	}
	release()
	if recorder.closed.Load() != 0 || shared.stats().Engines != 1 {
		t.Fatalf("simulation release touched the shared cache: closed=%d engines=%d", recorder.closed.Load(), shared.stats().Engines)
	}
}

// TestSimulationHarnessEvictionKeepsTestCompileSeamRuntimesOpen proves the
// per-run cache's budget eviction follows the same ownership rule as release:
// a runtime compiled through the test seam is process-wide shared, so
// evicting it from the per-run cache must not close it.
func TestSimulationHarnessEvictionKeepsTestCompileSeamRuntimesOpen(t *testing.T) {
	set := simulationHarnessTestSet(1)
	var compiled []*closeCountingWAF
	app := &App{cfg: Config{ManagedEngineMemory: minManagedEngineMemory}, testCompileEngine: func(_ signatureSet, options managedSignatureOptions) (*managedSignatureRuntime, managedSignatureOptions, error) {
		recorder := &closeCountingWAF{}
		compiled = append(compiled, recorder)
		return &managedSignatureRuntime{WAF: recorder}, options, nil
	}}
	harness, release := app.newSimulationHarness()
	if harness.engines == nil {
		t.Fatal("simulation harness has no engine cache")
	}
	const keys = 10
	for i := 0; i < keys; i++ {
		key := fmt.Sprintf("seam-evict-%d", i)
		options := managedSignatureOptions{SetID: set.ID, Mode: "observe", BodyLimit: 1 << 20}
		if _, e := harness.acquireManagedEngine(&set, key, options); e != nil {
			t.Fatal(e)
		}
	}
	if evictions := harness.engines.stats().Evictions; evictions == 0 {
		t.Fatalf("simulation harness cache evicted nothing with %d keys at the minimum budget", keys)
	}
	for i, recorder := range compiled {
		if recorder.closed.Load() != 0 {
			t.Fatalf("test-seam runtime %d closed by per-run cache eviction: %d closes", i, recorder.closed.Load())
		}
	}
	release()
	for i, recorder := range compiled {
		if recorder.closed.Load() != 0 {
			t.Fatalf("test-seam runtime %d closed by simulation release: %d closes", i, recorder.closed.Load())
		}
	}
}

// TestSimulationHarnessDoesNotCloseTestCompileSeam proves a runtime handed
// out by the process-wide test compile seam is drained from the per-run cache
// but never closed, because other replicas and tests still share it.
func TestSimulationHarnessDoesNotCloseTestCompileSeam(t *testing.T) {
	set := simulationHarnessTestSet(1)
	recorder := &closeCountingWAF{}
	app := &App{testCompileEngine: func(_ signatureSet, options managedSignatureOptions) (*managedSignatureRuntime, managedSignatureOptions, error) {
		return &managedSignatureRuntime{WAF: recorder}, options, nil
	}}
	harness, release := app.newSimulationHarness()
	if _, e := harness.acquireManagedEngine(&set, managedEngineKey(managedSignatureOptions{SetID: set.ID, Mode: "observe"}), managedSignatureOptions{SetID: set.ID, Mode: "observe"}); e != nil {
		t.Fatal(e)
	}
	release()
	if recorder.closed.Load() != 0 {
		t.Fatalf("simulation harness closed a test-seam runtime: %d closes", recorder.closed.Load())
	}
	if stats := harness.engines.stats(); stats.Engines != 0 {
		t.Fatalf("simulation harness did not drain its per-run cache: %+v", stats)
	}
}
