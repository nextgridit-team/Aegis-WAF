package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func readinessOptions(t *testing.T, set signatureSet, paranoia int) (managedSignatureOptions, string) {
	t.Helper()
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: paranoia})
	if e != nil {
		t.Fatal(e)
	}
	return options, managedEngineKey(options)
}

func readinessBinding(t *testing.T, id int64, set signatureSet, options managedSignatureOptions, key string) compiledPolicyBinding {
	t.Helper()
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	return compiledPolicyBinding{ID: id, Revision: 1, Name: "Engine policy", Priority: 10000, Protection: policy, ManagedOptions: options, ManagedKey: key, ManagedSet: &set}
}

func managementCode(a *App, path string) int {
	w := httptest.NewRecorder()
	a.Management().ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), "GET", path, nil))
	return w.Code
}

func waitForCondition(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestReadyzAwaitsStartupEngineLoad(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	optionsA, keyA := readinessOptions(t, set, 1)
	optionsB, keyB := readinessOptions(t, set, 2)
	optionsC, keyC := readinessOptions(t, set, 3)
	s := &snapshot{
		version: 1,
		policyBindings: map[int64][]compiledPolicyBinding{
			1: {readinessBinding(t, 1, set, optionsA, keyA), readinessBinding(t, 2, set, optionsA, keyA)},
			2: {readinessBinding(t, 3, set, optionsB, keyB)},
		},
		canaries: map[int64]*canaryShadow{
			9: {PolicyID: 9, PendingRevision: 2, WindowEnd: time.Now().Add(time.Hour), ManagedOptions: optionsC, ManagedKey: keyC, ManagedSet: &set},
		},
	}
	a := &App{engines: newEngineCache(defaultManagedEngineMemory), managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 16)}
	a.active.Store(s)
	if managementCode(a, "/livez") != http.StatusOK {
		t.Fatal("livez not ready during engine load")
	}
	if managementCode(a, "/readyz") != http.StatusServiceUnavailable || a.ready() {
		t.Fatal("readyz answered ready before the engines loaded")
	}
	a.startEngineWarm(s)
	waitForCondition(t, "startup engine load", func() bool { return a.enginesWarmDone.Load() })
	if code := managementCode(a, "/readyz"); code != http.StatusOK {
		t.Fatalf("readyz after engine load: %d", code)
	}
	stats := a.engines.stats()
	if stats.Compiles != 3 || stats.Recompiles != 0 || stats.Engines != 3 {
		t.Fatalf("engine load did not compile each distinct key once: %+v", stats)
	}
	for _, key := range []string{keyA, keyB, keyC} {
		if a.engines.lookup(key) == nil {
			t.Fatalf("engine %q not loaded", key)
		}
	}
	a.Close()
}

func TestReadyzWithoutEnginesUnchanged(t *testing.T) {
	empty := &App{}
	if managementCode(empty, "/readyz") != http.StatusServiceUnavailable {
		t.Fatal("replica without configuration reported ready")
	}
	if managementCode(empty, "/livez") != http.StatusOK {
		t.Fatal("livez requires configuration")
	}
	a := &App{}
	a.active.Store(&snapshot{routes: map[string]*route{"plain.test": {site: Site{ID: 1}}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "No engine", Priority: 10000}}}})
	if code := managementCode(a, "/readyz"); code != http.StatusOK || !a.ready() {
		t.Fatalf("replica without engines not ready: %d", code)
	}
}

func TestReadyzStaysReadyAfterConfigurationChange(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	optionsA, keyA := readinessOptions(t, set, 1)
	optionsB, keyB := readinessOptions(t, set, 4)
	first := &snapshot{version: 1, policyBindings: map[int64][]compiledPolicyBinding{1: {readinessBinding(t, 1, set, optionsA, keyA)}}}
	a := &App{engines: newEngineCache(defaultManagedEngineMemory), managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 16)}
	a.active.Store(first)
	a.startEngineWarm(first)
	waitForCondition(t, "startup engine load", func() bool { return a.enginesWarmDone.Load() })
	if !a.ready() {
		t.Fatal("replica not ready after first engine load")
	}
	before := a.engines.stats()
	second := &snapshot{version: 2, policyBindings: map[int64][]compiledPolicyBinding{1: {readinessBinding(t, 2, set, optionsB, keyB)}}}
	a.active.Store(second)
	if code := managementCode(a, "/readyz"); code != http.StatusOK || !a.ready() {
		t.Fatalf("configuration change cleared readiness: %d", code)
	}
	a.startEngineWarm(second)
	after := a.engines.stats()
	if after.Compiles != before.Compiles || after.Recompiles != 0 {
		t.Fatalf("configuration change started another load: before %+v after %+v", before, after)
	}
	if a.engines.lookup(keyB) != nil {
		t.Fatal("configuration change loaded a new engine after readiness")
	}
	a.Close()
}

func TestReadyzAfterSnapshotCacheStart(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	optionsA, keyA := readinessOptions(t, set, 1)
	optionsB, keyB := readinessOptions(t, set, 2)
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	cfg := Config{Key: make([]byte, 32), KeyID: "primary", DatabaseURL: "postgres://engine-cache-test", SnapshotCacheFile: filepath.Join(t.TempDir(), "snapshot"), SnapshotCacheMaxAge: time.Hour}
	writer := &App{cfg: cfg}
	s := &snapshot{
		version: 3,
		routes:  map[string]*route{"cached.test": {site: Site{ID: 1, Hostnames: []string{"cached.test"}, Upstream: "http://127.0.0.1:9"}}},
		policyBindings: map[int64][]compiledPolicyBinding{1: {{
			ID: 1, Revision: 1, Name: "Cached engine", Priority: 10000, Protection: policy,
			ManagedOptions: optionsA, ManagedKey: keyA, ManagedSet: &set,
		}}},
		canaries: map[int64]*canaryShadow{
			7: {PolicyID: 7, PriorRevision: 1, PendingRevision: 2, WindowEnd: time.Now().Add(time.Hour), ManagedOptions: optionsB, ManagedKey: keyB, ManagedSet: &set},
		},
		managedSets: map[string]signatureSet{set.ID: set},
	}
	if e := writer.writeSnapshotCache(s); e != nil {
		t.Fatal(e)
	}
	replica, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer replica.Close()
	if replica.active.Load() == nil || !replica.cacheRestored.Load() {
		t.Fatal("cached snapshot not restored")
	}
	waitForCondition(t, "cached engine load", func() bool { return replica.enginesWarmDone.Load() })
	if code := managementCode(replica, "/readyz"); code != http.StatusOK {
		t.Fatalf("cached replica readyz: %d", code)
	}
	for _, key := range []string{keyA, keyB} {
		if replica.engines.lookup(key) == nil {
			t.Fatalf("cached engine %q not loaded", key)
		}
	}
}

func TestEngineLoadFailureCountsAsAttempt(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	optionsA, keyA := readinessOptions(t, set, 1)
	optionsB, keyB := readinessOptions(t, set, 2)
	optionsB.Exclusions = []int{999999}
	s := &snapshot{version: 1, policyBindings: map[int64][]compiledPolicyBinding{1: {readinessBinding(t, 1, set, optionsA, keyA), readinessBinding(t, 2, set, optionsB, keyB)}}}
	a := &App{engines: newEngineCache(defaultManagedEngineMemory), managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 16)}
	a.active.Store(s)
	a.startEngineWarm(s)
	waitForCondition(t, "engine load with one failed build", func() bool { return a.enginesWarmDone.Load() })
	if !a.ready() || managementCode(a, "/readyz") != http.StatusOK {
		t.Fatal("failed engine build held readiness back")
	}
	stats := a.engines.stats()
	if stats.Compiles != 1 || stats.Recompiles != 0 {
		t.Fatalf("unexpected engine load counts after failed build: %+v", stats)
	}
	if a.engines.lookup(keyA) == nil || a.engines.lookup(keyB) != nil {
		t.Fatal("failed engine recorded as loaded")
	}
	a.Close()
}

func TestEngineLoadEndsUnderSmallMemoryBudget(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	if 3*engineEstimate(&set) <= minManagedEngineMemory {
		t.Skip("bundled engine estimate fits three times in the minimum budget")
	}
	s := &snapshot{version: 1, policyBindings: map[int64][]compiledPolicyBinding{1: {}}}
	for i, paranoia := range []int{1, 2, 3} {
		options, key := readinessOptions(t, set, paranoia)
		s.policyBindings[1] = append(s.policyBindings[1], readinessBinding(t, int64(i+1), set, options, key))
	}
	a := &App{engines: newEngineCache(minManagedEngineMemory), managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 16)}
	a.active.Store(s)
	a.startEngineWarm(s)
	waitForCondition(t, "budgeted engine load", func() bool { return a.enginesWarmDone.Load() })
	if !a.ready() {
		t.Fatal("budgeted engine load did not finish")
	}
	stats := a.engines.stats()
	if stats.Compiles != 3 || stats.Recompiles != 0 {
		t.Fatalf("budgeted engine load repeated builds: %+v", stats)
	}
	a.Close()
}

func TestEngineLoadStopsOnShutdown(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options, key := readinessOptions(t, set, 1)
	s := &snapshot{version: 1, policyBindings: map[int64][]compiledPolicyBinding{1: {readinessBinding(t, 1, set, options, key)}}}
	jobs := snapshotEngineJobs(s)
	if len(jobs) != 1 {
		t.Fatalf("jobs: %+v", jobs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := &App{engines: newEngineCache(defaultManagedEngineMemory)}
	a.loadEngineJobs(ctx, jobs)
	if a.enginesWarmDone.Load() || a.engines.stats().Compiles != 0 {
		t.Fatalf("cancelled load continued: %+v", a.engines.stats())
	}
	a.startEngineWarm(s)
	a.engineWarmMu.Lock()
	warmCtx := a.engineWarmCtx
	a.engineWarmMu.Unlock()
	a.Close()
	if warmCtx == nil || warmCtx.Err() == nil {
		t.Fatal("shutdown did not stop the engine load")
	}
}
