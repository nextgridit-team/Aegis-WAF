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

// holdEngineWarm marks key as compiling so the startup load waits for its
// compile signal instead of building the engine. The returned release
// settles that compile, letting the load move past the key. The test decides
// when that happens, so the load's position is deterministic without time.
func holdEngineWarm(t *testing.T, a *App, key string) func() {
	t.Helper()
	signal := make(chan struct{})
	a.engines.mu.Lock()
	a.engines.compiling[key] = signal
	a.engines.mu.Unlock()
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		// Install the engine before clearing its in-flight marker: the load
		// checks for a loaded entry and then for an in-flight compile under
		// the same lock, so clearing the marker first opens a window where it
		// sees neither and starts a second build of the same key.
		a.engines.install(key, &managedSignatureRuntime{}, 1)
		a.engines.mu.Lock()
		delete(a.engines.compiling, key)
		a.engines.mu.Unlock()
		close(signal)
	}
	t.Cleanup(release)
	return release
}

// engineWarmAttempted reports whether the startup load has taken key.
func engineWarmAttempted(a *App, key string) bool {
	a.engineWarmMu.Lock()
	defer a.engineWarmMu.Unlock()
	return a.engineWarmAttempted[key]
}

func warmBindingSnapshot(t *testing.T, version int64, set signatureSet, options ...managedSignatureOptions) *snapshot {
	t.Helper()
	s := &snapshot{version: version, policyBindings: map[int64][]compiledPolicyBinding{}}
	for i, o := range options {
		key := managedEngineKey(o)
		s.policyBindings[1] = append(s.policyBindings[1], readinessBinding(t, int64(i+1), set, o, key))
	}
	return s
}

func warmTestApp() *App {
	return &App{engines: newEngineCache(defaultManagedEngineMemory), managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 16)}
}

func TestReadyzLoadsEngineAddedWhileLoading(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	optionsA, keyA := readinessOptions(t, set, 1)
	optionsB, keyB := readinessOptions(t, set, 2)
	first := warmBindingSnapshot(t, 1, set, optionsA)
	second := warmBindingSnapshot(t, 2, set, optionsA, optionsB)
	a := warmTestApp()
	a.active.Store(first)
	release := holdEngineWarm(t, a, keyA)
	a.startEngineWarm(first)
	if a.enginesWarmDone.Load() || managementCode(a, "/readyz") != http.StatusServiceUnavailable {
		t.Fatal("readyz answered ready while the first engine was loading")
	}
	// The configuration change lands while the first pass is still running.
	a.activateSnapshot(second)
	if a.engines.lookup(keyB) != nil || a.enginesWarmDone.Load() || managementCode(a, "/readyz") != http.StatusServiceUnavailable {
		t.Fatal("engine added while loading was loaded or ready before the first engine finished")
	}
	release()
	waitForCondition(t, "engine added while loading", func() bool { return a.enginesWarmDone.Load() })
	if code := managementCode(a, "/readyz"); code != http.StatusOK {
		t.Fatalf("readyz after both engines loaded: %d", code)
	}
	for _, key := range []string{keyA, keyB} {
		if a.engines.lookup(key) == nil {
			t.Fatalf("engine %q not loaded", key)
		}
	}
	if stats := a.engines.stats(); stats.Compiles != 1 || stats.Recompiles != 0 {
		t.Fatalf("load did not build only the added engine once: %+v", stats)
	}
	a.Close()
}

func TestReadyzReadyWhenConfigurationChangesToEnginesFree(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	optionsA, keyA := readinessOptions(t, set, 1)
	optionsB, keyB := readinessOptions(t, set, 2)
	first := warmBindingSnapshot(t, 1, set, optionsA)
	a := warmTestApp()
	a.active.Store(first)
	release := holdEngineWarm(t, a, keyA)
	a.startEngineWarm(first)
	if a.enginesWarmDone.Load() || managementCode(a, "/readyz") != http.StatusServiceUnavailable {
		t.Fatal("readyz answered ready while the engine was loading")
	}
	// The configuration changes to one without engines while the load holds.
	noEngines := &snapshot{version: 2, routes: map[string]*route{"plain.test": {site: Site{ID: 1}}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "No engine", Priority: 10000}}}}
	a.activateSnapshot(noEngines)
	if code := managementCode(a, "/readyz"); code != http.StatusOK || !a.ready() {
		t.Fatalf("readyz after the change to a configuration without engines: %d", code)
	}
	release()
	waitForCondition(t, "engine load ending on the engines-free configuration", func() bool { return a.enginesWarmDone.Load() })
	// A later change back to a configuration with engines stays ready: the
	// finished load does not resume for its keys and readiness is not cleared.
	third := warmBindingSnapshot(t, 3, set, optionsB)
	a.activateSnapshot(third)
	if code := managementCode(a, "/readyz"); code != http.StatusOK || !a.ready() {
		t.Fatalf("readyz after the change back to engines: %d", code)
	}
	if engineWarmAttempted(a, keyB) {
		t.Fatal("the finished load resumed for the engines of a later snapshot")
	}
	if a.engines.lookup(keyB) != nil {
		t.Fatal("the finished load resumed for the engines of a later snapshot")
	}
	a.Close()
}

func TestReadyzLoadsEnginesAddedAcrossSuccessivePasses(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	optionsA, keyA := readinessOptions(t, set, 1)
	optionsB, keyB := readinessOptions(t, set, 2)
	optionsC, keyC := readinessOptions(t, set, 3)
	first := warmBindingSnapshot(t, 1, set, optionsA)
	second := warmBindingSnapshot(t, 2, set, optionsA, optionsB)
	third := warmBindingSnapshot(t, 3, set, optionsA, optionsB, optionsC)
	a := warmTestApp()
	a.active.Store(first)
	releaseA := holdEngineWarm(t, a, keyA)
	releaseB := holdEngineWarm(t, a, keyB)
	a.startEngineWarm(first)
	a.activateSnapshot(second)
	releaseA()
	waitForCondition(t, "second snapshot engine taken", func() bool { return engineWarmAttempted(a, keyB) })
	// The second change lands after the load already took the second
	// snapshot's engine, so the load has to look again once that one ends.
	a.activateSnapshot(third)
	if a.enginesWarmDone.Load() || managementCode(a, "/readyz") != http.StatusServiceUnavailable {
		t.Fatal("readyz answered ready while the second engine was loading")
	}
	releaseB()
	waitForCondition(t, "engines added across successive passes", func() bool { return a.enginesWarmDone.Load() })
	if code := managementCode(a, "/readyz"); code != http.StatusOK {
		t.Fatalf("readyz after all engines loaded: %d", code)
	}
	for _, key := range []string{keyA, keyB, keyC} {
		if a.engines.lookup(key) == nil {
			t.Fatalf("engine %q not loaded", key)
		}
	}
	if stats := a.engines.stats(); stats.Compiles != 1 || stats.Recompiles != 0 {
		t.Fatalf("load did not build only the third engine once: %+v", stats)
	}
	a.Close()
}

func TestReadyzCacheStartLoadsEnginesAddedByRefresh(t *testing.T) {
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
	cached := &snapshot{
		version: 3,
		routes:  map[string]*route{"cached.test": {site: Site{ID: 1, Hostnames: []string{"cached.test"}, Upstream: "http://127.0.0.1:9"}}},
		policyBindings: map[int64][]compiledPolicyBinding{1: {{
			ID: 1, Revision: 1, Name: "Cached engine", Priority: 10000, Protection: policy,
			ManagedOptions: optionsA, ManagedKey: keyA, ManagedSet: &set,
		}}},
		managedSets: map[string]signatureSet{set.ID: set},
	}
	writer := &App{cfg: cfg}
	if e := writer.writeSnapshotCache(cached); e != nil {
		t.Fatal(e)
	}
	replica := warmTestApp()
	replica.cfg = cfg
	release := holdEngineWarm(t, replica, keyA)
	if e := replica.restoreSnapshotCache(); e != nil {
		t.Fatal(e)
	}
	if replica.active.Load() == nil || !replica.cacheRestored.Load() {
		t.Fatal("cached snapshot not restored")
	}
	if replica.enginesWarmDone.Load() || managementCode(replica, "/readyz") != http.StatusServiceUnavailable {
		t.Fatal("cached replica reported ready before its engine loaded")
	}
	// A database refresh publishes its snapshot through activateSnapshot.
	refreshed := warmBindingSnapshot(t, 4, set, optionsB)
	replica.activateSnapshot(refreshed)
	if replica.engines.lookup(keyB) != nil || replica.enginesWarmDone.Load() || managementCode(replica, "/readyz") != http.StatusServiceUnavailable {
		t.Fatal("refreshed engine loaded or ready before the cached engine finished")
	}
	release()
	waitForCondition(t, "engines from the refreshed snapshot", func() bool { return replica.enginesWarmDone.Load() })
	if code := managementCode(replica, "/readyz"); code != http.StatusOK {
		t.Fatalf("readyz after cached and refreshed engines loaded: %d", code)
	}
	for _, key := range []string{keyA, keyB} {
		if replica.engines.lookup(key) == nil {
			t.Fatalf("engine %q not loaded", key)
		}
	}
	if stats := replica.engines.stats(); stats.Compiles != 1 || stats.Recompiles != 0 {
		t.Fatalf("load did not build only the refreshed engine once: %+v", stats)
	}
	replica.Close()
}

func TestEngineLoadStopsDuringSecondPass(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	optionsA, keyA := readinessOptions(t, set, 1)
	optionsB, keyB := readinessOptions(t, set, 2)
	first := warmBindingSnapshot(t, 1, set, optionsA)
	second := warmBindingSnapshot(t, 2, set, optionsA, optionsB)
	a := warmTestApp()
	a.active.Store(first)
	releaseA := holdEngineWarm(t, a, keyA)
	releaseB := holdEngineWarm(t, a, keyB)
	a.startEngineWarm(first)
	a.activateSnapshot(second)
	releaseA()
	waitForCondition(t, "second snapshot engine taken", func() bool { return engineWarmAttempted(a, keyB) })
	a.Close()
	if a.enginesWarmDone.Load() || a.ready() || managementCode(a, "/readyz") != http.StatusServiceUnavailable {
		t.Fatal("shutdown during the second pass reported ready")
	}
	a.engineWarmMu.Lock()
	warmCtx := a.engineWarmCtx
	a.engineWarmMu.Unlock()
	if warmCtx == nil || warmCtx.Err() == nil {
		t.Fatal("shutdown did not cancel the engine load")
	}
	// Settling the held compile after shutdown must not resume the load.
	releaseB()
	time.Sleep(200 * time.Millisecond)
	if a.enginesWarmDone.Load() || a.ready() {
		t.Fatal("engine load resumed after shutdown")
	}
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
