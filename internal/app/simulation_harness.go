package app

// newSimulationHarness returns the isolated App a simulation run evaluates its
// test payloads with, plus the release function to call when the run ends.
// Production leaves simulationEngines nil, so each run gets its own engine
// cache bounded by MANAGED_ENGINE_MEMORY and shared across that run's test
// payloads; release closes every family the run compiled. A test that sets
// simulationEngines shares the replica's cache and owns nothing to release.
func (a *App) newSimulationHarness() (*App, func()) {
	harness := &App{managedSlots: make(chan struct{}, 8), engines: a.simulationEngines, testCompileEngine: a.testCompileEngine}
	if harness.engines != nil {
		return harness, func() {}
	}
	// The test compile seam hands out process-wide runtimes other replicas
	// and tests still use, so the per-run cache never closes them: eviction
	// and replacement drop them, and release only drains the map.
	ownsCompiled := a.testCompileEngine == nil
	engines := newEngineCache(a.managedEngineMemoryBudget())
	engines.ownsRuntimes = ownsCompiled
	harness.engines = engines
	return harness, func() {
		for _, runtime := range engines.drain() {
			if ownsCompiled {
				closeManagedRuntime(runtime)
			}
		}
	}
}
