package app

import (
	"context"
	"log/slog"
)

// engineWarmJob is one managed-signature engine the startup load compiles.
type engineWarmJob struct {
	key     string
	set     *signatureSet
	options managedSignatureOptions
}

// snapshotEngineJobs lists each distinct managed-signature engine the
// snapshot's enabled applications (their policy bindings) and open canaries
// reference, once per key.
func snapshotEngineJobs(s *snapshot) []engineWarmJob {
	if s == nil {
		return nil
	}
	seen := map[string]bool{}
	var jobs []engineWarmJob
	add := func(key string, set *signatureSet, options managedSignatureOptions) {
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		jobs = append(jobs, engineWarmJob{key: key, set: set, options: options})
	}
	for _, bindings := range s.policyBindings {
		for i := range bindings {
			add(bindings[i].ManagedKey, bindings[i].ManagedSet, bindings[i].ManagedOptions)
		}
	}
	for _, shadow := range s.canaries {
		if shadow != nil {
			add(shadow.ManagedKey, shadow.ManagedSet, shadow.ManagedOptions)
		}
	}
	return jobs
}

// snapshotUsesManagedEngines reports whether any enabled policy binding or
// open canary resolves a managed-signature engine.
func snapshotUsesManagedEngines(s *snapshot) bool {
	for _, bindings := range s.policyBindings {
		for i := range bindings {
			if bindings[i].ManagedKey != "" {
				return true
			}
		}
	}
	for _, shadow := range s.canaries {
		if shadow != nil && shadow.ManagedKey != "" {
			return true
		}
	}
	return false
}

// ready reports whether the replica has an active configuration and may
// receive traffic. While the startup engine load is running, readiness waits;
// once it has completed (or when the configuration needs no engines), later
// configuration changes do not clear it.
func (a *App) ready() bool {
	s := a.active.Load()
	if s == nil {
		return false
	}
	return a.enginesWarmDone.Load() || !snapshotUsesManagedEngines(s)
}

// activateSnapshot publishes s as the active configuration and tells the
// startup engine load about it under the same lock the load's finish check
// takes. A snapshot therefore cannot become active between the load's last
// look and the moment it reports ready: either the load sees the snapshot's
// engines or readiness stays unset until they are loaded. It returns the
// previous snapshot.
func (a *App) activateSnapshot(s *snapshot) *snapshot {
	a.engineWarmMu.Lock()
	defer a.engineWarmMu.Unlock()
	old := a.active.Swap(s)
	a.startEngineWarmLocked(s)
	return old
}

// startEngineWarm starts the one-time startup load of the engines the
// snapshot references and returns immediately. The load compiles each
// distinct key once; a failed build is logged and does not hold readiness
// back. Snapshots published later do not start another pass: a running load
// takes their new keys before it reports ready, and after that readiness
// stays set.
func (a *App) startEngineWarm(s *snapshot) {
	a.engineWarmMu.Lock()
	defer a.engineWarmMu.Unlock()
	a.startEngineWarmLocked(s)
}

// startEngineWarmLocked is the body of startEngineWarm; the caller holds
// engineWarmMu.
func (a *App) startEngineWarmLocked(s *snapshot) {
	if a.enginesWarmDone.Load() || a.engineWarmStarted {
		return
	}
	if s == nil || !snapshotUsesManagedEngines(s) {
		a.enginesWarmDone.Store(true)
		return
	}
	jobs := snapshotEngineJobs(s)
	if len(jobs) == 0 {
		a.enginesWarmDone.Store(true)
		return
	}
	a.engineWarmStarted = true
	a.engineWarmAttempted = make(map[string]bool, len(jobs))
	for _, job := range jobs {
		a.engineWarmAttempted[job.key] = true
	}
	if a.engineWarmCtx == nil {
		a.engineWarmCtx, a.engineWarmCancel = context.WithCancel(context.Background())
	}
	go a.loadEngineJobs(a.engineWarmCtx, jobs)
}

// loadEngineJobs compiles each listed engine, then repeats with the engine
// keys the active snapshot gained while the load was running, until no key
// is left unattempted; readiness is set only then. Every key is attempted
// once across the whole load; failures are logged so one broken policy does
// not hold readiness back.
func (a *App) loadEngineJobs(ctx context.Context, jobs []engineWarmJob) {
	for len(jobs) > 0 {
		for _, job := range jobs {
			if ctx.Err() != nil {
				return
			}
			if !a.loadEngineJob(ctx, job) {
				return
			}
		}
		var more bool
		jobs, more = a.takeNextEngineWarmJobs(ctx)
		if !more {
			return
		}
	}
}

// takeNextEngineWarmJobs returns the engines the active snapshot references
// that the running load has not attempted yet and marks them attempted, or
// reports none remaining. The look at the active snapshot and the readiness
// flag share one lock with activateSnapshot, so the flag is set only when no
// snapshot that became active before this look still has a key to load. It
// reports false when the load was cancelled.
func (a *App) takeNextEngineWarmJobs(ctx context.Context) ([]engineWarmJob, bool) {
	a.engineWarmMu.Lock()
	defer a.engineWarmMu.Unlock()
	if ctx.Err() != nil {
		return nil, false
	}
	if a.engineWarmAttempted == nil {
		a.engineWarmAttempted = map[string]bool{}
	}
	var jobs []engineWarmJob
	for _, job := range snapshotEngineJobs(a.active.Load()) {
		if a.engineWarmAttempted[job.key] {
			continue
		}
		a.engineWarmAttempted[job.key] = true
		jobs = append(jobs, job)
	}
	if len(jobs) == 0 {
		a.enginesWarmDone.Store(true)
	}
	return jobs, true
}

// loadEngineJob compiles one engine the startup load needs, waiting for a
// build another goroutine started rather than starting a second one. It
// reports false when the context ended while waiting.
func (a *App) loadEngineJob(ctx context.Context, job engineWarmJob) bool {
	if job.set == nil {
		slog.Error("managed signature engine load skipped: signature set unavailable", "key", job.key)
		return true
	}
	runtime, e := a.acquireManagedEngine(job.set, job.key, job.options)
	if e != nil {
		slog.Error("managed signature engine load failed", "key", job.key, "error", e)
		return true
	}
	if runtime != nil || a.engines == nil {
		return true
	}
	if pending := a.engines.compileSignal(job.key); pending != nil {
		select {
		case <-pending:
		case <-ctx.Done():
			return false
		}
	}
	if a.engines.lookup(job.key) == nil {
		slog.Error("managed signature engine load did not finish", "key", job.key)
	}
	return true
}

// stopEngineWarm stops an in-progress startup engine load.
func (a *App) stopEngineWarm() {
	a.engineWarmMu.Lock()
	cancel := a.engineWarmCancel
	a.engineWarmMu.Unlock()
	if cancel != nil {
		cancel()
	}
}
