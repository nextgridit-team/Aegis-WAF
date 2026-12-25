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

// startEngineWarm starts the one-time startup load of the engines the
// snapshot references and returns immediately. The load compiles each
// distinct key once; a failed build is logged and does not hold readiness
// back. Later snapshots do not start another pass.
func (a *App) startEngineWarm(s *snapshot) {
	if s == nil || !snapshotUsesManagedEngines(s) {
		a.enginesWarmDone.Store(true)
		return
	}
	a.engineWarmMu.Lock()
	if a.engineWarmStarted || a.enginesWarmDone.Load() {
		a.engineWarmMu.Unlock()
		return
	}
	jobs := snapshotEngineJobs(s)
	if len(jobs) == 0 {
		a.engineWarmMu.Unlock()
		return
	}
	a.engineWarmStarted = true
	if a.engineWarmCtx == nil {
		a.engineWarmCtx, a.engineWarmCancel = context.WithCancel(context.Background())
	}
	ctx := a.engineWarmCtx
	a.engineWarmMu.Unlock()
	go a.loadEngineJobs(ctx, jobs)
}

// loadEngineJobs compiles each engine in order until ctx is cancelled. Every
// key is attempted once; failures are logged so one broken policy does not
// hold readiness back.
func (a *App) loadEngineJobs(ctx context.Context, jobs []engineWarmJob) {
	for _, job := range jobs {
		if ctx.Err() != nil {
			return
		}
		if !a.loadEngineJob(ctx, job) {
			return
		}
	}
	a.enginesWarmDone.Store(true)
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
