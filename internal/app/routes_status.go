package app

import "net/http"

// statusRoutes registers the liveness, readiness and replica status routes
// of the management API.
func statusRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { respond(w, 200, map[string]bool{"alive": true}) })
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !a.ready() {
			respond(w, 503, map[string]bool{"ready": false})
			return
		}
		respond(w, 200, map[string]bool{"ready": true})
	})
	m.HandleFunc("GET /api/status", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		var v int64
		if s := a.active.Load(); s != nil {
			v = s.version
		}
		storage := a.storageStatusForEndpoint(r.Context())
		respond(w, 200, map[string]any{"configuration_version": v, "database_available": a.dbOK.Load(), "propagation_seconds": a.cfg.Refresh.Seconds(), "dropped_evidence_samples": a.evidenceDropped.Load(), "background_worker_panics": a.workerPanics.Load(), "snapshot_cache_enabled": a.cfg.SnapshotCacheFile != "", "snapshot_cache_available": a.cacheAvailable.Load(), "snapshot_cache_restored": a.cacheRestored.Load(), "dropped_access_logs": a.loss.total(), "dropped_access_logs_by_cause": a.loss.snapshot(), "access_events_generated": a.accessSequence.Load(), "dropped_stdout_logs": a.stdoutDropped.Load(), "access_spool": a.spool.Snapshot(), "dropped_spool_overflow": a.spoolOverflow.Load(), "dropped_spool_expired": a.spoolExpired.Load(), "dropped_spool_corrupt": a.spoolCorrupt.Load(), "dropped_spool_write_failed": a.spoolWriteFailed.Load(), "management_plaintext_non_loopback": a.cfg.ManagementPlaintextNonLoopback(), "storage": storage, "connections": a.connectionStatus()})
		return nil
	}))
}

func init() { registerRoutes(statusRoutes) }
