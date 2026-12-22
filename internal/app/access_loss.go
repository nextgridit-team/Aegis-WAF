package app

import "sync/atomic"

// accessLossCounters records why access events were dropped before reaching
// the access log. Queue-full means the in-memory queue rejected the event at
// emission; database-unavailable means an accepted event never persisted
// because the writer's insert failed or was cut off at shutdown; crash
// recovery is reserved for the stage-2 work that replays a spool after a
// restart. Every drop site must record exactly one cause, so the total
// reconciles with the per-replica sequence counter: delivered + lost =
// generated.
type accessLossCounters struct {
	queueFull           atomic.Uint64
	databaseUnavailable atomic.Uint64
	crashRecovery       atomic.Uint64
}

func (l *accessLossCounters) recordQueueFull(n uint64) {
	if n > 0 {
		l.queueFull.Add(n)
	}
}
func (l *accessLossCounters) recordDatabaseUnavailable(n uint64) {
	if n > 0 {
		l.databaseUnavailable.Add(n)
	}
}

// total is the count of access events this replica dropped for any cause.
func (l *accessLossCounters) total() uint64 {
	return l.queueFull.Load() + l.databaseUnavailable.Load() + l.crashRecovery.Load()
}

type accessLossSnapshot struct {
	QueueFull           uint64 `json:"queue_full"`
	DatabaseUnavailable uint64 `json:"database_unavailable"`
	CrashRecovery       uint64 `json:"crash_recovery"`
	Total               uint64 `json:"total"`
}

func (l *accessLossCounters) snapshot() accessLossSnapshot {
	return accessLossSnapshot{
		QueueFull:           l.queueFull.Load(),
		DatabaseUnavailable: l.databaseUnavailable.Load(),
		CrashRecovery:       l.crashRecovery.Load(),
		Total:               l.total(),
	}
}
