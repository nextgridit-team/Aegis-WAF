package app

import (
	"sync"
	"sync/atomic"
	"time"
)

// accessLossCounters records why access events were dropped before reaching
// the access log. Queue-full means the in-memory queue rejected the event at
// emission; database-unavailable means an accepted event never persisted
// because the writer's insert failed or was cut off at shutdown — with a
// spool configured, a batch the spool refused or failed to write counts here
// too, the spool being the writer's durable sink; crash recovery means a
// spooled event was dropped while the spool was being replayed — a torn tail
// found after a restart, or a record past the spool's age cap. Every drop
// site must record exactly one cause, so the total reconciles with the
// per-replica sequence counter: delivered + lost = generated.
type accessLossCounters struct {
	queueFull           atomic.Uint64
	databaseUnavailable atomic.Uint64
	crashRecovery       atomic.Uint64
	mu                  sync.Mutex
	buckets             []accessLossBucket
}

// accessLossBucketCount is the longest live summary window in seconds plus
// one; that covers both ends of a 60-minute window without a ring collision.
const accessLossBucketCount = 3601

// accessLossBucket holds the losses recorded during one Unix second.
type accessLossBucket struct {
	sec                 int64
	queueFull           uint64
	databaseUnavailable uint64
	crashRecovery       uint64
}

func (l *accessLossCounters) recordQueueFull(n uint64) {
	if n > 0 {
		l.recordAt(time.Now(), n, 0, 0)
	}
}
func (l *accessLossCounters) recordDatabaseUnavailable(n uint64) {
	if n > 0 {
		l.recordAt(time.Now(), 0, n, 0)
	}
}

// recordCrashRecovery counts events lost while the spool was replayed after a
// restart — a torn record tail, or a record past the spool's age cap.
func (l *accessLossCounters) recordCrashRecovery(n uint64) {
	if n > 0 {
		l.recordAt(time.Now(), 0, 0, n)
	}
}

// recordAt adds one loss at the given time to the lifetime counters and the
// per-second window ring.
func (l *accessLossCounters) recordAt(at time.Time, queueFull, databaseUnavailable, crashRecovery uint64) {
	if queueFull == 0 && databaseUnavailable == 0 && crashRecovery == 0 {
		return
	}
	l.queueFull.Add(queueFull)
	l.databaseUnavailable.Add(databaseUnavailable)
	l.crashRecovery.Add(crashRecovery)
	sec := at.Unix()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = make([]accessLossBucket, accessLossBucketCount)
	}
	bucket := &l.buckets[sec%accessLossBucketCount]
	if bucket.sec != sec {
		*bucket = accessLossBucket{sec: sec}
	}
	bucket.queueFull += queueFull
	bucket.databaseUnavailable += databaseUnavailable
	bucket.crashRecovery += crashRecovery
}

// window returns the loss recorded between since and now, across all causes.
func (l *accessLossCounters) window(since, now time.Time) accessLossSnapshot {
	sinceSec, nowSec := since.Unix(), now.Unix()
	if sinceSec > nowSec {
		return accessLossSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out accessLossSnapshot
	for _, bucket := range l.buckets {
		if bucket.sec == 0 || bucket.sec < sinceSec || bucket.sec > nowSec {
			continue
		}
		out.QueueFull += bucket.queueFull
		out.DatabaseUnavailable += bucket.databaseUnavailable
		out.CrashRecovery += bucket.crashRecovery
	}
	out.Total = out.QueueFull + out.DatabaseUnavailable + out.CrashRecovery
	return out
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
