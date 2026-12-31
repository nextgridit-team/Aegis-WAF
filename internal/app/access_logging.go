package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// assignAccessSequence stamps the event with this replica's ID and the next
// per-replica sequence number. It must run before any queue-full check: a
// dropped event still consumes its sequence, so a gap in the persisted log is
// detectable by any reader and reconciles with the loss counters.
func (a *App) assignAccessSequence(event *accessEvent) {
	event.replica = a.replicaID
	event.sequence = a.accessSequence.Add(1)
}

func (a *App) logEarlyRequest(r *http.Request, started time.Time, status int, source, signal, requestID string) {
	event := a.earlyAccessEvent(earlyRequest{r: r, started: started, status: status, source: source, signal: signal, requestID: requestID})
	select {
	case a.access <- event:
	default:
		a.loss.recordQueueFull(1)
		a.stdoutDropped.Add(1)
	}
}

// logWorker persists queued access events to the database. Stdout emission
// and spool appends start at once; only the database write waits for schema
// initialization, so an unavailable database or a schema setup still running
// does not hold events back from stdout or the spool, and a write attempted
// before the schema exists is held back instead of querying a missing table.
func (a *App) logWorker(ctx context.Context) {
	a.runAccessLogger(ctx, a.awaitSchemaStore(a.storeAccessBatch))
}

// errSchemaNotReady reports that a database write waited for schema
// initialization and its attempt ended before initialization had finished.
var errSchemaNotReady = errors.New("schema initialization not finished")

// awaitSchemaStore wraps store so each database write waits for schema
// initialization first. A write attempted while the schema setup is still
// running would query tables the setup has not created yet.
func (a *App) awaitSchemaStore(store func(context.Context, []accessEvent) error) func(context.Context, []accessEvent) error {
	return func(ctx context.Context, batch []accessEvent) error {
		if !a.waitInitialized(ctx) {
			return errSchemaNotReady
		}
		return store(ctx, batch)
	}
}

// Stdout is the first sink. A separate bounded queue isolates it from slow or
// unavailable PostgreSQL writes. Neither stage runs on the forwarding goroutine.
// With the access spool configured, the queue feeds the spool rather than
// PostgreSQL directly: every flushed batch is durable on disk before a
// database write is attempted, and a database outage backs up into the spool
// instead of dropping requests.
func (a *App) runAccessLogger(ctx context.Context, store func(context.Context, []accessEvent) error) {
	queueDepth := 8
	if a.spool != nil {
		queueDepth = 64
	}
	batches := make(chan []accessEvent, queueDepth)
	// The database writer keeps its own cancellation: the final batches must
	// still drain for up to 3 seconds after the logger context ends.
	writerCtx, stopWriter := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.RunWorker(writerCtx, "access-database", func(ctx context.Context) {
			a.runAccessDatabaseWriter(ctx, batches, store)
		})
	}()
	defer func() {
		close(batches)
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			stopWriter()
			<-done
		}
		stopWriter()
		for batch := range batches {
			if a.spool != nil {
				if err := a.spool.Append(batch, time.Now()); err != nil {
					a.countSpoolLoss(err, len(batch))
				}
				continue
			}
			a.loss.recordDatabaseUnavailable(uint64(len(batch)))
		}
		if a.spool != nil {
			if err := a.spool.Close(); err != nil {
				slog.Warn("access spool close", "error", err)
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	batch := make([]accessEvent, 0, 1000)
	defer func() {
		a.loss.recordDatabaseUnavailable(uint64(len(batch)))
		a.stdoutDropped.Add(uint64(len(batch)))
		for _, event := range batch {
			if event.releaseEvidence != nil {
				event.releaseEvidence()
			}
		}
	}()
	flush := func() { //nolint:contextcheck // the stdout event emitter logs outside the request action and uses its own context
		if len(batch) == 0 {
			return
		}
		for n := range batch {
			batch[n].enrich()
			if batch[n].requestID == "" {
				batch[n].requestID = token()
			}
			batch[n].stdoutEmitted = emitSecurityEvent(slog.Default(), batch[n]) == nil
			if !batch[n].stdoutEmitted {
				a.stdoutDropped.Add(1)
			}
		}
		select {
		case batches <- batch:
		default:
			a.loss.recordQueueFull(uint64(len(batch)))
		}
		batch = make([]accessEvent, 0, 1000)
	}
	for {
		select {
		case event := <-a.access:
			batch = append(batch, event)
			if len(batch) == 1000 {
				flush()
			}
		case <-tick.C:
			flush()
		case <-ctx.Done():
			for {
				select {
				case event := <-a.access:
					batch = append(batch, event)
					if len(batch) == 1000 {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

// runAccessDatabaseWriter drains the flushed-batch queue. Without a spool
// each batch gets one store attempt, exactly as before the spool existed.
// With a spool every batch is appended to disk first, then spooled records
// are delivered to PostgreSQL in order; a failed store attempt leaves the
// record at the drain cursor and is retried at most once per second.
func (a *App) runAccessDatabaseWriter(ctx context.Context, batches <-chan []accessEvent, store func(context.Context, []accessEvent) error) {
	if a.spool == nil {
		a.runAccessDirectWriter(ctx, batches, store)
		return
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	nextAttempt := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case batch, ok := <-batches:
			if !ok {
				if err := a.deliverSpooled(ctx, store); err != nil {
					slog.Warn("access spool final drain", "error", err)
				}
				return
			}
			if err := a.spool.Append(batch, time.Now()); err != nil {
				a.countSpoolLoss(err, len(batch))
			}
		case <-tick.C:
		}
		a.attemptSpoolDelivery(ctx, store, &nextAttempt)
	}
}

// attemptSpoolDelivery runs one drain pass once the retry backoff allows.
func (a *App) attemptSpoolDelivery(ctx context.Context, store func(context.Context, []accessEvent) error, nextAttempt *time.Time) {
	if time.Now().Before(*nextAttempt) {
		return
	}
	if err := a.deliverSpooled(ctx, store); err != nil {
		*nextAttempt = time.Now().Add(time.Second)
	}
}

// runAccessDirectWriter is the no-spool writer loop: one store attempt per
// batch, failures counted as drops.
func (a *App) runAccessDirectWriter(ctx context.Context, batches <-chan []accessEvent, store func(context.Context, []accessEvent) error) {
	for {
		select {
		case <-ctx.Done():
			return
		case batch, ok := <-batches:
			if !ok {
				return
			}
			a.storeDirectBatch(ctx, store, batch)
		}
	}
}

// storeDirectBatch makes one store attempt for a batch with no spool behind
// it; a failure drops the batch and counts it.
func (a *App) storeDirectBatch(ctx context.Context, store func(context.Context, []accessEvent) error, batch []accessEvent) {
	persisted := false
	defer func() {
		if !persisted {
			a.loss.recordDatabaseUnavailable(uint64(len(batch)))
		}
	}()
	work, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := store(work, batch); err == nil {
		persisted = true
	}
}

// deliverSpooled delivers spooled records to PostgreSQL until the spool is
// drained or a store attempt fails; the failed record stays at the drain
// cursor and the next pass retries it. Torn tails and expired records are
// counted as losses, never silently skipped.
func (a *App) deliverSpooled(ctx context.Context, store func(context.Context, []accessEvent) error) error {
	for {
		read, err := a.spool.next(time.Now())
		if err != nil {
			slog.Warn("access spool read", "error", err)
			return err
		}
		if read.TornEvents > 0 {
			a.countSpoolTorn(read.TornEvents)
			continue
		}
		if read.Record == nil {
			return nil
		}
		events := len(read.Record.Events)
		if read.Expired {
			a.countSpoolExpired(events)
			a.spool.consume(events)
			continue
		}
		if err := a.storeSpooled(ctx, store, read); err != nil {
			return err
		}
		a.spool.consume(events)
	}
}

// storeSpooled stores one spooled record. Records replayed from a previous
// process can already be in the database (a crash between the store and the
// segment deletion); their events are skipped by request id, which is a
// fresh 256-bit token per request, so replay is idempotent.
func (a *App) storeSpooled(ctx context.Context, store func(context.Context, []accessEvent) error, read accessSpoolRead) error {
	events, err := spoolAccessEvents(read.Record.Events)
	if err != nil {
		// A record whose fields no longer decode is counted as
		// corrupt and consumed, matching the whole-record policy:
		// never block the drain on an undecodable record.
		a.countSpoolTorn(len(read.Record.Events))
		a.spool.consume(len(read.Record.Events))
		return nil
	}
	work, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if !read.Replayed {
		return store(work, events)
	}
	// The replay dedupe queries access_logs itself rather than through store,
	// so it waits for schema initialization here too. Without a pool there is
	// nothing to query and nothing to wait for.
	if a.db != nil && !a.waitInitialized(work) {
		return errSchemaNotReady
	}
	stored, err := a.spoolStoredRequestIDs(work, events)
	if err != nil {
		return err
	}
	kept := make([]accessEvent, 0, len(events))
	for _, event := range events {
		if !stored[event.requestID] {
			kept = append(kept, event)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return store(work, kept)
}

// spoolStoredRequestIDs reports which request ids of a replayed batch are
// already stored; the access_logs index on request_id answers it without a
// table scan. An App built without a pool (test literals driving the
// logger with an injected store) cannot dedupe and delivers everything.
func (a *App) spoolStoredRequestIDs(ctx context.Context, events []accessEvent) (map[string]bool, error) {
	if a.db == nil {
		return nil, nil
	}
	ids := make([]string, len(events))
	for n := range events {
		ids[n] = events[n].requestID
	}
	rows, err := a.db.Query(ctx, "SELECT request_id FROM access_logs WHERE request_id = ANY($1)", ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stored := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		stored[id] = true
	}
	return stored, rows.Err()
}

// addEvents counts a non-negative event total into a loss counter; the
// guard keeps the conversion to uint64 safe.
func addEvents(counter *atomic.Uint64, events int) {
	if events > 0 {
		counter.Add(uint64(events))
	}
}

// countSpoolLoss accounts a batch the spool refused or failed to persist.
// The spool is the writer's durable sink: a refusal or write failure is a
// delivery-layer loss, recorded as database-unavailable at the coarse cause
// (the by-cause gauge keeps the fine-grained reason) so the per-replica
// arithmetic delivered + lost = generated stays honest.
func (a *App) countSpoolLoss(err error, events int) {
	if errors.Is(err, errSpoolFull) {
		addEvents(&a.spoolOverflow, events)
	} else {
		addEvents(&a.spoolWriteFailed, events)
	}
	if events > 0 {
		a.loss.recordDatabaseUnavailable(uint64(events))
	}
}

// countSpoolTorn accounts events lost to a torn record tail, found while
// replaying the spool after a restart: the crash-recovery cause.
func (a *App) countSpoolTorn(events int) {
	addEvents(&a.spoolCorrupt, events)
	if events > 0 {
		a.loss.recordCrashRecovery(uint64(events))
	}
}

// countSpoolExpired accounts events dropped past the spool age cap while the
// spool was being drained: the durability promise ran out, recorded as a
// crash-recovery loss (the by-cause gauge keeps the fine-grained reason).
func (a *App) countSpoolExpired(events int) {
	addEvents(&a.spoolExpired, events)
	if events > 0 {
		a.loss.recordCrashRecovery(uint64(events))
	}
}
