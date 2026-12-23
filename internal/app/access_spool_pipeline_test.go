package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// recordingStore records every request id a successful store delivered;
// callsBeforeSuccess store calls fail first, simulating a database outage.
type recordingStore struct {
	mu                 sync.Mutex
	delivered          []string
	failuresRemaining  int
	injectFailureEvery int
}

func (s *recordingStore) store(_ context.Context, batch []accessEvent) error {
	if s.injectFailureEvery > 0 && len(s.delivered)%s.injectFailureEvery == 0 && len(batch) > 0 {
		return errors.New("database down")
	}
	if s.failuresRemaining > 0 {
		s.failuresRemaining--
		return errors.New("database down")
	}
	s.mu.Lock()
	for _, event := range batch {
		s.delivered = append(s.delivered, event.requestID)
	}
	s.mu.Unlock()
	return nil
}

func (s *recordingStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.delivered)
}

func (s *recordingStore) ids() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for _, id := range s.delivered {
		out[id]++
	}
	return out
}

func spoolLossTotal(a *App) uint64 {
	return a.spoolOverflow.Load() + a.spoolExpired.Load() + a.spoolCorrupt.Load() + a.spoolWriteFailed.Load()
}

// runSpooledLogger drives runAccessLogger with the spool on and pushes n
// events, then cancels once the store has quiesced.
func runSpooledLogger(t *testing.T, dir string, store *recordingStore, n int, stopWhen func(*recordingStore) bool) *App {
	t.Helper()
	spool, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 8192), spool: spool}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runAccessLogger(ctx, store.store)
	}()
	for i := 0; i < n; i++ {
		a.access <- accessEvent{at: time.Now(), requestID: fmt.Sprintf("e%d", i), method: "GET", status: 200, peer: "127.0.0.1", pathClass: "static"}
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if stopWhen(store) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	return a
}

func TestRunAccessLoggerSpoolOutage(t *testing.T) {
	dir := t.TempDir()
	store := &recordingStore{failuresRemaining: 3}
	a := runSpooledLogger(t, dir, store, 300, func(s *recordingStore) bool { return s.count() == 300 })
	if got := store.count(); got != 300 {
		t.Fatalf("delivered = %d, want 300", got)
	}
	ids := store.ids()
	if len(ids) != 300 {
		t.Fatalf("distinct delivered ids = %d, want 300", len(ids))
	}
	for id, n := range ids {
		if n != 1 {
			t.Fatalf("request %s delivered %d times", id, n)
		}
	}
	if a.loss.total() != 0 || spoolLossTotal(a) != 0 {
		t.Fatalf("dropped = %d, spool losses = %d; the outage must not lose requests", a.loss.total(), spoolLossTotal(a))
	}
	if got := a.spool.Snapshot().PendingEvents; got != 0 {
		t.Fatalf("pending = %d, want 0 after delivery", got)
	}
}

func TestRunAccessLoggerSpoolOverflow(t *testing.T) {
	dir := t.TempDir()
	spool, e := newAccessSpool(dir, 1<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 8192), spool: spool}
	store := &recordingStore{injectFailureEvery: 1} // never stores
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runAccessLogger(ctx, store.store)
	}()
	// Small events first: wait until they are durably spooled, so the
	// big batches cannot share a flush with them.
	for i := 0; i < 50; i++ {
		a.access <- accessEvent{at: time.Now(), requestID: fmt.Sprintf("s%d", i), method: "GET", status: 200, peer: "127.0.0.1"}
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && a.spool.Snapshot().PendingEvents < 50 {
		time.Sleep(10 * time.Millisecond)
	}
	if pending := a.spool.Snapshot().PendingEvents; pending < 50 {
		t.Fatalf("small events never spooled: pending = %d", pending)
	}
	// Then batches far beyond the cap: each event carries ~100 KiB.
	for time.Now().Before(deadline) && a.spoolOverflow.Load() == 0 {
		for i := 0; i < 10; i++ {
			a.access <- accessEvent{at: time.Now(), requestID: fmt.Sprintf("b%d", i), method: "GET", status: 200, peer: "127.0.0.1", evidence: &evidenceEvent{id: fmt.Sprintf("be%d", i), at: time.Now(), expires: time.Now().Add(time.Hour), data: make([]byte, 100<<10)}}
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if a.spoolOverflow.Load() == 0 {
		t.Fatal("overflow never tripped")
	}
	// Everything generated was either delivered, spooled or counted:
	// the store never succeeded, so every big batch that did not fit is
	// counted as overflow, and the small events sit in the spool.
	if a.loss.total() != a.spoolOverflow.Load() {
		t.Fatalf("dropped = %d, overflow = %d; the total counter and the cause must agree", a.loss.total(), a.spoolOverflow.Load())
	}
	if a.loss.databaseUnavailable.Load() != a.spoolOverflow.Load() {
		t.Fatalf("database-unavailable = %d, overflow = %d; a spool refusal must count as a database-unavailable loss", a.loss.databaseUnavailable.Load(), a.spoolOverflow.Load())
	}
	if a.loss.crashRecovery.Load() != 0 || a.loss.queueFull.Load() != 0 {
		t.Fatalf("unexpected coarse causes during a live outage: crashRecovery=%d queueFull=%d", a.loss.crashRecovery.Load(), a.loss.queueFull.Load())
	}
	if a.spoolExpired.Load() != 0 || a.spoolCorrupt.Load() != 0 || a.spoolWriteFailed.Load() != 0 {
		t.Fatalf("unexpected loss causes: expired=%d corrupt=%d writeFailed=%d", a.spoolExpired.Load(), a.spoolCorrupt.Load(), a.spoolWriteFailed.Load())
	}
	if pending := a.spool.Snapshot().PendingEvents; pending == 0 {
		t.Fatal("small events should sit in the spool behind the dead store")
	}
	if ids := store.ids(); len(ids) != 0 {
		t.Fatalf("store delivered %d requests while failing", len(ids))
	}
}

func TestRunAccessLoggerShutdownSpoolsLeftovers(t *testing.T) {
	dir := t.TempDir()
	spool, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 8192), spool: spool}
	store := &recordingStore{injectFailureEvery: 1} // never stores
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runAccessLogger(ctx, store.store)
	}()
	for i := 0; i < 120; i++ {
		a.access <- accessEvent{at: time.Now(), requestID: fmt.Sprintf("d%d", i), method: "GET", status: 200, peer: "127.0.0.1"}
	}
	// Wait until the events are durably spooled, then shut down mid-outage.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if snapshot := a.spool.Snapshot(); snapshot.PendingEvents >= 120 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if snapshot := a.spool.Snapshot(); snapshot.PendingEvents < 120 {
		t.Fatalf("pending = %d, want at least the 120 generated events", snapshot.PendingEvents)
	}
	cancel()
	<-done
	if a.loss.total() != 0 || spoolLossTotal(a) != 0 {
		t.Fatalf("dropped = %d, spool losses = %d; shutdown must not lose requests", a.loss.total(), spoolLossTotal(a))
	}
	// Restart over the same spool directory with a healthy store.
	recovered, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	b := &App{access: make(chan accessEvent, 8), spool: recovered}
	fresh := &recordingStore{}
	rctx, rcancel := context.WithCancel(context.Background())
	rdone := make(chan struct{})
	go func() {
		defer close(rdone)
		b.runAccessLogger(rctx, fresh.store)
	}()
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && fresh.count() < 120 {
		time.Sleep(10 * time.Millisecond)
	}
	rcancel()
	<-rdone
	if got := fresh.count(); got != 120 {
		t.Fatalf("replayed deliveries = %d, want 120", got)
	}
	ids := fresh.ids()
	if len(ids) != 120 {
		t.Fatalf("distinct replayed ids = %d, want 120", len(ids))
	}
	for id, n := range ids {
		if n != 1 {
			t.Fatalf("request %s replayed %d times", id, n)
		}
	}
	if b.loss.total() != 0 || spoolLossTotal(b) != 0 {
		t.Fatalf("replay dropped = %d, losses = %d", b.loss.total(), spoolLossTotal(b))
	}
}

// TestRunAccessLoggerTornTailCountsCrashRecovery proves the stage-2 wiring
// main reserved the crash-recovery cause for: events lost to a torn record
// tail while the spool replays after a restart are counted by the loss
// recorder under crash_recovery (and by the spool-corrupt gauge), keeping
// delivered + lost = generated honest.
func TestRunAccessLoggerTornTailCountsCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	spool, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 8192), spool: spool}
	dead := &recordingStore{injectFailureEvery: 1} // never stores
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runAccessLogger(ctx, dead.store)
	}()
	for i := 0; i < 40; i++ {
		a.access <- accessEvent{at: time.Now(), requestID: fmt.Sprintf("t%d", i), method: "GET", status: 200, peer: "127.0.0.1"}
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if snapshot := a.spool.Snapshot(); snapshot.PendingEvents >= 40 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	// The clean shutdown closed the segment; crash the disk after the fact by
	// appending a record header whose payload never arrives.
	appendTornTail(t, dir, 7)
	recovered, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	b := &App{access: make(chan accessEvent, 8), spool: recovered}
	fresh := &recordingStore{}
	rctx, rcancel := context.WithCancel(context.Background())
	rdone := make(chan struct{})
	go func() {
		defer close(rdone)
		b.runAccessLogger(rctx, fresh.store)
	}()
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && fresh.count() < 40 {
		time.Sleep(10 * time.Millisecond)
	}
	rcancel()
	<-rdone
	if got := fresh.count(); got != 40 {
		t.Fatalf("replayed deliveries = %d, want the 40 intact events", got)
	}
	if b.loss.crashRecovery.Load() != 7 || b.spoolCorrupt.Load() != 7 {
		t.Fatalf("crashRecovery = %d, spoolCorrupt = %d; the torn tail's 7 declared events must count as crash-recovery losses", b.loss.crashRecovery.Load(), b.spoolCorrupt.Load())
	}
	if b.loss.databaseUnavailable.Load() != 0 || b.loss.queueFull.Load() != 0 {
		t.Fatalf("unexpected coarse causes: databaseUnavailable=%d queueFull=%d", b.loss.databaseUnavailable.Load(), b.loss.queueFull.Load())
	}
	if total := b.loss.total(); total != 7 {
		t.Fatalf("loss total = %d, want 7", total)
	}
}

func TestAccessSpoolStatusSnapshot(t *testing.T) {
	var disabled App
	if snapshot := disabled.spool.Snapshot(); snapshot.Enabled || snapshot.Bytes != 0 || snapshot.PendingEvents != 0 {
		t.Fatalf("disabled spool snapshot: %+v", snapshot)
	}
	dir := t.TempDir()
	spool, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 8), spool: spool}
	if e := spool.Append(spoolTestBatch("x1", "x2"), time.Now()); e != nil {
		t.Fatal(e)
	}
	if snapshot := a.spool.Snapshot(); !snapshot.Enabled || snapshot.PendingEvents != 2 || snapshot.Bytes == 0 || snapshot.MaxBytes != 64<<20 || snapshot.MaxAgeSeconds != 3600 {
		t.Fatalf("snapshot: %+v", snapshot)
	}
}

// TestAccessSpoolReplayDedupe proves replay idempotency against a real
// database: a record stored before a crash, replayed after restart, stores
// no duplicate rows. It covers the full replay, a partially stored record
// (one row deleted between the store and the replay) and the fresh path.
func TestAccessSpoolReplayDedupe(t *testing.T) {
	cfg := testDB(t)
	ctx := context.Background()
	a, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	batch := []accessEvent{
		{at: time.Now(), requestID: "replay-a", method: "GET", status: 200, peer: "127.0.0.1", site: 41, pathClass: "static"},
		{at: time.Now(), requestID: "replay-b", method: "POST", status: 403, peer: "127.0.0.1", site: 41, pathClass: "api", blocked: true},
		{at: time.Now(), requestID: "replay-c", method: "GET", status: 200, peer: "127.0.0.1", site: 41, pathClass: "static"},
	}
	// Spool the batch, close, and reopen: every record past the
	// construction boundary is replayed.
	first, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	if e = first.Append(batch, time.Now()); e != nil {
		t.Fatal(e)
	}
	if e = first.Close(); e != nil {
		t.Fatal(e)
	}
	second, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = second.Close() }()
	read, e := second.next(time.Now())
	if e != nil || read.Record == nil || !read.Replayed {
		t.Fatalf("replayed record: %+v %v", read, e)
	}
	// The pre-crash store succeeded, then the process died before the
	// segment was deleted.
	if e = a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	storedCount := func() int {
		var n int
		if e := a.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE request_id = ANY($1)", []string{"replay-a", "replay-b", "replay-c"}).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	if n := storedCount(); n != 3 {
		t.Fatalf("stored rows = %d, want 3", n)
	}
	// Replay: the dedupe must skip every stored event.
	if e = a.storeSpooled(ctx, a.storeAccessBatch, read); e != nil {
		t.Fatal(e)
	}
	second.consume(len(read.Record.Events))
	if n := storedCount(); n != 3 {
		t.Fatalf("replay duplicated rows: %d, want 3", n)
	}
	// A partially stored record (one row lost between store and replay)
	// replays only the missing event.
	if _, e = a.db.Exec(ctx, "DELETE FROM access_logs WHERE request_id = $1", "replay-b"); e != nil {
		t.Fatal(e)
	}
	if n := storedCount(); n != 2 {
		t.Fatalf("rows after delete = %d, want 2", n)
	}
	if e = a.storeSpooled(ctx, a.storeAccessBatch, read); e != nil {
		t.Fatal(e)
	}
	if n := storedCount(); n != 3 {
		t.Fatalf("partial replay = %d rows, want 3", n)
	}
}
