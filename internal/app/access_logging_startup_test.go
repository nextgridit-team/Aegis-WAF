package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The access-log worker emits to stdout and appends to the spool from the
// start. A schema setup still running, or a database that is unavailable,
// must not hold back the stages that do not need the database.
func TestAccessLoggerPublishesBeforeSchemaReady(t *testing.T) {
	var lines logTestBuffer
	restore := swapDefaultLogger(&lines)
	defer restore()
	spool, e := newAccessSpool(t.TempDir(), 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a := &App{access: make(chan accessEvent, 64), spool: spool, replicaID: "startup-replica"}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.logWorker(ctx)
	}()
	event := accessEvent{requestID: "startup-publish", host: "startup.example.com", siteName: "Startup", at: time.Now(), method: "GET", status: 503, peer: "192.0.2.20", responseSource: "gateway_error"}
	a.assignAccessSequence(&event)
	a.access <- event
	deadline := time.Now().Add(5 * time.Second)
	var stdoutOK bool
	var pending int64
	for time.Now().Before(deadline) {
		stdoutOK = strings.Contains(lines.String(), "startup-publish")
		pending = a.spool.Snapshot().PendingEvents
		if stdoutOK && pending >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if !stdoutOK {
		t.Fatal("access event did not reach stdout while schema initialization was unfinished")
	}
	if pending != 1 {
		t.Fatalf("spooled events = %d, want 1", pending)
	}
	if a.stdoutDropped.Load() != 0 {
		t.Fatalf("stdout dropped = %d, want 0", a.stdoutDropped.Load())
	}
}

// The database write waits for schema initialization: an attempt made while
// setup is still running does not reach the database, runs once it finishes,
// and is refused when the worker stops first.
func TestAccessStoreWaitsForSchemaReady(t *testing.T) {
	a := &App{}
	store := &recordingStore{}
	gated := a.awaitSchemaStore(store.store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- gated(ctx, []accessEvent{{requestID: "waiting"}}) }()
	select {
	case e := <-done:
		t.Fatalf("store ran before schema initialization finished: %v", e)
	case <-time.After(150 * time.Millisecond):
	}
	a.initialized.Store(true)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if store.ids()["waiting"] != 1 {
		t.Fatal("store did not run after schema initialization finished")
	}
	a.initialized.Store(false)
	stopped, cancelStopped := context.WithCancel(context.Background())
	cancelStopped()
	if e := gated(stopped, []accessEvent{{requestID: "stopped"}}); e == nil {
		t.Fatal("store reported success while schema initialization was unfinished")
	}
	if store.ids()["stopped"] != 0 {
		t.Fatal("store ran after its context ended")
	}
}

// A spool record replayed from a previous process is deduplicated against
// access_logs before it is stored, and that query waits for schema
// initialization like the store itself.
func TestAccessSpoolReplayWaitsForSchemaReady(t *testing.T) {
	cfg := testDB(t)
	ctx := context.Background()
	// This branch's testDB gives a fresh empty schema, unlike the prepared
	// template database on the default branch; lay the schema first so the
	// test starts where it expects to.
	setup, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	if e = setup.initialize(ctx); e != nil {
		setup.Close()
		t.Fatal(e)
	}
	setup.Close()
	a, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	dir := t.TempDir()
	first, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	batch := []accessEvent{{at: time.Now(), requestID: "replay-wait", method: "GET", status: 200, peer: "127.0.0.1", pathClass: "static"}}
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
	defer func() {
		if closeErr := second.Close(); closeErr != nil {
			t.Errorf("close spool: %v", closeErr)
		}
	}()
	read, e := second.next(time.Now())
	if e != nil || read.Record == nil || !read.Replayed {
		t.Fatalf("replayed record: %+v %v", read, e)
	}
	short, cancelShort := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancelShort()
	if e = a.storeSpooled(short, a.storeAccessBatch, read); !errors.Is(e, errSchemaNotReady) {
		t.Fatalf("replay before schema initialization returned %v, want the schema-not-ready error", e)
	}
	var stored int
	if e = a.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE request_id=$1", "replay-wait").Scan(&stored); e != nil {
		t.Fatal(e)
	}
	if stored != 0 {
		t.Fatalf("stored rows before schema initialization = %d, want 0", stored)
	}
	a.initialized.Store(true)
	if e = a.storeSpooled(ctx, a.storeAccessBatch, read); e != nil {
		t.Fatal(e)
	}
	if e = a.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE request_id=$1", "replay-wait").Scan(&stored); e != nil {
		t.Fatal(e)
	}
	if stored != 1 {
		t.Fatalf("replayed rows = %d, want 1", stored)
	}
}
