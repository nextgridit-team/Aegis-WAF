package app

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testSpool(t *testing.T, dir string, maxBytes int64, maxAge time.Duration) *accessSpool {
	t.Helper()
	spool, e := newAccessSpool(dir, maxBytes, maxAge)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = spool.Close() })
	return spool
}

func spoolTestBatch(ids ...string) []accessEvent {
	batch := make([]accessEvent, len(ids))
	for n, id := range ids {
		batch[n] = accessEvent{at: time.Now(), requestID: id, method: "GET", status: 200, peer: "127.0.0.1", pathClass: "static", host: "example.test", duration: 3}
	}
	return batch
}

// spoolSegmentPaths lists the segment files currently on disk.
func spoolSegmentPaths(t *testing.T, dir string) []string {
	t.Helper()
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	var out []string
	for _, entry := range entries {
		if _, ok := spoolSegmentSeq(entry.Name()); ok {
			out = append(out, filepath.Join(dir, entry.Name()))
		}
	}
	return out
}

func TestAccessSpoolAppendReadConsume(t *testing.T) {
	dir := t.TempDir()
	spool := testSpool(t, dir, 64<<20, time.Hour)
	now := time.Now()
	if e := spool.Append(spoolTestBatch("a", "b"), now); e != nil {
		t.Fatal(e)
	}
	if e := spool.Append(spoolTestBatch("c"), now); e != nil {
		t.Fatal(e)
	}
	if got := spool.pending.Load(); got != 3 {
		t.Fatalf("pending = %d, want 3", got)
	}
	read, e := spool.next(now.Add(time.Second))
	if e != nil || read.Record == nil || len(read.Record.Events) != 2 || read.Record.Events[0].RequestID != "a" || read.Record.Events[1].RequestID != "b" {
		t.Fatalf("first record: %+v %v", read, e)
	}
	spool.consume(len(read.Record.Events))
	read, e = spool.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Record.Events[0].RequestID != "c" {
		t.Fatalf("second record: %+v %v", read, e)
	}
	spool.consume(1)
	read, e = spool.next(now.Add(time.Second))
	if e != nil || read.Record != nil || read.TornEvents != 0 {
		t.Fatalf("drained: %+v %v", read, e)
	}
	if got := spool.pending.Load(); got != 0 {
		t.Fatalf("pending after consume = %d, want 0", got)
	}
	read, e = spool.next(now.Add(time.Second))
	if e != nil || read.Record != nil {
		t.Fatal("spool regrew after drain")
	}
}

func TestAccessSpoolSealedSegmentsDeletedAfterDrain(t *testing.T) {
	dir := t.TempDir()
	// An 8 MiB cap gives a 2 MiB segment max, so ~40 batches of ~60 KiB
	// rotate across several segments.
	spool := testSpool(t, dir, 8<<20, time.Hour)
	now := time.Now()
	for i := 0; i < 40; i++ {
		batch := make([]accessEvent, 50)
		for n := range batch {
			batch[n] = accessEvent{at: now, requestID: fmt.Sprintf("r%d-%d", i, n), method: "GET", status: 200, peer: "127.0.0.1", evidence: &evidenceEvent{id: fmt.Sprintf("e%d-%d", i, n), at: now, expires: now.Add(time.Hour), data: make([]byte, 512)}}
		}
		if e := spool.Append(batch, now); e != nil {
			t.Fatal(e)
		}
	}
	if len(spoolSegmentPaths(t, dir)) < 2 {
		t.Fatal("expected rotation across several segments")
	}
	for {
		read, e := spool.next(now.Add(time.Second))
		if e != nil {
			t.Fatal(e)
		}
		if read.Record == nil {
			break
		}
		spool.consume(len(read.Record.Events))
	}
	remaining := spoolSegmentPaths(t, dir)
	if len(remaining) != 1 {
		t.Fatalf("sealed segments kept after drain: %v", remaining)
	}
	if spool.bytes.Load() >= 1<<20 {
		t.Fatalf("bytes = %d, want the drained prefix reclaimed", spool.bytes.Load())
	}
}

// TestAccessSpoolDrainContinuesPastDeletedSegment reproduces the kill-recovery
// failure: consuming the last record of a sealed segment unlinks that segment
// while the cursor still points at it, so the next read reports the spool
// drained and records in later segments, including fresh appends, stay
// unread. The drain must continue at the next segment instead.
func TestAccessSpoolDrainContinuesPastDeletedSegment(t *testing.T) {
	dir := t.TempDir()
	// An 8 MiB cap gives a 2 MiB segment max, so ~40 batches of ~60 KiB
	// rotate across several segments.
	first := testSpool(t, dir, 8<<20, time.Hour)
	now := time.Now()
	for i := 0; i < 40; i++ {
		batch := make([]accessEvent, 50)
		for n := range batch {
			batch[n] = accessEvent{at: now, requestID: fmt.Sprintf("r%d-%d", i, n), evidence: &evidenceEvent{id: fmt.Sprintf("e%d-%d", i, n), at: now, expires: now.Add(time.Hour), data: make([]byte, 512)}}
		}
		if e := first.Append(batch, now); e != nil {
			t.Fatal(e)
		}
	}
	if len(spoolSegmentPaths(t, dir)) < 2 {
		t.Fatal("expected rotation across several segments")
	}
	if e := first.Close(); e != nil {
		t.Fatal(e)
	}
	// The consumer reopens the spool after the process restarts.
	second := testSpool(t, dir, 8<<20, time.Hour)
	delivered := 0
	for {
		read, e := second.next(now.Add(time.Second))
		if e != nil {
			t.Fatal(e)
		}
		if read.Record == nil {
			break
		}
		delivered++
		second.consume(len(read.Record.Events))
	}
	if delivered != 40 {
		t.Fatalf("delivered %d records after drain, want 40: the drain stopped at the deleted sealed segment", delivered)
	}
	if got := second.pending.Load(); got != 0 {
		t.Fatalf("pending = %d after drain, want 0", got)
	}
	if remaining := spoolSegmentPaths(t, dir); len(remaining) != 1 {
		t.Fatalf("sealed segments kept after drain: %v", remaining)
	}
	// The record appended after recovery, on the same handle, must read back.
	if e := second.Append(spoolTestBatch("after"), now); e != nil {
		t.Fatal(e)
	}
	read, e := second.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Record.Events[0].RequestID != "after" {
		t.Fatalf("append after drain: %+v %v", read, e)
	}
	second.consume(1)
}

func TestAccessSpoolCapOverflow(t *testing.T) {
	dir := t.TempDir()
	spool := testSpool(t, dir, 1<<20, time.Hour)
	now := time.Now()
	// Each event carries ~100 KiB of evidence, so a 10-event batch is
	// far beyond the cap.
	batch := make([]accessEvent, 10)
	for n := range batch {
		batch[n] = accessEvent{at: now, requestID: fmt.Sprintf("big%d", n), evidence: &evidenceEvent{id: fmt.Sprintf("be%d", n), at: now, expires: now.Add(time.Hour), data: make([]byte, 100<<10)}}
	}
	before := spool.bytes.Load()
	if e := spool.Append(batch, now); !errors.Is(e, errSpoolFull) {
		t.Fatalf("append = %v, want errSpoolFull", e)
	}
	if spool.bytes.Load() != before {
		t.Fatalf("bytes changed on refused append: %d -> %d", before, spool.bytes.Load())
	}
	// A batch within the cap still appends.
	if e := spool.Append(spoolTestBatch("small"), now); e != nil {
		t.Fatal(e)
	}
}

func TestAccessSpoolAgeExpiry(t *testing.T) {
	dir := t.TempDir()
	spool := testSpool(t, dir, 64<<20, time.Minute)
	if e := spool.Append(spoolTestBatch("fresh", "mild"), time.Now()); e != nil {
		t.Fatal(e)
	}
	read, e := spool.next(time.Now().Add(2 * time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	if read.Record == nil || !read.Expired || len(read.Record.Events) != 2 {
		t.Fatalf("expired read: %+v", read)
	}
	spool.consume(len(read.Record.Events))
	if got := spool.pending.Load(); got != 0 {
		t.Fatalf("pending after expiry = %d, want 0", got)
	}
	read, e = spool.next(time.Now().Add(3 * time.Minute))
	if e != nil || read.Record != nil {
		t.Fatal("expired record resurfaced")
	}
}

func TestAccessSpoolRestartReplayFlag(t *testing.T) {
	dir := t.TempDir()
	first := testSpool(t, dir, 64<<20, time.Hour)
	now := time.Now()
	if e := first.Append(spoolTestBatch("old"), now); e != nil {
		t.Fatal(e)
	}
	read, e := first.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Replayed {
		t.Fatalf("live record flagged replayed: %+v %v", read, e)
	}
	first.consume(1)
	if e := first.Close(); e != nil {
		t.Fatal(e)
	}
	second := testSpool(t, dir, 64<<20, time.Hour)
	if e := second.Append(spoolTestBatch("new"), now); e != nil {
		t.Fatal(e)
	}
	read, e = second.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Record.Events[0].RequestID != "old" || !read.Replayed {
		t.Fatalf("pre-restart record not flagged replayed: %+v %v", read, e)
	}
	second.consume(1)
	read, e = second.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Record.Events[0].RequestID != "new" || read.Replayed {
		t.Fatalf("post-restart record flagged replayed: %+v %v", read, e)
	}
}

// appendTornTail writes a partial record at the end of the newest segment:
// a full header declaring count events and a truncated payload.
func appendTornTail(t *testing.T, dir string, count int) {
	t.Helper()
	segments := spoolSegmentPaths(t, dir)
	if len(segments) == 0 {
		t.Fatal("no segment to corrupt")
	}
	f, e := os.OpenFile(segments[len(segments)-1], os.O_WRONLY|os.O_APPEND, 0o600)
	if e != nil {
		t.Fatal(e)
	}
	header := make([]byte, accessSpoolHeaderBytes)
	binary.LittleEndian.PutUint32(header[0:4], 4096)
	binary.LittleEndian.PutUint32(header[4:8], 0)
	binary.LittleEndian.PutUint32(header[8:12], uint32(count))
	if _, e := f.Write(header); e != nil {
		t.Fatal(e)
	}
	if _, e := f.Write(make([]byte, 64)); e != nil {
		t.Fatal(e)
	}
	if e := f.Close(); e != nil {
		t.Fatal(e)
	}
}

func TestAccessSpoolTornTailIsRepaired(t *testing.T) {
	dir := t.TempDir()
	first := testSpool(t, dir, 64<<20, time.Hour)
	now := time.Now()
	if e := first.Append(spoolTestBatch("keep1"), now); e != nil {
		t.Fatal(e)
	}
	if e := first.Close(); e != nil {
		t.Fatal(e)
	}
	appendTornTail(t, dir, 7)
	// The torn tail only becomes visible after a restart, exactly as
	// after a crash: the constructor reads the on-disk size.
	second := testSpool(t, dir, 64<<20, time.Hour)
	read, e := second.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Record.Events[0].RequestID != "keep1" {
		t.Fatalf("valid record before torn tail: %+v %v", read, e)
	}
	second.consume(1)
	read, e = second.next(now.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if read.Record != nil || read.TornEvents != 7 {
		t.Fatalf("torn tail: %+v", read)
	}
	read, e = second.next(now.Add(time.Second))
	if e != nil || read.Record != nil || read.TornEvents != 0 {
		t.Fatalf("torn tail not truncated: %+v", read)
	}
	// Appends continue at the repaired end.
	if e := second.Append(spoolTestBatch("after"), now); e != nil {
		t.Fatal(e)
	}
	read, e = second.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Record.Events[0].RequestID != "after" {
		t.Fatalf("append after repair: %+v %v", read, e)
	}
	second.consume(1)
}

func TestAccessSpoolTornHeaderIsRepaired(t *testing.T) {
	dir := t.TempDir()
	first := testSpool(t, dir, 64<<20, time.Hour)
	now := time.Now()
	if e := first.Append(spoolTestBatch("keep"), now); e != nil {
		t.Fatal(e)
	}
	if e := first.Close(); e != nil {
		t.Fatal(e)
	}
	segments := spoolSegmentPaths(t, dir)
	f, e := os.OpenFile(segments[len(segments)-1], os.O_WRONLY|os.O_APPEND, 0o600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := f.Write([]byte("junk")); e != nil {
		t.Fatal(e)
	}
	if e := f.Close(); e != nil {
		t.Fatal(e)
	}
	second := testSpool(t, dir, 64<<20, time.Hour)
	read, e := second.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Record.Events[0].RequestID != "keep" {
		t.Fatalf("valid record: %+v %v", read, e)
	}
	second.consume(1)
	read, e = second.next(now.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	// A header shorter than its count field cannot report a count.
	if read.Record != nil || read.TornEvents != 0 {
		t.Fatalf("torn header: %+v", read)
	}
	read, e = second.next(now.Add(time.Second))
	if e != nil || read.Record != nil {
		t.Fatal("torn header not truncated")
	}
}

func TestAccessSpoolCorruptPayloadIsRepaired(t *testing.T) {
	dir := t.TempDir()
	first := testSpool(t, dir, 64<<20, time.Hour)
	now := time.Now()
	if e := first.Append(spoolTestBatch("keep"), now); e != nil {
		t.Fatal(e)
	}
	if e := first.Close(); e != nil {
		t.Fatal(e)
	}
	segments := spoolSegmentPaths(t, dir)
	f, e := os.OpenFile(segments[len(segments)-1], os.O_WRONLY|os.O_APPEND, 0o600)
	if e != nil {
		t.Fatal(e)
	}
	// Full-length record whose payload does not match its CRC.
	header := make([]byte, accessSpoolHeaderBytes)
	binary.LittleEndian.PutUint32(header[0:4], 32)
	binary.LittleEndian.PutUint32(header[4:8], 12345)
	binary.LittleEndian.PutUint32(header[8:12], 4)
	if _, e := f.Write(header); e != nil {
		t.Fatal(e)
	}
	if _, e := f.Write(make([]byte, 32)); e != nil {
		t.Fatal(e)
	}
	if e := f.Close(); e != nil {
		t.Fatal(e)
	}
	second := testSpool(t, dir, 64<<20, time.Hour)
	read, e := second.next(now.Add(time.Second))
	if e != nil || read.Record == nil || read.Record.Events[0].RequestID != "keep" {
		t.Fatalf("valid record: %+v %v", read, e)
	}
	second.consume(1)
	read, e = second.next(now.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if read.Record != nil || read.TornEvents != 4 {
		t.Fatalf("corrupt payload: %+v", read)
	}
}

func TestAccessSpoolConcurrentSnapshot(t *testing.T) {
	dir := t.TempDir()
	spool := testSpool(t, dir, 64<<20, time.Hour)
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			_ = spool.Snapshot()
		}
	}()
	now := time.Now()
	for i := 0; i < 200; i++ {
		if e := spool.Append(spoolTestBatch(fmt.Sprintf("s%d", i)), now); e != nil {
			t.Fatal(e)
		}
		read, e := spool.next(now)
		if e != nil {
			t.Fatal(e)
		}
		if read.Record != nil {
			spool.consume(len(read.Record.Events))
		}
	}
	stop.Store(true)
	wg.Wait()
	if got := spool.Snapshot().PendingEvents; got != 0 {
		t.Fatalf("pending = %d, want 0", got)
	}
}

func BenchmarkAccessSpoolAppend(b *testing.B) {
	dir := b.TempDir()
	spool, e := newAccessSpool(dir, 1<<30, time.Hour)
	if e != nil {
		b.Fatal(e)
	}
	defer func() { _ = spool.Close() }()
	batch := make([]accessEvent, 100)
	for n := range batch {
		batch[n] = accessEvent{at: time.Now(), requestID: token(), method: "GET", status: 200, peer: "127.0.0.1", pathClass: "static", host: "example.test", duration: 3}
	}
	b.ResetTimer()
	now := time.Now()
	for i := 0; i < b.N; i++ {
		if e := spool.Append(batch, now); e != nil {
			b.Fatal(e)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N*100), "events-total")
}

func BenchmarkAccessSpoolAppendReadConsume(b *testing.B) {
	dir := b.TempDir()
	spool, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		b.Fatal(e)
	}
	defer func() { _ = spool.Close() }()
	batch := make([]accessEvent, 100)
	for n := range batch {
		batch[n] = accessEvent{at: time.Now(), requestID: token(), method: "GET", status: 200, peer: "127.0.0.1", pathClass: "static", host: "example.test", duration: 3}
	}
	b.ResetTimer()
	now := time.Now()
	for i := 0; i < b.N; i++ {
		if e := spool.Append(batch, now); e != nil {
			b.Fatal(e)
		}
		read, e := spool.next(now)
		if e != nil {
			b.Fatal(e)
		}
		if read.Record == nil {
			b.Fatal("record vanished before consume")
		}
		spool.consume(len(read.Record.Events))
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N*100), "events-total")
}
