package app

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// The access spool is the durable stage between the in-memory access-log
// batches and PostgreSQL. A flushed batch is appended to an append-only
// segment file before the database write is attempted, so a database outage,
// a clean shutdown or a process crash cannot lose a batch that reached this
// layer; a drain cursor delivers records to the database in order and
// deletes each sealed segment once every record in it is stored. The spool
// is bounded by a byte cap and a record age cap: a batch that would exceed
// the cap is refused and counted, never silently dropped. A record is
// length-prefixed and CRC-checked, so a write torn by a crash is detected
// on the next read, its tail is truncated, and its declared event count is
// reported as a loss. Replay after a restart delivers records that already
// reached the database again only when the process died between the store
// and the segment deletion; the delivery layer deduplicates those by
// request id, so replay is idempotent.
//
// The spool never runs on the forwarding goroutine: batches reach it from
// the logger's own writer worker, and the append cost (one write plus one
// fsync per batch) lands there, not on request forwarding.

const (
	accessSpoolSegmentPrefix = "seg-"
	accessSpoolSegmentSuffix = ".log"
	// accessSpoolHeaderBytes is len | crc32 | events, all little-endian
	// uint32: the event count sits in the header so a torn payload still
	// reports exactly how many events the partial record held.
	accessSpoolHeaderBytes = 12
	// accessSpoolRecordVersion is the on-disk record format version.
	accessSpoolRecordVersion = 1
)

// errSpoolFull reports that appending a record would exceed the byte cap.
var errSpoolFull = errors.New("access spool byte cap reached")

// accessSpoolRecord is one flushed batch on disk. AppendedAt is the flush
// time the batch left the in-memory pipeline; it drives the age cap.
type accessSpoolRecord struct {
	Version    int                  `json:"v"`
	Events     []spooledAccessEvent `json:"events"`
	AppendedAt time.Time            `json:"at"`
}

// before orders positions: a record starting strictly before the
// construction boundary can already be in the database.
func (p spoolPosition) before(b spoolPosition) bool {
	if p.seq != b.seq {
		return p.seq < b.seq
	}
	return p.offset < b.offset
}

// accessSpoolRead is the result of one next() call.
type accessSpoolRead struct {
	// Record is the record at the cursor, or nil when the read stopped
	// at a torn tail.
	Record *accessSpoolRecord
	// Expired is true when the record is past the age cap; the caller
	// must count the loss and consume the record.
	Expired bool
	// TornEvents is the event count of a torn record at the tail: the
	// spool already truncated it, and the caller must count the loss.
	TornEvents int
	// Replayed is true when the record was on disk before this process
	// started; only those can already be in the database.
	Replayed bool
}

type accessSpool struct {
	dir      string
	maxBytes int64
	maxAge   time.Duration

	mu       sync.Mutex
	segments []*spoolSegment // index 0 is the oldest; only the last is active
	// cursor is the next record boundary to deliver.
	cursor spoolPosition
	// boundary is the end position at construction: records at or after
	// it were appended by this process and cannot be in the database yet.
	boundary spoolPosition
	// pendingRead/pendingNext remember the record next() returned until
	// consume() advances the cursor past it, so delivery can retry.
	pendingRead accessSpoolRead
	pendingNext spoolPosition
	// dirFile synchronizes segment creation and deletion.
	dirFile *os.File

	// bytes is the current total size of all segments; pending is the
	// event count not yet delivered. Both are read by metrics.
	bytes   atomic.Int64
	pending atomic.Int64
	// highSeq is the highest segment number seen.
	highSeq uint64
}

// newAccessSpool opens (and creates, when empty) the spool directory. It
// never deletes or rewrites existing records; torn tails are repaired by
// next() when the drain reaches them, so a crash between append and repair
// costs nothing.
func newAccessSpool(dir string, maxBytes int64, maxAge time.Duration) (*accessSpool, error) {
	if dir == "" {
		return nil, errors.New("access spool directory is required")
	}
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("access spool directory %q must be absolute", dir)
	}
	if maxBytes <= 0 || maxAge <= 0 {
		return nil, errors.New("access spool caps must be positive")
	}
	if e := os.MkdirAll(dir, 0o700); e != nil { //nolint:gosec // G703: operator-configured absolute directory, validated above; not request-derived
		return nil, fmt.Errorf("create access spool directory: %w", e)
	}
	segments, e := scanSpoolSegments(dir)
	if e != nil {
		return nil, e
	}
	s := &accessSpool{dir: dir, maxBytes: maxBytes, maxAge: maxAge, segments: segments}
	if n := len(segments); n > 0 {
		s.highSeq = segments[n-1].seq
		// The records found on disk are the replay backlog, so the pending
		// counter starts at their event count; consume and repair subtract
		// from it as the drain delivers them.
		s.pending.Store(countSpoolEvents(segments))
	}
	var total int64
	for _, seg := range segments {
		total += seg.size
	}
	s.bytes.Store(total)
	if e := initSpoolBoundary(s, segments); e != nil {
		return nil, e
	}
	return s, nil
}

// initSpoolBoundary opens the append segment and positions the drain cursor
// and replay boundary from the scanned segments.
func initSpoolBoundary(s *accessSpool, segments []*spoolSegment) error {
	if n := len(segments); n > 0 {
		last := segments[n-1]
		if e := s.openAppend(last); e != nil {
			return e
		}
		s.cursor = spoolPosition{seq: segments[0].seq}
		s.boundary = spoolPosition{seq: last.seq, offset: last.size}
		return nil
	}
	if e := s.rotateLocked(); e != nil {
		return e
	}
	s.boundary = spoolPosition{seq: s.highSeq}
	return nil
}

// Append writes one flushed batch as a record and makes it durable. It
// returns errSpoolFull when the record would exceed the byte cap; other
// errors are disk failures. The caller counts the batch as lost either way.
func (s *accessSpool) Append(batch []accessEvent, now time.Time) error {
	if len(batch) == 0 {
		return nil
	}
	if len(batch) > math.MaxUint32 {
		return fmt.Errorf("access spool batch of %d events is too large", len(batch))
	}
	record := accessSpoolRecord{Version: accessSpoolRecordVersion, Events: make([]spooledAccessEvent, len(batch)), AppendedAt: now}
	for n := range batch {
		event, e := spoolEvent(batch[n])
		if e != nil {
			return fmt.Errorf("marshal access spool record: %w", e)
		}
		record.Events[n] = event
	}
	payload, e := json.Marshal(record)
	if e != nil {
		return fmt.Errorf("marshal access spool record: %w", e)
	}
	if len(payload) > math.MaxUint32 {
		return fmt.Errorf("access spool record of %d bytes is too large", len(payload))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendLocked(payload, len(batch))
}

// appendLocked writes the record to the active segment, rotating when the
// segment reaches its size, and refuses records past the byte cap. The
// caller holds the lock.
func (s *accessSpool) appendLocked(payload []byte, events int) error {
	seg := s.segments[len(s.segments)-1]
	if seg.size >= s.segmentMax() {
		if e := s.rotateLocked(); e != nil {
			return e
		}
		seg = s.segments[len(s.segments)-1]
	}
	total := s.bytes.Load()
	recLen := int64(accessSpoolHeaderBytes) + int64(len(payload))
	if total+recLen > s.maxBytes {
		// The cap binds the disk the spool may claim; the drained
		// prefix is deleted, so a healthy database keeps it near zero.
		return errSpoolFull
	}
	if _, e := seg.file.Write(append(s.recordHeader(payload, events), payload...)); e != nil {
		return fmt.Errorf("write access spool record: %w", e)
	}
	if e := seg.file.Sync(); e != nil {
		return fmt.Errorf("sync access spool record: %w", e)
	}
	seg.size += recLen
	s.bytes.Add(recLen)
	s.pending.Add(int64(events))
	return nil
}

// recordHeader builds the 12-byte length, CRC and event-count prefix.
func (s *accessSpool) recordHeader(payload []byte, events int) []byte {
	header := make([]byte, accessSpoolHeaderBytes, accessSpoolHeaderBytes+len(payload))
	binary.LittleEndian.PutUint32(header[0:4], uint32(len(payload))) //nolint:gosec // G115: guarded by the MaxUint32 check in Append
	binary.LittleEndian.PutUint32(header[4:8], crc32.ChecksumIEEE(payload))
	binary.LittleEndian.PutUint32(header[8:12], uint32(events)) //nolint:gosec // G115: guarded by the MaxUint32 check in Append
	return header
}

// next returns the record at the drain cursor. A zero accessSpoolRead
// means the spool is drained. A torn tail is truncated before returning,
// with its declared event count reported as TornEvents.
func (s *accessSpool) next(now time.Time) (accessSpoolRead, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		seg, idx, ok := s.segmentAt(s.cursor.seq)
		if !ok {
			return accessSpoolRead{}, nil
		}
		if s.cursor.offset >= seg.size {
			if idx+1 < len(s.segments) {
				s.cursor = spoolPosition{seq: s.segments[idx+1].seq}
				continue
			}
			return accessSpoolRead{}, nil
		}
		payload, count, torn, e := s.readRecordLocked(seg)
		if e != nil {
			return accessSpoolRead{}, e
		}
		record := &accessSpoolRecord{}
		if e := json.Unmarshal(payload, record); torn || e != nil {
			// A torn tail, or a CRC-valid record that does not
			// parse, is dropped with its declared loss reported
			// rather than blocking the drain.
			if e := s.repairLocked(idx, count); e != nil {
				return accessSpoolRead{}, e
			}
			return accessSpoolRead{TornEvents: count}, nil
		}
		read := accessSpoolRead{Record: record, Replayed: s.cursor.before(s.boundary)}
		if now.Sub(record.AppendedAt) > s.maxAge {
			read.Expired = true
		}
		s.pendingRead = read
		s.pendingNext = spoolPosition{seq: s.cursor.seq, offset: s.cursor.offset + accessSpoolHeaderBytes + int64(len(payload))}
		return read, nil
	}
}

// readRecordLocked reads and verifies the record at the drain cursor. A
// torn or corrupt record is reported as torn=true with its declared event
// count so the caller can truncate the tail and account the loss.
func (s *accessSpool) readRecordLocked(seg *spoolSegment) ([]byte, int, bool, error) {
	header := make([]byte, accessSpoolHeaderBytes)
	n, e := s.readAt(seg, header, s.cursor.offset)
	if e != nil {
		return nil, 0, false, fmt.Errorf("read access spool segment: %w", e)
	}
	if n < accessSpoolHeaderBytes {
		return nil, tornHeaderEvents(header[:n]), true, nil
	}
	want := int64(binary.LittleEndian.Uint32(header[0:4]))
	crc := binary.LittleEndian.Uint32(header[4:8])
	count := int(binary.LittleEndian.Uint32(header[8:12]))
	remaining := seg.size - s.cursor.offset - accessSpoolHeaderBytes
	if want < 2 || want > remaining {
		// A record that cannot fit in the bytes that follow is
		// a torn write (or a corrupt length): report its
		// declared count and drop the tail.
		return nil, count, true, nil
	}
	payload := make([]byte, want)
	if _, e := s.readAt(seg, payload, s.cursor.offset+accessSpoolHeaderBytes); e != nil {
		return nil, 0, false, fmt.Errorf("read access spool record: %w", e)
	}
	if crc32.ChecksumIEEE(payload) != crc {
		return nil, count, true, nil
	}
	return payload, count, false, nil
}

// tornHeaderEvents reads the event count from a partial header, which is
// only present when at least the count field was written.
func tornHeaderEvents(data []byte) int {
	if len(data) < accessSpoolHeaderBytes {
		return 0
	}
	return int(binary.LittleEndian.Uint32(data[8:12]))
}

// consume advances the cursor past the record last returned by next and
// deletes sealed segments the cursor has fully passed. The active segment
// is never deleted: the append handle owns it.
func (s *accessSpool) consume(events int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingRead.Record == nil && !s.pendingRead.Expired {
		return
	}
	s.pendingRead = accessSpoolRead{}
	s.cursor = s.pendingNext
	if events > 0 {
		s.pending.Add(-int64(events))
	}
	s.deleteDrainedLocked()
}

// repairLocked truncates a torn tail at the cursor, reclaims its bytes and
// the pending event count, and clears the readahead.
func (s *accessSpool) repairLocked(idx int, count int) error {
	seg := s.segments[idx]
	if seg.file != nil {
		// The active segment: truncate through the append handle so
		// later appends (O_APPEND) land at the repaired end.
		if e := seg.file.Truncate(s.cursor.offset); e != nil {
			return fmt.Errorf("truncate access spool segment: %w", e)
		}
		if e := seg.file.Sync(); e != nil {
			return fmt.Errorf("sync access spool segment: %w", e)
		}
	} else if e := os.Truncate(seg.path, s.cursor.offset); e != nil {
		return fmt.Errorf("truncate access spool segment: %w", e)
	}
	if seg.size > s.cursor.offset {
		lost := seg.size - s.cursor.offset
		seg.size = s.cursor.offset
		s.bytes.Add(-lost)
	}
	s.pending.Add(-int64(count))
	s.pendingRead = accessSpoolRead{}
	return nil
}

// deleteDrainedLocked unlinks sealed segments the cursor has fully passed.
// The segment the cursor points at counts as passed once the cursor sits at
// its end, so removing it must move the cursor to the next segment: next
// resolves the cursor by seq, and a cursor left on the unlinked segment
// would report the whole spool drained, hiding every later record.
func (s *accessSpool) deleteDrainedLocked() {
	for len(s.segments) > 1 {
		seg := s.segments[0]
		if seg.file != nil {
			return // the active segment is never deleted
		}
		if s.cursor.seq == seg.seq && s.cursor.offset < seg.size {
			return // still draining this segment
		}
		if e := os.Remove(seg.path); e != nil {
			return
		}
		// A failed directory sync after a successful unlink can
		// resurrect the file after a crash; replay idempotency
		// handles that, so the sync failure is only logged.
		if e := s.syncDir(); e != nil {
			slog.Warn("access spool directory sync", "error", e)
		}
		s.bytes.Add(-seg.size)
		s.segments = s.segments[1:]
		if s.cursor.seq == seg.seq {
			// The cursor sat at this segment's end: the drain continues
			// at the next segment, so the cursor moves with it.
			s.cursor = spoolPosition{seq: s.segments[0].seq}
		}
	}
}

// accessSpoolSnapshot reports spool state for status and metrics.
type accessSpoolSnapshot struct {
	Enabled       bool  `json:"enabled"`
	Bytes         int64 `json:"bytes"`
	PendingEvents int64 `json:"pending_events"`
	MaxBytes      int64 `json:"max_bytes"`
	MaxAgeSeconds int64 `json:"max_age_seconds"`
}

func (s *accessSpool) Snapshot() accessSpoolSnapshot {
	if s == nil {
		return accessSpoolSnapshot{}
	}
	return accessSpoolSnapshot{Enabled: true, Bytes: s.bytes.Load(), PendingEvents: s.pending.Load(), MaxBytes: s.maxBytes, MaxAgeSeconds: int64(s.maxAge.Seconds())}
}
