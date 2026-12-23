package app

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// spoolSegment is one sealed or active segment file. seq is its number;
// files are named seg-%08d.log so directory order is delivery order.
type spoolSegment struct {
	seq  uint64
	path string
	file *os.File // append handle, active segment only
	size int64
}

// spoolPosition identifies a record boundary: the segment number and the
// byte offset within it.
type spoolPosition struct {
	seq    uint64
	offset int64
}

// scanSpoolSegments lists existing segment files in sequence order.
func scanSpoolSegments(dir string) ([]*spoolSegment, error) {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil, fmt.Errorf("read access spool directory: %w", e)
	}
	var segments []*spoolSegment
	for _, entry := range entries {
		seq, ok := spoolSegmentSeq(entry.Name())
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		info, e := entry.Info()
		if e != nil {
			return nil, fmt.Errorf("stat access spool segment: %w", e)
		}
		segments = append(segments, &spoolSegment{seq: seq, path: filepath.Join(dir, entry.Name()), size: info.Size()})
	}
	sort.Slice(segments, func(i, j int) bool { return segments[i].seq < segments[j].seq })
	return segments, nil
}

// spoolSegmentSeq parses a segment file name; false for other names.
func spoolSegmentSeq(name string) (uint64, bool) {
	if len(name) <= len(accessSpoolSegmentPrefix)+len(accessSpoolSegmentSuffix) {
		return 0, false
	}
	if name[:len(accessSpoolSegmentPrefix)] != accessSpoolSegmentPrefix || name[len(name)-len(accessSpoolSegmentSuffix):] != accessSpoolSegmentSuffix {
		return 0, false
	}
	digits := name[len(accessSpoolSegmentPrefix) : len(name)-len(accessSpoolSegmentSuffix)]
	if len(digits) == 0 || len(digits) > 20 {
		return 0, false
	}
	var seq uint64
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
		if seq > ^uint64(0)/10 {
			return 0, false
		}
		seq = seq*10 + uint64(c-'0')
	}
	return seq, true
}

// segmentMax is the rotation size: a quarter of the byte cap, clamped so a
// full spool always spans several segments (which deletion can reclaim)
// without creating thousands of files.
func (s *accessSpool) segmentMax() int64 {
	size := s.maxBytes / 4
	if size < 64<<10 {
		return 64 << 10
	}
	if size > 8<<20 {
		return 8 << 20
	}
	return size
}

// openAppend opens the active segment for appending.
func (s *accessSpool) openAppend(seg *spoolSegment) error {
	f, e := os.OpenFile(seg.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if e != nil {
		return fmt.Errorf("open access spool segment: %w", e)
	}
	if e := s.syncDir(); e != nil {
		_ = f.Close()
		return e
	}
	seg.file = f
	return nil
}

// syncDir flushes a directory change (creation or deletion) to disk.
func (s *accessSpool) syncDir() error {
	if s.dirFile == nil {
		f, e := os.Open(s.dir) //nolint:gosec // G703: operator-configured absolute directory; not request-derived
		if e != nil {
			return fmt.Errorf("open access spool directory: %w", e)
		}
		s.dirFile = f
	}
	if e := s.dirFile.Sync(); e != nil {
		return fmt.Errorf("sync access spool directory: %w", e)
	}
	return nil
}

// rotateLocked seals the active segment and creates the next one. The
// caller holds the lock.
func (s *accessSpool) rotateLocked() error {
	if n := len(s.segments); n > 0 {
		last := s.segments[n-1]
		if last.file != nil {
			if e := last.file.Sync(); e != nil {
				return fmt.Errorf("sync access spool segment: %w", e)
			}
			if e := last.file.Close(); e != nil {
				return fmt.Errorf("close access spool segment: %w", e)
			}
			last.file = nil
		}
	}
	seq := s.highSeq + 1
	seg := &spoolSegment{seq: seq, path: filepath.Join(s.dir, fmt.Sprintf("%s%08d%s", accessSpoolSegmentPrefix, seq, accessSpoolSegmentSuffix))}
	if e := s.openAppend(seg); e != nil {
		return e
	}
	s.segments = append(s.segments, seg)
	s.highSeq = seq
	if s.cursor == (spoolPosition{}) {
		s.cursor = spoolPosition{seq: seq}
	}
	return nil
}

// Close releases the active segment handle. The spool is closed by the
// access-log worker after its final drain appends.
func (s *accessSpool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirFile != nil {
		_ = s.dirFile.Close()
		s.dirFile = nil
	}
	if n := len(s.segments); n > 0 {
		last := s.segments[n-1]
		if last.file != nil {
			e := last.file.Sync()
			if ce := last.file.Close(); e == nil {
				e = ce
			}
			last.file = nil
			return e
		}
	}
	return nil
}

// segmentAt finds the segment with the given sequence number and its index.
func (s *accessSpool) segmentAt(seq uint64) (*spoolSegment, int, bool) {
	for i, seg := range s.segments {
		if seg.seq == seq {
			return seg, i, true
		}
	}
	return nil, 0, false
}

// readAt reads len(p) bytes at off through a fresh read handle; the append
// handle is write-only. It returns the bytes read, so a short read at the
// tail is a torn record, not an error.
func (s *accessSpool) readAt(seg *spoolSegment, p []byte, off int64) (int, error) {
	f, e := os.Open(seg.path)
	if e != nil {
		return 0, e
	}
	defer func() { _ = f.Close() }()
	read := 0
	for read < len(p) {
		n, e := f.ReadAt(p[read:], off+int64(read))
		read += n
		if e != nil {
			if errors.Is(e, io.EOF) {
				return read, nil
			}
			return read, e
		}
	}
	return read, nil
}

// countSpoolEvents restores the pending counter after a restart: it sums the
// event counts of every readable record, stopping where the drain's repair
// would stop, so the consume and repair subtractions during replay land on a
// counter that holds those events.
func countSpoolEvents(segments []*spoolSegment) int64 {
	var total int64
	for _, seg := range segments {
		count, ok := countSegmentEvents(seg)
		total += count
		if !ok {
			break
		}
	}
	return total
}

// countSegmentEvents walks one segment's records and returns their event
// count. ok is false when the walk stopped at a torn or corrupt record; the
// returned count then includes that record's declared events, which the
// drain's repair subtracts when it truncates the tail.
func countSegmentEvents(seg *spoolSegment) (int64, bool) {
	f, e := os.Open(seg.path)
	if e != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	var total int64
	for off := int64(0); off < seg.size; {
		count, length, ok, e := spoolRecordAt(f, off, seg.size)
		if e != nil {
			return total, false
		}
		if !ok {
			return total + count, false
		}
		total += count
		off += length
	}
	return total, true
}

// spoolRecordAt reads the record at off in an open segment and reports its
// declared event count and total length. ok is false for a truncated or
// corrupt record — the ones the drain's repair drops — and the count then
// holds the declared events of that record, which the repair subtracts.
func spoolRecordAt(f *os.File, off, segSize int64) (count, length int64, ok bool, err error) {
	header := make([]byte, accessSpoolHeaderBytes)
	n, e := f.ReadAt(header, off)
	if e != nil && !errors.Is(e, io.EOF) {
		return 0, 0, false, e
	}
	if n < accessSpoolHeaderBytes {
		return 0, 0, false, nil // torn header: the drain reports no events for it
	}
	want := int64(binary.LittleEndian.Uint32(header[0:4]))
	crc := binary.LittleEndian.Uint32(header[4:8])
	count = int64(binary.LittleEndian.Uint32(header[8:12]))
	if want < 2 || want > segSize-off-accessSpoolHeaderBytes {
		// A torn write: its declared count is the loss the repair reports.
		return count, 0, false, nil
	}
	payload := make([]byte, want)
	if _, e := f.ReadAt(payload, off+accessSpoolHeaderBytes); e != nil {
		return 0, 0, false, e
	}
	if crc32.ChecksumIEEE(payload) != crc {
		return count, 0, false, nil // corrupt payload: the drain repairs it the same way
	}
	return count, accessSpoolHeaderBytes + want, true, nil
}
