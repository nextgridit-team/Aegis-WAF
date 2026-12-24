package app

import (
	"encoding/base64"
	"math"
	"sort"
	"strconv"
	"sync"
	"time"
)

// The client risk memory backend (the Redis/Dragonfly backend lives in
// client_risk_shared.go): one identity's record, the mutex-guarded
// 100,000-record map with idle eviction, and the lazy-decay contribution
// pass the enforcement ladder evaluates inside.

// riskRecord is one identity's reputation in the memory backend; the Redis
// backend stores the same fields in a hash.
type riskRecord struct {
	score      float64
	at         time.Time
	first      time.Time
	expires    time.Time
	site       int64
	kind       string
	ip         string
	halfLife   time.Duration
	thresholds [4]int
	counts     [riskSignalCount]int
	points     [riskSignalCount]int
	block      riskBlockState
}

// riskLimiter is the memory backend in the floodLimiter shape: one
// mutex-guarded map capped at 100,000 records, idle-evicted after the
// record TTL, cleaned at most once a minute.
type riskLimiter struct {
	sync.Mutex
	records map[string]*riskRecord
	cleaned time.Time
}

// contribute applies an operation atomically under the limiter lock. New
// records past the cap are admitted unscored with overflow signalled — the
// flood layer's admit-and-signal precedent.
func (l *riskLimiter) contribute(now time.Time, op riskOperation) riskUpdateResult {
	var out riskUpdateResult
	l.Lock()
	defer l.Unlock()
	if l.records == nil {
		l.records = map[string]*riskRecord{}
	}
	l.cleanExpired(now)
	out.scores = make([]float64, len(op.writes))
	out.scored = make([]bool, len(op.writes))
	for i, write := range op.writes {
		l.applyWrite(now, op, i, write, &out)
	}
	return out
}

// cleanExpired drops expired records at most once a minute, mirroring the
// flood limiter's housekeeping discipline.
func (l *riskLimiter) cleanExpired(now time.Time) {
	if now.Sub(l.cleaned) <= time.Minute {
		return
	}
	l.cleaned = now
	for key, rec := range l.records {
		if now.After(rec.expires) {
			delete(l.records, key)
		}
	}
}

// applyWrite folds one write's counts into its record under the limiter lock,
// creating the record when the key is new and the cap admits it.
func (l *riskLimiter) applyWrite(now time.Time, op riskOperation, i int, write riskWrite, out *riskUpdateResult) {
	if write.kind == "" {
		return
	}
	rec, ok := l.records[write.key]
	if !ok && len(l.records) >= riskRecordCap {
		out.overflow = true
		return
	}
	if !ok {
		rec = &riskRecord{first: now, site: op.site, kind: write.kind, ip: op.ip, halfLife: op.halfLife, thresholds: op.thresholds, expires: now.Add(riskRecordTTL(op.halfLife))}
		l.records[write.key] = rec
	}
	rec.score = riskDecay(rec.score, rec.at, now, rec.halfLife)
	for signal, count := range write.counts {
		if count == 0 {
			continue
		}
		rec.counts[signal] += count
		rec.points[signal] += count * op.weights[signal]
		rec.score += float64(count * op.weights[signal])
	}
	rec.at = now
	rec.halfLife = op.halfLife
	rec.thresholds = op.thresholds
	rec.ip = op.ip
	rec.expires = now.Add(riskRecordTTL(op.halfLife))
	out.scores[i] = rec.score
	out.scored[i] = true
	if op.enforce && i == 0 {
		// The tier ladder runs on the evaluated record after this request's
		// contributions (design part 4): the boundary-crossing request is
		// acted on, not the next one.
		ladder := riskLadderConfig{thresholds: op.thresholds, blockMinutes: op.blockMinutes, escalationFactor: op.escalationFactor, halfLife: op.halfLife}
		enforcement := enforceRiskTier(rec.score, rec.block, ladder, now)
		rec.block = enforcement.state
		out.enforced = true
		out.enforcement = enforcement
	}
}

// riskRecordView is the backend-neutral read shape: the score decayed at read
// time plus the record's stored configuration and counters.
type riskRecordView struct {
	key          string
	site         int64
	kind         string
	ip           string
	score        float64
	halfLifeS    int
	thresholds   [4]int
	counts       [riskSignalCount]int
	points       [riskSignalCount]int
	first        time.Time
	at           time.Time
	expires      time.Time
	blockedUntil time.Time
}

// riskListQuery is one page request: the site to list, the page size and the
// score keyset cursor. The cursor is best-effort: scores decay continuously,
// so pages are a snapshot view (documented in the API twin).
type riskListQuery struct {
	site        int64
	limit       int
	cursorScore float64
	hasCursor   bool
}

type riskListResult struct {
	views []riskRecordView
	next  string
}

// riskCursor is the opaque cursor payload: the score of the last client on
// the previous page.
func encodeRiskCursor(score float64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatFloat(score, 'g', -1, 64)))
}

func decodeRiskCursor(cursor string) (float64, bool, error) {
	if cursor == "" {
		return 0, false, nil
	}
	if len(cursor) > investigationCursorMax {
		return 0, false, invalid("cursor is too long")
	}
	raw, e := base64.RawURLEncoding.DecodeString(cursor)
	if e != nil {
		return 0, false, invalid("cursor is malformed")
	}
	score, e := strconv.ParseFloat(string(raw), 64)
	if e != nil || math.IsNaN(score) || score < 0 {
		return 0, false, invalid("cursor is malformed")
	}
	return score, true, nil
}

// list returns one page of a site's records ordered by decayed score, plus
// the next cursor ("" when the page was not full).
func (l *riskLimiter) list(q riskListQuery) riskListResult {
	now := time.Now()
	l.Lock()
	defer l.Unlock()
	page := make([]riskRecordView, 0, q.limit+1)
	for key, rec := range l.records {
		if rec.site != q.site {
			continue
		}
		score := riskDecay(rec.score, rec.at, now, rec.halfLife)
		if q.hasCursor && score >= q.cursorScore {
			continue
		}
		page = append(page, riskRecordView{key: key, site: rec.site, kind: rec.kind, ip: rec.ip, score: score, halfLifeS: int(rec.halfLife.Seconds()), thresholds: rec.thresholds, counts: rec.counts, points: rec.points, first: rec.first, at: rec.at, expires: rec.expires, blockedUntil: rec.block.blockedUntil})
	}
	sort.Slice(page, func(i, j int) bool {
		if page[i].score != page[j].score {
			return page[i].score > page[j].score
		}
		return page[i].key < page[j].key
	})
	var out riskListResult
	if len(page) > q.limit {
		page = page[:q.limit]
		out.next = encodeRiskCursor(page[len(page)-1].score)
	}
	out.views = page
	return out
}

// record returns one record by key, decayed at read time.
func (l *riskLimiter) record(key string) (riskRecordView, bool) {
	now := time.Now()
	l.Lock()
	defer l.Unlock()
	rec, ok := l.records[key]
	if !ok {
		return riskRecordView{}, false
	}
	return riskRecordView{key: key, site: rec.site, kind: rec.kind, ip: rec.ip, score: riskDecay(rec.score, rec.at, now, rec.halfLife), halfLifeS: int(rec.halfLife.Seconds()), thresholds: rec.thresholds, counts: rec.counts, points: rec.points, first: rec.first, at: rec.at, expires: rec.expires, blockedUntil: rec.block.blockedUntil}, true
}

// forgive removes one record and returns its prior decayed view (design part
// 7): forgiving is not exemption — the client starts from zero and can
// re-accumulate. Deleting the record also clears any standing enforcement
// block, which lives on the record.
func (l *riskLimiter) forgive(key string) (riskRecordView, bool) {
	now := time.Now()
	l.Lock()
	defer l.Unlock()
	rec, ok := l.records[key]
	if !ok {
		return riskRecordView{}, false
	}
	view := riskRecordView{key: key, site: rec.site, kind: rec.kind, ip: rec.ip, score: riskDecay(rec.score, rec.at, now, rec.halfLife), halfLifeS: int(rec.halfLife.Seconds()), thresholds: rec.thresholds, counts: rec.counts, points: rec.points, first: rec.first, at: rec.at, expires: rec.expires, blockedUntil: rec.block.blockedUntil}
	delete(l.records, key)
	return view, true
}

// riskEvidence is the contribution/explain response (the design's §6 shape).
// Score renders rounded to the integer the tier decision was made against.
