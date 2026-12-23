package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Client risk scoring, stage 2 — Observe mode (docs/client-risk-scoring.md).
// A per-client reputation score with lazy exponential decay, stored in the
// same backend as the flood budgets and computed only from what per-request
// decisions already record. Stage 2 takes no traffic action on any tier: the
// request-visible effects are the risk_elevated / risk_state_unavailable /
// risk_capacity_exceeded signals on access rows and the two read-only
// management routes. No tier action exists yet; the thresholds beyond log
// are stored and displayed only.

// The five contribution signals, in a fixed order shared by the spec weights,
// the record counters and the evidence object.
const (
	riskSignalManagedRuleHits = iota
	riskSignalScannerPaths
	riskSignalUpstream4xx
	riskSignalChallengeFailures
	riskSignalRateDenials
	riskSignalTrapPaths
	riskSignalCount
)

// riskContributionNames are the evidence object's keys (docs twin documents
// the same six).
var riskContributionNames = [riskSignalCount]string{"managed_rule_hits", "scanner_paths", "upstream_4xx", "challenge_failures", "rate_denials", "trap_paths"}

const (
	riskRecordCap    = 100000
	riskListLimitMax = 100
	riskListWindow   = 256
	riskListScanCap  = 5120
	riskTTLFloor     = time.Hour
	riskTTLCeiling   = 72 * time.Hour
	riskIDPattern    = `^[0-9a-f]{64}$`
	// riskEpsilon absorbs inter-request decay in tier comparisons so a
	// request that itself crosses a boundary is acted on, not the next one
	// (design part 4). Decay is lazy, so every earlier contribution of a
	// burst decays while the later ones arrive: at the default 1800s
	// half-life, ten weight-1 contributions 10ms apart land ~1.7e-4 below
	// the threshold set at 10 (the round-1 review measured this as the
	// boundary firing one request late). 1e-3 covers that cumulative wobble
	// with ~6x margin, and tighter cadences at the 300s half-life floor;
	// it can never fire early because consecutive earned levels are at
	// least one integer weight (>= 1 point) apart, three orders above the
	// tolerance.
	riskEpsilon         = 1e-3
	riskChallengeDedupT = 24 * time.Hour
)

// clientRiskWeights maps each signal to its point weight. A zero weight
// disables a signal; bounds 0–100 per the design.
type clientRiskWeights struct {
	ManagedRuleHit   int `json:"managed_rule_hit"`
	ScannerPath      int `json:"scanner_path"`
	Upstream4xx      int `json:"upstream_4xx"`
	ChallengeFailure int `json:"challenge_failure"`
	RateDenial       int `json:"rate_denial"`
	TrapPath         int `json:"trap_path"`
}

func (w clientRiskWeights) array() [riskSignalCount]int {
	return [riskSignalCount]int{w.ManagedRuleHit, w.ScannerPath, w.Upstream4xx, w.ChallengeFailure, w.RateDenial, w.TrapPath}
}

// clientRiskThresholds are the tier boundaries the record carries; stage 2
// evaluates only the log tier for the risk_elevated signal.
type clientRiskThresholds struct {
	Log       int `json:"log"`
	Challenge int `json:"challenge"`
	Block     int `json:"block"`
	LongBlock int `json:"long_block"`
}

func (t clientRiskThresholds) array() [4]int {
	return [4]int{t.Log, t.Challenge, t.Block, t.LongBlock}
}

// clientRiskSettings is the per-policy tuning object (PUT /api/policies).
// Absence on the spec means the feature is off.
type clientRiskSettings struct {
	Mode             string                `json:"mode"`
	Weights          *clientRiskWeights    `json:"weights"`
	HalfLifeS        int                   `json:"half_life_s"`
	Thresholds       *clientRiskThresholds `json:"thresholds"`
	BlockMinutes     int                   `json:"block_minutes"`
	EscalationFactor int                   `json:"escalation_factor"`
}

func defaultClientRiskWeights() *clientRiskWeights {
	return &clientRiskWeights{ManagedRuleHit: 2, ScannerPath: 1, Upstream4xx: 1, ChallengeFailure: 8, RateDenial: 1, TrapPath: 8}
}

func defaultClientRiskThresholds() *clientRiskThresholds {
	return &clientRiskThresholds{Log: 10, Challenge: 25, Block: 50, LongBlock: 100}
}

// normalizeClientRisk validates and defaults the spec object; a nil input is
// an absent (off) feature. Weights and thresholds materialize their defaults
// when the sub-object is absent, so an explicit zero weight stays a disabled
// signal and composition always merges concrete values.
func normalizeClientRisk(in *clientRiskSettings) (*clientRiskSettings, error) {
	if in == nil {
		return nil, nil
	}
	out := *in
	if e := out.normalizeMode(); e != nil {
		return nil, e
	}
	if e := out.normalizeWeights(); e != nil {
		return nil, e
	}
	if e := out.normalizeThresholds(); e != nil {
		return nil, e
	}
	if e := out.normalizeNumbers(); e != nil {
		return nil, e
	}
	return &out, nil
}

// normalizeMode accepts the stage 2 modes only; block is a stage 3 concern.
func (s *clientRiskSettings) normalizeMode() error {
	switch s.Mode {
	case "off":
	case "observe":
	case "block":
		return invalid("client_risk block mode is not available yet; use observe")
	default:
		return invalid("client_risk mode must be off or observe")
	}
	return nil
}

// normalizeWeights materializes the defaults and bounds each signal weight.
func (s *clientRiskSettings) normalizeWeights() error {
	if s.Weights == nil {
		s.Weights = defaultClientRiskWeights()
		return nil
	}
	weights := *s.Weights
	s.Weights = &weights
	for _, weight := range s.Weights.array() {
		if weight < 0 || weight > 100 {
			return invalid("client_risk weights must be between 0 and 100")
		}
	}
	return nil
}

// normalizeThresholds materializes the defaults, bounds each tier and keeps
// the ladder non-decreasing from log to long_block.
func (s *clientRiskSettings) normalizeThresholds() error {
	if s.Thresholds == nil {
		s.Thresholds = defaultClientRiskThresholds()
		return nil
	}
	thresholds := *s.Thresholds
	s.Thresholds = &thresholds
	for _, threshold := range s.Thresholds.array() {
		if threshold < 1 || threshold > 100000 {
			return invalid("client_risk thresholds must be between 1 and 100000")
		}
	}
	t := s.Thresholds.array()
	for i := 1; i < len(t); i++ {
		if t[i-1] > t[i] {
			return invalid("client_risk thresholds must not decrease from log to long_block")
		}
	}
	return nil
}

// normalizeNumbers defaults and bounds the scalar tuning fields.
func (s *clientRiskSettings) normalizeNumbers() error {
	if s.HalfLifeS == 0 {
		s.HalfLifeS = 1800
	}
	if s.HalfLifeS < 300 || s.HalfLifeS > 86400 {
		return invalid("client_risk half_life_s must be between 300 and 86400")
	}
	if s.BlockMinutes == 0 {
		s.BlockMinutes = 10
	}
	if s.BlockMinutes < 1 || s.BlockMinutes > 1440 {
		return invalid("client_risk block_minutes must be between 1 and 1440")
	}
	if s.EscalationFactor == 0 {
		s.EscalationFactor = 2
	}
	if s.EscalationFactor < 1 || s.EscalationFactor > 10 {
		return invalid("client_risk escalation_factor must be between 1 and 10")
	}
	return nil
}

// riskMAC keys the install encryption key through a purpose-separated HMAC
// scoped to one site and identity kind, mirroring fingerprintMAC: risk
// records cannot be correlated across applications or reversed without the
// key. Raw identity values are never stored.
func (a *App) riskMAC(site int64, kind, identity string) string {
	mac := hmac.New(sha256.New, a.cfg.Key)
	_, _ = mac.Write([]byte("aegis-risk-v1:" + strconv.FormatInt(site, 10) + ":" + kind + ":" + identity))
	return hex.EncodeToString(mac.Sum(nil))
}

// riskRecordTTL is ten half-lives, bounded 1–72 h per the design.
func riskRecordTTL(halfLife time.Duration) time.Duration {
	ttl := 10 * halfLife
	if ttl < riskTTLFloor {
		return riskTTLFloor
	}
	if ttl > riskTTLCeiling {
		return riskTTLCeiling
	}
	return ttl
}

// riskDecay applies the exponential half-life lazily at read time; a clock
// that went backwards leaves the score unchanged.
func riskDecay(score float64, at, now time.Time, halfLife time.Duration) float64 {
	if score == 0 || !now.After(at) || halfLife <= 0 {
		return score
	}
	return score * math.Pow(0.5, now.Sub(at).Seconds()/halfLife.Seconds())
}

// riskTier names the tier a decayed score falls in, against the thresholds
// the record carries. Stage 2 performs no action on any tier.
func riskTier(score float64, thresholds [4]int) string {
	switch {
	case score >= float64(thresholds[3])-riskEpsilon:
		return "long_block"
	case score >= float64(thresholds[2])-riskEpsilon:
		return "block"
	case score >= float64(thresholds[1])-riskEpsilon:
		return "challenge"
	case score >= float64(thresholds[0])-riskEpsilon:
		return "log"
	default:
		return "none"
	}
}

// riskWrite is one identity record's contribution set for a request.
type riskWrite struct {
	key    string
	kind   string // "fingerprint" or "ip"
	counts [riskSignalCount]int
}

// riskOperation carries everything one request's deferred risk update needs.
// writes holds the fingerprint record first when the request carried one and
// the coarse IP record when the trusted-proxy configuration resolved the
// request's identity; writes[0] is therefore the record the design evaluates
// (fingerprint when present, IP otherwise), and a request whose identity
// resolved to neither (no fingerprint, unresolvable forwarded chain) carries
// no writes at all.
type riskOperation struct {
	site       int64
	ip         string
	halfLife   time.Duration
	thresholds [4]int
	weights    [riskSignalCount]int
	writes     []riskWrite
}

type riskUpdateResult struct {
	scores   []float64
	scored   []bool
	overflow bool
}

// riskUpdate applies one request's contributions through the configured
// backend, mirroring takeRateState's dispatch: shared state is injected
// through the request context, everything else stays in local memory.
func riskUpdate(ctx context.Context, local *riskLimiter, op riskOperation) (riskUpdateResult, error) {
	if shared, ok := ctx.Value(rateStateKey{}).(*sharedRateState); ok && shared.stored.Settings.Backend == "redis" {
		return shared.riskUpdate(ctx, op)
	}
	return local.contribute(time.Now(), op), nil
}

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
}

// riskRecordView is the backend-neutral read shape: the score decayed at read
// time plus the record's stored configuration and counters.
type riskRecordView struct {
	key        string
	site       int64
	kind       string
	ip         string
	score      float64
	halfLifeS  int
	thresholds [4]int
	counts     [riskSignalCount]int
	points     [riskSignalCount]int
	first      time.Time
	at         time.Time
	expires    time.Time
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
		page = append(page, riskRecordView{key: key, site: rec.site, kind: rec.kind, ip: rec.ip, score: score, halfLifeS: int(rec.halfLife.Seconds()), thresholds: rec.thresholds, counts: rec.counts, points: rec.points, first: rec.first, at: rec.at, expires: rec.expires})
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
	return riskRecordView{key: key, site: rec.site, kind: rec.kind, ip: rec.ip, score: riskDecay(rec.score, rec.at, now, rec.halfLife), halfLifeS: int(rec.halfLife.Seconds()), thresholds: rec.thresholds, counts: rec.counts, points: rec.points, first: rec.first, at: rec.at, expires: rec.expires}, true
}

// forgive removes one record and returns its prior decayed view (design part
// 7): forgiving is not exemption — the client starts from zero and can
// re-accumulate.
func (l *riskLimiter) forgive(key string) (riskRecordView, bool) {
	now := time.Now()
	l.Lock()
	defer l.Unlock()
	rec, ok := l.records[key]
	if !ok {
		return riskRecordView{}, false
	}
	view := riskRecordView{key: key, site: rec.site, kind: rec.kind, ip: rec.ip, score: riskDecay(rec.score, rec.at, now, rec.halfLife), halfLifeS: int(rec.halfLife.Seconds()), thresholds: rec.thresholds, counts: rec.counts, points: rec.points, first: rec.first, at: rec.at, expires: rec.expires}
	delete(l.records, key)
	return view, true
}

// riskEvidence is the contribution/explain response (the design's §6 shape).
// Score renders rounded to the integer the tier decision was made against.
