package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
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
	riskSignalCount
)

// riskContributionNames are the evidence object's keys (docs twin documents
// the same five).
var riskContributionNames = [riskSignalCount]string{"managed_rule_hits", "scanner_paths", "upstream_4xx", "challenge_failures", "rate_denials"}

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
}

func (w clientRiskWeights) array() [riskSignalCount]int {
	return [riskSignalCount]int{w.ManagedRuleHit, w.ScannerPath, w.Upstream4xx, w.ChallengeFailure, w.RateDenial}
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
	return &clientRiskWeights{ManagedRuleHit: 2, ScannerPath: 1, Upstream4xx: 1, ChallengeFailure: 8, RateDenial: 1}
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

// riskEvidence is the contribution/explain response (the design's §6 shape).
// Score renders rounded to the integer the tier decision was made against.
type riskEvidence struct {
	ID            string                      `json:"id"`
	IdentityKind  string                      `json:"identity_kind"`
	ClientIP      string                      `json:"client_ip"`
	Score         int                         `json:"score"`
	HalfLifeS     int                         `json:"half_life_s"`
	Tier          string                      `json:"tier"`
	Contributions map[string]riskContribution `json:"contributions"`
	FirstSeen     time.Time                   `json:"first_seen"`
	LastSeen      time.Time                   `json:"last_seen"`
	ExpiresAt     time.Time                   `json:"expires_at"`
	BlockedUntil  *time.Time                  `json:"blocked_until"`
}

type riskContribution struct {
	Count  int `json:"count"`
	Points int `json:"points"`
}

func riskEvidenceFrom(view riskRecordView) riskEvidence {
	contributions := map[string]riskContribution{}
	for i, name := range riskContributionNames {
		contributions[name] = riskContribution{Count: view.counts[i], Points: view.points[i]}
	}
	return riskEvidence{
		ID:            base64.RawURLEncoding.EncodeToString([]byte(view.key)),
		IdentityKind:  view.kind,
		ClientIP:      view.ip,
		Score:         int(math.Round(view.score)),
		HalfLifeS:     view.halfLifeS,
		Tier:          riskTier(view.score, view.thresholds),
		Contributions: contributions,
		FirstSeen:     view.first,
		LastSeen:      view.at,
		ExpiresAt:     view.expires,
	}
}

// riskUpdateScript is the shared-backend read-modify-write: server-time lazy
// decay, per-signal counters, the 100,000-record namespace registry with the
// sharedBucketScript capacity discipline (admit-and-signal on overflow, per
// record), record TTL, and a bounded cleanup pass over the lowest-scoring
// registry members whose record hash already expired. Scores return as
// strings because Lua numbers truncate to integers on the wire.
var riskUpdateScript = redis.NewScript(`
local t=redis.call('TIME')
local now=tonumber(t[1])*1000+tonumber(t[2])/1000
local half=tonumber(ARGV[1])
local ttl=tonumber(ARGV[2])
local ip=ARGV[3]
local w={tonumber(ARGV[4]),tonumber(ARGV[5]),tonumber(ARGV[6]),tonumber(ARGV[7]),tonumber(ARGV[8])}
local th={tonumber(ARGV[9]),tonumber(ARGV[10]),tonumber(ARGV[11]),tonumber(ARGV[12])}
local site=ARGV[13]
local registry=KEYS[3]
local dead=redis.call('ZRANGE',registry,0,127)
for _,member in ipairs(dead) do
 if redis.call('EXISTS',member)==0 then redis.call('ZREM',registry,member) end
end
local card=redis.call('ZCARD',registry)
local overflow=0
local scores={}
for i=0,1 do
 local kind=ARGV[14+i*6]
 if kind~='' then
  local key=KEYS[1+i]
  local existed=redis.call('ZSCORE',registry,key)
  if not existed and card>=100000 then
   overflow=1
   scores[#scores+1]=false
  else
   local prev=redis.call('HMGET',key,'score','at','half','c1','c2','c3','c4','c5','p1','p2','p3','p4','p5')
   local score=0
   if prev[1] and prev[2] then
    local phalf=half
    if prev[3] and tonumber(prev[3])>0 then phalf=tonumber(prev[3]) end
    local elapsed=(now-tonumber(prev[2]))/1000
    if elapsed<0 then elapsed=0 end
    score=tonumber(prev[1])*0.5^(elapsed/phalf)
   end
   local fields={'score',tostring(score),'at',now,'half',half,'kind',kind,'ip',ip,'site',site,'t1',th[1],'t2',th[2],'t3',th[3],'t4',th[4]}
   for j=1,5 do
    local c=tonumber(ARGV[15+i*6+(j-1)]) or 0
    if c>0 then
     score=score+c*w[j]
     fields[#fields+1]='c'..j
     fields[#fields+1]=tostring((tonumber(prev[3+j]) or 0)+c)
     fields[#fields+1]='p'..j
     fields[#fields+1]=tostring((tonumber(prev[8+j]) or 0)+c*w[j])
    end
   end
   if not existed then fields[#fields+1]='first' fields[#fields+1]=now end
   redis.call('HSET',key,unpack(fields))
   redis.call('PEXPIRE',key,ttl)
   redis.call('ZADD',registry,score,key)
   scores[#scores+1]=tostring(score)
  end
 end
end
redis.call('PEXPIRE',registry,864000000)
return {overflow,unpack(scores)}
`)

// riskUpdate applies one operation as a single EVALSHA, sharing the work
// channel, timeout and failure cooldown discipline with Take. The risk
// update runs after the response completes, so this round trip is off the
// response path; under pressure it fails fast and the request is signalled.
func (s *sharedRateState) riskUpdate(ctx context.Context, op riskOperation) (riskUpdateResult, error) {
	if len(op.writes) < 1 || len(op.writes) > 2 {
		return riskUpdateResult{}, errors.New("invalid risk operation")
	}
	if time.Now().UnixMilli() < s.retryAfter.Load() {
		return riskUpdateResult{}, errors.New("shared risk state unavailable")
	}
	select {
	case s.work <- struct{}{}:
		defer func() { <-s.work }()
	default:
		return riskUpdateResult{}, errors.New("shared risk state busy")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.stored.Settings.TimeoutMS)*time.Millisecond)
	defer cancel()
	client, release := s.acquire()
	defer release()
	prefix := "aegis:{" + s.stored.Namespace + "}:risk:"
	keys := []string{prefix + op.writes[0].key, prefix + op.writes[len(op.writes)-1].key, prefix + "registry"}
	values, e := riskUpdateScript.Run(ctx, client, keys, riskScriptArgs(op)...).Slice()
	if e != nil || len(values) != 1+len(op.writes) {
		s.failures.Add(1)
		s.retryAfter.Store(time.Now().Add(250 * time.Millisecond).UnixMilli())
		return riskUpdateResult{}, errors.New("shared risk state unavailable")
	}
	return parseRiskReply(values, len(op.writes))
}

// riskScriptArgs flattens one operation into the EVALSHA argument vector: the
// half-life, TTL and identity, five weights, four thresholds, the site, then
// the two write slots (kind plus five counts each, blank when unused).
func riskScriptArgs(op riskOperation) []any {
	args := make([]any, 0, 25)
	args = append(args, int(op.halfLife.Seconds()), int(riskRecordTTL(op.halfLife).Milliseconds()), op.ip)
	for _, weight := range op.weights {
		args = append(args, weight)
	}
	for _, threshold := range op.thresholds {
		args = append(args, threshold)
	}
	args = append(args, strconv.FormatInt(op.site, 10))
	for i := 0; i < 2; i++ {
		if i < len(op.writes) {
			args = append(args, op.writes[i].kind, op.writes[i].counts[0], op.writes[i].counts[1], op.writes[i].counts[2], op.writes[i].counts[3], op.writes[i].counts[4])
			continue
		}
		args = append(args, "", 0, 0, 0, 0, 0)
	}
	return args
}

// parseRiskReply decodes the script's reply: the overflow flag first, then one
// score string per write slot.
func parseRiskReply(values []any, writes int) (riskUpdateResult, error) {
	out := riskUpdateResult{scores: make([]float64, writes), scored: make([]bool, writes)}
	if n, ok := values[0].(int64); ok {
		out.overflow = n == 1
	}
	for i, value := range values[1:] {
		text, ok := value.(string)
		if !ok {
			continue
		}
		score, e := strconv.ParseFloat(text, 64)
		if e != nil {
			return riskUpdateResult{}, errors.New("malformed risk reply")
		}
		out.scores[i] = score
		out.scored[i] = true
	}
	return out, nil
}

// riskList pages a site's records from the shared registry: the page after a
// cursor starts strictly below its score, in windows bounded by riskListScanCap
// members per call. Ordering follows the score at last contribution; the
// evidence object shows the score decayed at read time.
func (s *sharedRateState) riskList(ctx context.Context, q riskListQuery) (riskListResult, error) {
	client, release := s.acquire()
	defer release()
	prefix := "aegis:{" + s.stored.Namespace + "}:risk:"
	registry := prefix + "registry"
	maximum := "+inf"
	if q.hasCursor {
		maximum = "(" + strconv.FormatFloat(q.cursorScore, 'g', -1, 64)
	}
	page := make([]riskRecordView, 0, q.limit+1)
	scanned := 0
	for offset := 0; scanned < riskListScanCap; offset += riskListWindow {
		members, e := client.ZRangeArgs(ctx, redis.ZRangeArgs{Key: registry, Start: "-inf", Stop: maximum, ByScore: true, Rev: true, Offset: int64(offset), Count: riskListWindow}).Result()
		if e != nil {
			return riskListResult{}, e
		}
		if len(members) == 0 {
			break
		}
		scanned += len(members)
		for _, view := range s.riskViews(ctx, client, members) {
			if view.site != q.site {
				continue
			}
			if len(page) == q.limit+1 {
				break
			}
			page = append(page, view)
		}
		if len(page) >= q.limit+1 {
			break
		}
	}
	var out riskListResult
	if len(page) > q.limit {
		page = page[:q.limit]
		out.next = encodeRiskCursor(page[len(page)-1].score)
	}
	out.views = page
	return out, nil
}

// riskViews loads record hashes for registry members in one pipeline; members
// whose record already expired are skipped.
func (s *sharedRateState) riskViews(ctx context.Context, client *redis.Client, members []string) []riskRecordView {
	pipe := client.Pipeline()
	hashes := make([]*redis.MapStringStringCmd, len(members))
	ttls := make([]*redis.DurationCmd, len(members))
	for i, member := range members {
		hashes[i] = pipe.HGetAll(ctx, member)
		ttls[i] = pipe.TTL(ctx, member)
	}
	if _, e := pipe.Exec(ctx); e != nil {
		return nil
	}
	now := time.Now()
	views := make([]riskRecordView, 0, len(members))
	for i, member := range members {
		fields := hashes[i].Val()
		if len(fields) == 0 {
			continue
		}
		views = append(views, riskViewFromHash(member, fields, now, ttls[i].Val()))
	}
	return views
}

// riskViewFromHash decodes one record hash into the backend-neutral view.
func riskViewFromHash(key string, fields map[string]string, now time.Time, ttl time.Duration) riskRecordView {
	view := riskRecordView{key: key, site: parseInt64(fields["site"]), kind: fields["kind"], ip: fields["ip"], halfLifeS: parseInt(fields["half"]), first: parseTime(fields["first"]), at: parseTime(fields["at"])}
	view.score = riskDecay(parseFloat(fields["score"]), view.at, now, time.Duration(view.halfLifeS)*time.Second)
	view.thresholds = [4]int{parseInt(fields["t1"]), parseInt(fields["t2"]), parseInt(fields["t3"]), parseInt(fields["t4"])}
	for i := 0; i < riskSignalCount; i++ {
		view.counts[i] = parseInt(fields["c"+strconv.Itoa(i+1)])
		view.points[i] = parseInt(fields["p"+strconv.Itoa(i+1)])
	}
	if ttl > 0 {
		view.expires = now.Add(ttl)
	}
	return view
}

func parseInt(text string) int {
	value, e := strconv.Atoi(text)
	if e != nil {
		return 0
	}
	return value
}

func parseInt64(text string) int64 {
	value, e := strconv.ParseInt(text, 10, 64)
	if e != nil {
		return 0
	}
	return value
}

func parseFloat(text string) float64 {
	value, e := strconv.ParseFloat(text, 64)
	if e != nil {
		return 0
	}
	return value
}

func parseTime(text string) time.Time {
	ms, e := strconv.ParseInt(text, 10, 64)
	if e != nil {
		return time.Time{}
	}
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

// riskRecord loads one record by key from the shared backend.
func (s *sharedRateState) riskRecord(ctx context.Context, key string) (riskRecordView, bool, error) {
	client, release := s.acquire()
	defer release()
	full := "aegis:{" + s.stored.Namespace + "}:risk:" + key
	pipe := client.Pipeline()
	hash := pipe.HGetAll(ctx, full)
	ttl := pipe.TTL(ctx, full)
	if _, e := pipe.Exec(ctx); e != nil {
		return riskRecordView{}, false, e
	}
	fields := hash.Val()
	if len(fields) == 0 {
		return riskRecordView{}, false, nil
	}
	return riskViewFromHash(key, fields, time.Now(), ttl.Val()), true, nil
}

// clientRiskEvidence is what the deferred access closure knows once the
// response is complete; counts() derives the five contributions from it.
type clientRiskEvidence struct {
	path            string
	signals         []string
	managedRuleHits int
	challengeFailed bool
	status          int
	responseSource  string
}

// counts derives the per-request contribution vector: managed-signature rule
// hits (below-threshold included), scanner-path probes, upstream 4xx (the
// design's status set, WAF-answered and 429 excluded), bot-challenge failure,
// and one rate denial per denied budget (the application-wide budget is not
// client-attributable and does not score).
func (e clientRiskEvidence) counts() [riskSignalCount]int {
	var counts [riskSignalCount]int
	counts[riskSignalManagedRuleHits] = e.managedRuleHits
	if sensitivePathProbe(e.path) {
		counts[riskSignalScannerPaths] = 1
	}
	if e.responseSource == "upstream" {
		switch e.status {
		case 400, 401, 403, 404, 405, 410:
			counts[riskSignalUpstream4xx] = 1
		}
	}
	if e.challengeFailed {
		counts[riskSignalChallengeFailures] = 1
	}
	for _, signal := range e.signals {
		switch signal {
		case "client_rate", "endpoint_rate", "fingerprint_rate":
			counts[riskSignalRateDenials]++
		}
	}
	return counts
}

// clientRiskRequest carries the request's identity and configuration into
// the deferred update.
type clientRiskRequest struct {
	cfg         *clientRiskSettings
	site        int64
	clientIP    netip.Addr
	fingerprint string
	reliable    bool
	counts      [riskSignalCount]int
}

// accumulateClientRisk applies the request's contributions to the identity
// records and returns the signals for the access row: the fingerprint record
// when the request carried one, and the coarse IP record only when the
// trusted-proxy configuration resolved the request's identity — an
// unresolvable forwarded chain resolves to the PROXY's own address, and
// scoring it would let any client behind the proxy raise the shared egress's
// record (design part 1.1: an unreliable identity is never scored, so with
// no fingerprint either the request is not scored at all). The evaluated
// record is the fingerprint record when the request carried one, the IP
// record otherwise; risk_elevated fires when its post-update score reached
// the log tier. A backend failure degrades to risk_state_unavailable
// (Observe continues), and capacity overflow admits the request unscored
// with risk_capacity_exceeded. The update runs after the response completes,
// so this never delays forwarding; WithoutCancel keeps the shared client's
// context values after the client disconnects.
func (a *App) accumulateClientRisk(r *http.Request, q clientRiskRequest) []string {
	op := riskOperation{site: q.site, ip: q.clientIP.String(), halfLife: time.Duration(q.cfg.HalfLifeS) * time.Second, thresholds: q.cfg.Thresholds.array(), weights: q.cfg.Weights.array()}
	if q.fingerprint != "" {
		op.writes = append(op.writes, riskWrite{key: a.riskMAC(q.site, "fingerprint", q.fingerprint), kind: "fingerprint", counts: q.counts})
	}
	if q.reliable {
		op.writes = append(op.writes, riskWrite{key: a.riskMAC(q.site, "ip", q.clientIP.String()), kind: "ip", counts: q.counts})
	}
	if len(op.writes) == 0 {
		return nil
	}
	result, e := riskUpdate(context.WithoutCancel(r.Context()), &a.riskScores, op)
	if e != nil {
		return []string{"risk_state_unavailable"}
	}
	var out []string
	if result.overflow {
		out = append(out, "risk_capacity_exceeded")
	}
	// writes[0] is the evaluated record: the fingerprint record when the
	// request carried a fingerprint, the IP record otherwise.
	if result.scored[0] && result.scores[0] >= float64(q.cfg.Thresholds.Log)-riskEpsilon {
		out = append(out, "risk_elevated")
	}
	return out
}

// riskMarkChallengeFailure attributes a bot-challenge failure once per
// challenge id: a dead or exhausted challenge surfaces repeatedly (repeated
// verify POSTs, reissues), and its weight must land once. It reports whether
// this call carries the attribution.
func (a *App) riskMarkChallengeFailure(challengeID string) bool {
	key := hash("risk-challenge:" + challengeID)
	now := time.Now()
	if a.riskChallengeFailures.contains(key, now.Unix()) {
		return false
	}
	a.riskChallengeFailures.remember(key, now.Add(riskChallengeDedupT).Unix())
	return true
}

// activeRiskBackend returns the shared rate state when the loaded snapshot
// runs Redis, nil for local memory.
func (a *App) activeRiskBackend() *sharedRateState {
	s := a.active.Load()
	if s == nil || s.rateState == nil || s.rateState.stored.Settings.Backend != "redis" {
		return nil
	}
	return s.rateState
}

var riskIDFormat = regexp.MustCompile(riskIDPattern)

// riskListLimitFromQuery bounds the page size, defaulting to 50 members.
func riskListLimitFromQuery(query url.Values) (int, error) {
	limit := 50
	value := query.Get("limit")
	if value == "" {
		return limit, nil
	}
	limit, e := strconv.Atoi(value)
	if e != nil || limit < 1 || limit > riskListLimitMax {
		return 0, invalid("limit must be between 1 and " + strconv.Itoa(riskListLimitMax))
	}
	return limit, nil
}

// riskListQueryFromRequest applies the listing's strict filter validation:
// known names only, a positive site id, a bounded limit and a well-formed
// cursor, mirroring the investigation listing's discipline.
func riskListQueryFromRequest(r *http.Request) (riskListQuery, error) {
	query := r.URL.Query()
	for name := range query {
		switch name {
		case "site_id", "limit", "cursor":
		default:
			return riskListQuery{}, invalid("unknown filter " + name)
		}
	}
	site, e := strconv.ParseInt(query.Get("site_id"), 10, 64)
	if e != nil || site < 1 {
		return riskListQuery{}, invalid("site_id must be a positive integer")
	}
	limit, e := riskListLimitFromQuery(query)
	if e != nil {
		return riskListQuery{}, e
	}
	cursorScore, hasCursor, e := decodeRiskCursor(query.Get("cursor"))
	if e != nil {
		return riskListQuery{}, e
	}
	return riskListQuery{site: site, limit: limit, cursorScore: cursorScore, hasCursor: hasCursor}, nil
}

func (a *App) listClientRisk(w http.ResponseWriter, r *http.Request, _ identity) error {
	q, e := riskListQueryFromRequest(r)
	if e != nil {
		return e
	}
	var result riskListResult
	if shared := a.activeRiskBackend(); shared != nil {
		if result, e = shared.riskList(r.Context(), q); e != nil {
			return apiError{503, "risk state unavailable"}
		}
	} else {
		result = a.riskScores.list(q)
	}
	clients := make([]riskEvidence, 0, len(result.views))
	for _, view := range result.views {
		clients = append(clients, riskEvidenceFrom(view))
	}
	respond(w, 200, map[string]any{"clients": clients, "next_cursor": result.next})
	return nil
}

// explainClientRisk serves GET /api/client-risk/{id}: the evidence object for
// one record. Foreign or expired ids return 404 — no existence oracle.
func (a *App) explainClientRisk(w http.ResponseWriter, r *http.Request, _ identity) error {
	id := r.PathValue("id")
	raw, e := base64.RawURLEncoding.DecodeString(id)
	if e != nil || len(raw) != 64 || !riskIDFormat.Match(raw) {
		return apiError{404, "no such client risk record"}
	}
	key := string(raw)
	var view riskRecordView
	var ok bool
	if shared := a.activeRiskBackend(); shared != nil {
		if view, ok, e = shared.riskRecord(r.Context(), key); e != nil {
			return apiError{503, "risk state unavailable"}
		}
	} else {
		view, ok = a.riskScores.record(key)
	}
	if !ok {
		return apiError{404, "no such client risk record"}
	}
	respond(w, 200, riskEvidenceFrom(view))
	return nil
}

// clientRiskAPI registers the stage 2 read-only routes.
func clientRiskAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/client-risk", a.wrap(true, a.listClientRisk))
	m.HandleFunc("GET /api/client-risk/{id}", a.wrap(true, a.explainClientRisk))
}
