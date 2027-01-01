package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strconv"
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

// The contribution signals, in a fixed order shared by the spec weights,
// the record counters and the evidence object. A canary trip is the
// strongest: its value exists nowhere but planted decoy content, so it
// outweighs every heuristic signal.
const (
	riskSignalManagedRuleHits = iota
	riskSignalScannerPaths
	riskSignalUpstream4xx
	riskSignalChallengeFailures
	riskSignalRateDenials
	riskSignalTrapPaths
	riskSignalCanaryTrips
	// The stage 2 bot intelligence contributions (#366): session behaviour,
	// endpoint sequences and the own-observation bot reputation. Their
	// weights are fixed (botIntelSessionWeight, botIntelSequenceWeight,
	// botIntelReputationWeight): the per-signal operator control is the
	// policy's bot_intelligence mode, not a client_risk weight.
	riskSignalSessionBehaviour
	riskSignalEndpointSequences
	riskSignalBotReputation
	// robots_ignored is a request for a path the application's own robots.txt
	// disallows (#372); appended after the original signals so stored record
	// counters keep their indices.
	riskSignalRobotsIgnored
	// honeypot_field is a submitted value in the installation's injected
	// honeypot form field (#373); appended last for the same reason.
	riskSignalHoneypotField
	riskSignalCount
)

// riskContributionNames are the evidence object's keys (docs twin documents
// the same classes).
var riskContributionNames = [riskSignalCount]string{"managed_rule_hits", "scanner_paths", "upstream_4xx", "challenge_failures", "rate_denials", "trap_paths", "canary_trips", "session_behaviour", "endpoint_sequences", "bot_reputation", "robots_ignored", "honeypot_fields"}

// Fixed contribution weights of the bot intelligence classes (#366).
const (
	botIntelSessionWeight    = 2
	botIntelSequenceWeight   = 4
	botIntelReputationWeight = 8
)

// defaultRobotsIgnoredWeight sits between the weak single-request signals (1)
// and a hand-picked trap hit (8): ignoring the site's own robots.txt is more
// deliberate than a generic scanner path, weaker than a planted decoy route.
const defaultRobotsIgnoredWeight = 4

// defaultHoneypotFieldWeight matches a deception trap hit: a client that fills
// a field no human browser renders is a strong single-event indicator.
const defaultHoneypotFieldWeight = 8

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
// disables a signal; bounds 0–100 per the design. RobotsIgnored is a pointer
// so a stored weights object written before the signal existed defaults to 4
// instead of silently disabling it, while an explicit 0 stays off.
type clientRiskWeights struct {
	ManagedRuleHit   int  `json:"managed_rule_hit"`
	ScannerPath      int  `json:"scanner_path"`
	Upstream4xx      int  `json:"upstream_4xx"`
	ChallengeFailure int  `json:"challenge_failure"`
	RateDenial       int  `json:"rate_denial"`
	TrapPath         int  `json:"trap_path"`
	CanaryTrip       int  `json:"canary_trip"`
	RobotsIgnored    *int `json:"robots_ignored,omitempty"`
	HoneypotField    *int `json:"honeypot_field,omitempty"`
}

func (w *clientRiskWeights) robotsIgnored() int {
	if w == nil || w.RobotsIgnored == nil {
		return defaultRobotsIgnoredWeight
	}
	return *w.RobotsIgnored
}

func (w *clientRiskWeights) honeypotField() int {
	if w == nil || w.HoneypotField == nil {
		return defaultHoneypotFieldWeight
	}
	return *w.HoneypotField
}

func intPointer(value int) *int { return &value }

func (w clientRiskWeights) array() [riskSignalCount]int {
	return [riskSignalCount]int{w.ManagedRuleHit, w.ScannerPath, w.Upstream4xx, w.ChallengeFailure, w.RateDenial, w.TrapPath, w.CanaryTrip, botIntelSessionWeight, botIntelSequenceWeight, botIntelReputationWeight, w.robotsIgnored(), w.honeypotField()}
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
	return &clientRiskWeights{ManagedRuleHit: 2, ScannerPath: 1, Upstream4xx: 1, ChallengeFailure: 8, RateDenial: 1, TrapPath: 8, CanaryTrip: 100, RobotsIgnored: intPointer(defaultRobotsIgnoredWeight), HoneypotField: intPointer(defaultHoneypotFieldWeight)}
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

// normalizeMode accepts the stage 2 and stage 3 modes: observe records
// without touching traffic, enforce acts on the tier ladder (stage 3).
func (s *clientRiskSettings) normalizeMode() error {
	switch s.Mode {
	case "off":
	case "observe":
	case "enforce":
	default:
		return refused("client_risk mode must be off, observe or enforce", refusalProblem{Code: codeInvalidValue, Field: "spec.client_risk.mode", Received: s.Mode, Allowed: []string{"off", "observe", "enforce"}, Hint: "set client_risk mode to off, observe or enforce"})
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
	if s.Weights.RobotsIgnored == nil {
		s.Weights.RobotsIgnored = intPointer(defaultRobotsIgnoredWeight)
	} else {
		s.Weights.RobotsIgnored = intPointer(*s.Weights.RobotsIgnored)
	}
	if s.Weights.HoneypotField == nil {
		s.Weights.HoneypotField = intPointer(defaultHoneypotFieldWeight)
	} else {
		s.Weights.HoneypotField = intPointer(*s.Weights.HoneypotField)
	}
	for _, weight := range s.Weights.array() {
		if weight < 0 || weight > 100 {
			return refused("client_risk weights must be between 0 and 100", refusalProblem{Code: codeOutOfRange, Field: "spec.client_risk.weights", Received: weight, Limit: rangeLimit(0, 100), Hint: "set each signal weight between 0 and 100"})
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
			return refused("client_risk thresholds must be between 1 and 100000", refusalProblem{Code: codeOutOfRange, Field: "spec.client_risk.thresholds", Received: threshold, Limit: rangeLimit(1, 100000), Hint: "set each tier threshold between 1 and 100000"})
		}
	}
	t := s.Thresholds.array()
	for i := 1; i < len(t); i++ {
		if t[i-1] > t[i] {
			return refused("client_risk thresholds must not decrease from log to long_block", refusalProblem{Code: codeInvalidValue, Field: "spec.client_risk.thresholds", Received: t[i], Hint: "keep thresholds non-decreasing from log to challenge, block and long_block"})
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
		return refused("client_risk half_life_s must be between 300 and 86400", refusalProblem{Code: codeOutOfRange, Field: "spec.client_risk.half_life_s", Received: s.HalfLifeS, Limit: rangeLimit(300, 86400), Hint: "use 300–86400 seconds"})
	}
	if s.BlockMinutes == 0 {
		s.BlockMinutes = 10
	}
	if s.BlockMinutes < 1 || s.BlockMinutes > 1440 {
		return refused("client_risk block_minutes must be between 1 and 1440", refusalProblem{Code: codeOutOfRange, Field: "spec.client_risk.block_minutes", Received: s.BlockMinutes, Limit: rangeLimit(1, 1440), Hint: "use 1–1440 minutes"})
	}
	if s.EscalationFactor == 0 {
		s.EscalationFactor = 2
	}
	if s.EscalationFactor < 1 || s.EscalationFactor > 10 {
		return refused("client_risk escalation_factor must be between 1 and 10", refusalProblem{Code: codeOutOfRange, Field: "spec.client_risk.escalation_factor", Received: s.EscalationFactor, Limit: rangeLimit(1, 10), Hint: "use 1–10"})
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
// no writes at all. Enforce set means the tier ladder is evaluated on
// writes[0] after the contributions are added (stage 3).
type riskOperation struct {
	site int64
	ip   string
	// limitKey is the per-client limit identity (an IPv6 client counts per
	// its /64) the shared backend's work slots key on; ip stays the exact
	// address the record displays.
	limitKey         string
	halfLife         time.Duration
	thresholds       [4]int
	weights          [riskSignalCount]int
	writes           []riskWrite
	enforce          bool
	blockMinutes     int
	escalationFactor int
}

type riskUpdateResult struct {
	scores      []float64
	scored      []bool
	overflow    bool
	enforced    bool
	enforcement riskEnforcement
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
