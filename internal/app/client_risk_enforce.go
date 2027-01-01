package app

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// Client risk enforcement tiers (issue #210, design part 4). Stage 2 scored
// and recorded; this file is the tier ladder the enforce mode acts on: the
// challenge tier reusing the bot-challenge flow, the temporary block with
// doubling escalation and the one-half-life reset, and the 24-hour long
// block. Permanent blocks are never automatic — an operator applies them
// through the address-object mechanisms, which audit.
//
// The ladder is evaluated against the record's decayed score AFTER this
// request's contributions are added (design: the boundary-crossing request
// is acted on, not the next one), with the riskEpsilon tolerance stage 2
// introduced for burst decay.

// riskAction is what the request path does with an evaluated record.
type riskAction int

const (
	riskActLog riskAction = iota
	riskActChallenge
	riskActBlock
)

// riskLongBlock is the long block's fixed duration.
const riskLongBlock = 24 * time.Hour

// riskBlockState is the record's enforcement state, carried by both backends
// so the ladder survives restarts of the memory map and replicas of the
// shared one.
type riskBlockState struct {
	blockedUntil time.Time
	escalation   int
	underSince   time.Time
}

// riskEnforcement is the outcome of one tier evaluation, plus the record's
// next block state for the backends to persist.
type riskEnforcement struct {
	action  riskAction
	tier    string
	remain  time.Duration
	long    bool
	state   riskBlockState
	changed bool
}

// riskLadderConfig carries the tier thresholds and the block-duration
// arithmetic the ladder evaluates against, from the policy's client_risk
// settings.
type riskLadderConfig struct {
	thresholds       [4]int
	blockMinutes     int
	escalationFactor int
	halfLife         time.Duration
}

// enforceRiskTier decides the action for one evaluated record. score is the
// record's decayed score with this request's contributions already added;
// state is the record's current block state; now is the evaluation time. The
// returned enforcement carries the action and the state to persist.
func enforceRiskTier(score float64, state riskBlockState, cfg riskLadderConfig, now time.Time) riskEnforcement {
	thresholds := cfg.thresholds
	out := riskEnforcement{state: state}
	long, block, challenge, log := float64(thresholds[3]), float64(thresholds[2]), float64(thresholds[1]), float64(thresholds[0])
	// A standing block applies before any new tier evaluation: the ladder
	// reset governs the NEXT block's duration, never shortens a served one.
	if state.blockedUntil.After(now) {
		out.action, out.tier, out.remain = riskActBlock, "block", state.blockedUntil.Sub(now)
		if score >= block-riskEpsilon {
			out.state.underSince = time.Time{}
		}
		return out
	}
	if score >= long-riskEpsilon {
		out.action, out.tier, out.long = riskActBlock, "long_block", true
		out.state.blockedUntil = now.Add(riskLongBlock)
		out.state.underSince = time.Time{}
		out.remain = riskLongBlock
		out.changed = true
		return out
	}
	if score >= block-riskEpsilon {
		// A new temporary block: the ladder doubles per subsequent block
		// within the decay window and restarts at the base duration after
		// the score has stayed under the block threshold for one half-life.
		out.state.underSince = time.Time{}
		out.state.escalation++
		duration := time.Duration(cfg.blockMinutes) * time.Minute
		for i := 1; i < out.state.escalation; i++ {
			duration *= time.Duration(cfg.escalationFactor)
		}
		out.state.blockedUntil = now.Add(duration)
		out.action, out.tier, out.remain = riskActBlock, "block", duration
		out.changed = true
		return out
	}
	// Below the block threshold: track how long the score has stayed under
	// it, and reset the ladder after one half-life of staying there.
	out.state, out.changed = riskUnderBlockThreshold(state, now, cfg.halfLife, out.changed)
	if score >= challenge-riskEpsilon {
		out.action, out.tier = riskActChallenge, "challenge"
		return out
	}
	if score >= log-riskEpsilon {
		out.tier = "log"
	}
	return out
}

// riskUnderBlockThreshold tracks how long the score has stayed under the
// block threshold: the first below-threshold read starts the clock, and the
// escalation resets once a full half-life has passed under it (the ladder
// restarts at the base duration on the next block).
func riskUnderBlockThreshold(state riskBlockState, now time.Time, halfLife time.Duration, changed bool) (riskBlockState, bool) {
	if state.underSince.IsZero() {
		state.underSince = now
		return state, true
	}
	if now.Sub(state.underSince) >= halfLife && state.escalation > 0 {
		state.escalation = 0
		state.underSince = time.Time{}
		return state, true
	}
	return state, changed
}

// enforceClientRisk applies the request's request-time contributions to the
// identity records and evaluates the tier ladder on the evaluated record
// (writes[0]: the fingerprint when the request carried one, the IP
// otherwise). It returns the enforcement outcome and the signals for the
// access row; unavailable reports the shared-backend failure the caller must
// fail closed on (503, mirroring the bot layer's state-unavailable
// precedent). The response-time contribution (upstream 4xx) is applied by the
// deferred update after forwarding and lands on the next request's
// evaluation.
func (a *App) enforceClientRisk(r *http.Request, q clientRiskRequest) (riskEnforcement, bool, []string) {
	op := a.riskEnforceOperation(q)
	if len(op.writes) == 0 {
		return riskEnforcement{}, false, nil
	}
	result, e := riskUpdate(context.WithoutCancel(r.Context()), &a.riskScores, op)
	if e != nil {
		return riskEnforcement{}, true, []string{"risk_state_unavailable"}
	}
	return result.enforcement, false, riskOutcomeSignals(result, q.cfg)
}

// riskEnforceOperation builds the enforcement update for one request's
// identity records: the fingerprint record first when the request carried
// one, the coarse IP record when the trusted-proxy configuration resolved
// the request's identity.
func (a *App) riskEnforceOperation(q clientRiskRequest) riskOperation {
	op := riskOperation{site: q.site, ip: q.clientIP.String(), limitKey: clientLimitKey(q.clientIP), halfLife: time.Duration(q.cfg.HalfLifeS) * time.Second, thresholds: q.cfg.Thresholds.array(), weights: q.cfg.Weights.array(), enforce: true, blockMinutes: q.cfg.BlockMinutes, escalationFactor: q.cfg.EscalationFactor}
	if q.fingerprint != "" {
		op.writes = append(op.writes, riskWrite{key: a.riskMAC(q.site, "fingerprint", q.fingerprint), kind: "fingerprint", counts: q.counts})
	}
	if q.reliable {
		op.writes = append(op.writes, riskWrite{key: a.riskMAC(q.site, "ip", clientLimitKey(q.clientIP)), kind: "ip", counts: q.counts})
	}
	return op
}

// riskOutcomeSignals renders the access-row signals for one evaluated
// update: capacity and log-tier signals for every mode, and the tier
// action's signal when the ladder acted.
func riskOutcomeSignals(result riskUpdateResult, cfg *clientRiskSettings) []string {
	var out []string
	if result.overflow {
		out = append(out, "risk_capacity_exceeded")
	}
	if result.scored[0] && result.scores[0] >= float64(cfg.Thresholds.Log)-riskEpsilon {
		out = append(out, "risk_elevated")
	}
	switch result.enforcement.action {
	case riskActLog:
	case riskActChallenge:
		out = append(out, "risk_challenge")
	case riskActBlock:
		out = append(out, "risk_block")
		if result.enforcement.long {
			out = append(out, "risk_long_block")
		}
	}
	return out
}

// clientRiskRequestCounts is the request-time contribution subset: this
// request's managed hits, the sensitive-path probe, the rate denials, trap
// and robots.txt signals, and the canary trips in the signals. The
// challenge-failure, upstream-4xx and bot intelligence contributions are
// response-time and stay with the deferred path.
func clientRiskRequestCounts(path string, managedRuleHits int, signals []string) [riskSignalCount]int {
	var counts [riskSignalCount]int
	counts[riskSignalManagedRuleHits] = managedRuleHits
	if sensitivePathProbe(path) {
		counts[riskSignalScannerPaths] = 1
	}
	for _, signal := range signals {
		switch signal {
		case "client_rate", "endpoint_rate", "fingerprint_rate":
			counts[riskSignalRateDenials]++
		case "trap_path":
			counts[riskSignalTrapPaths]++
		case "robots_ignored":
			counts[riskSignalRobotsIgnored]++
		case "honeypot_field":
			counts[riskSignalHoneypotField]++
		}
		if strings.HasPrefix(signal, canaryTripPrefix) {
			counts[riskSignalCanaryTrips]++
		}
	}
	return counts
}

// addRiskCounts sums two contribution vectors (the request-time and
// response-time subsets of one request's deferred update).
func addRiskCounts(a, b [riskSignalCount]int) [riskSignalCount]int {
	for i := range a {
		a[i] += b[i]
	}
	return a
}

// clientRiskResponseCounts is the deferred response-time contribution
// subset in enforce mode: the upstream 4xx, the bot-challenge failure and
// the bot intelligence classes (whose signals are computed once the response
// is complete), so a request's other contributions are never double-counted
// between the request-time evaluation and the deferred update. The deferred
// application raises the record after the response completes and the next
// request's evaluation acts on it, like the upstream-4xx contribution.
func clientRiskResponseCounts(status int, responseSource string, decision botResult, signals []string) [riskSignalCount]int {
	var counts [riskSignalCount]int
	if responseSource == "upstream" {
		switch status {
		case 400, 401, 403, 404, 405, 410:
			counts[riskSignalUpstream4xx] = 1
		}
	}
	if decision.ChallengeFailed {
		counts[riskSignalChallengeFailures] = 1
	}
	intelligence := botIntelligenceCounts(signals)
	counts[riskSignalSessionBehaviour] = intelligence[0]
	counts[riskSignalEndpointSequences] = intelligence[1]
	counts[riskSignalBotReputation] = intelligence[2]
	return counts
}
