package app

import (
	"math"
	"time"
)

// Bot reputation (bot intelligence stage 2, issue #366): a per-client,
// per-application reputation built only from Aegis's own observations — no
// external threat intelligence and nothing exported. Observations add fixed
// weights: a spoofed crawler claim +10, each session behaviour signal +3 and
// each endpoint sequence signal +5; a verified crawler claim clears the
// score (the client proved the identity it claimed). The score decays by
// half every 30 minutes and an idle record expires after 6 hours.
//
// When the decayed score crosses the elevation threshold (15) the
// bot_reputation_elevated signal is recorded once, on the crossing request,
// and feeds the client risk score. The records are keyed by the site-scoped
// HMAC identity (botIntelKey) and bounded to 8,192 entries per application;
// there is no cross-application state.

const (
	// botReputationEntriesPerSite bounds reputation records per application.
	botReputationEntriesPerSite = 8192
	// botReputationIdleTTL is the documented retention of an idle record.
	botReputationIdleTTL = 6 * time.Hour
	// botReputationHalfLife is the score's decay half-life.
	botReputationHalfLife = 30 * time.Minute
	// botReputationThreshold is the elevation threshold.
	botReputationThreshold = 15.0
	// Observation weights.
	botReputationSpoofDelta    = 10
	botReputationSessionDelta  = 3
	botReputationSequenceDelta = 5
	// botReputationCleanInterval bounds how often expired records are swept.
	botReputationCleanInterval = time.Minute
)

// botReputation is one identity's decaying bot reputation.
type botReputation struct {
	score float64
	at    time.Time
}

// reputationSignals folds this request's observations into the client's
// reputation and returns bot_reputation_elevated when the score crosses the
// elevation threshold on this request. sessionSignals and sequenceSignals
// count the signals the same request just produced.
func (s *botIntelSite) reputationSignals(call botIntelCall, sessionSignals, sequenceSignals int, now time.Time) []string {
	s.sweepReputation(now)
	delta, clear := botReputationDelta(call, sessionSignals, sequenceSignals)
	if delta == 0 && !clear {
		return nil
	}
	record := s.reputationRecord(call.req.key, now)
	if record == nil {
		if clear {
			return nil
		}
		record = s.admitReputationRecord(call.req.key, now)
		if record == nil {
			return nil
		}
	}
	prior := botReputationDecay(record.score, record.at, now)
	next := prior + delta
	if clear {
		next = 0
	}
	record.score, record.at = next, now
	if prior < botReputationThreshold && next >= botReputationThreshold {
		return []string{"bot_reputation_elevated"}
	}
	return nil
}

// botReputationDelta is this request's reputation observation: the weighted
// session and sequence signals plus a spoofed crawler claim, and whether a
// verified crawler claim clears the record.
func botReputationDelta(call botIntelCall, sessionSignals, sequenceSignals int) (float64, bool) {
	delta := float64(sessionSignals*botReputationSessionDelta + sequenceSignals*botReputationSequenceDelta)
	clear := call.crawler.claimed && call.crawler.verified
	if call.crawler.claimed && !call.crawler.verified {
		delta += botReputationSpoofDelta
	}
	return delta, clear
}

// reputationRecord returns a client's live reputation record, dropping it
// when it has been idle past the retention so a returning client starts
// fresh even if the bounded sweep has not run yet.
func (s *botIntelSite) reputationRecord(key string, now time.Time) *botReputation {
	record, ok := s.reputation[key]
	if !ok {
		return nil
	}
	if now.Sub(record.at) > botReputationIdleTTL {
		delete(s.reputation, key)
		return nil
	}
	return record
}

// admitReputationRecord creates a new reputation record when one observation
// fits; an identity the full table refuses is not tracked.
func (s *botIntelSite) admitReputationRecord(key string, now time.Time) *botReputation {
	if !s.admitReputation(now) {
		return nil
	}
	record := &botReputation{at: now}
	s.reputation[key] = record
	return record
}

// sweepReputation drops every record idle past the retention, at most once a
// minute, so the documented 6-hour idle expiry holds below the entry cap as
// well as at it. An active record is never dropped, however close it sits to
// the cap.
func (s *botIntelSite) sweepReputation(now time.Time) {
	if !s.repCleaned.IsZero() && now.Sub(s.repCleaned) < botReputationCleanInterval {
		return
	}
	s.repCleaned = now
	for key, record := range s.reputation {
		if now.Sub(record.at) > botReputationIdleTTL {
			delete(s.reputation, key)
		}
	}
}

// admitReputation reports whether a new reputation record fits: expired
// records are swept (at most once a minute) and a still-full table admits no
// new record and records no observation for the unknown identity.
func (s *botIntelSite) admitReputation(now time.Time) bool {
	s.sweepReputation(now)
	return len(s.reputation) < botReputationEntriesPerSite
}

// botReputationDecay applies the exponential half-life lazily; a clock that
// went backwards leaves the score unchanged.
func botReputationDecay(score float64, at, now time.Time) float64 {
	if score == 0 || !now.After(at) {
		return score
	}
	return score * math.Pow(0.5, now.Sub(at).Seconds()/botReputationHalfLife.Seconds())
}
