package app

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

// The tier ladder (issue #210, design part 4). Each test pins one tier
// action red-first: the challenge fires at its threshold, the temporary
// block at its, escalation doubles and resets, the long block is flat 24 h.

func riskTestThresholds() [4]int { return [4]int{10, 25, 50, 100} }

func TestRiskTierChallenge(t *testing.T) {
	t.Parallel()
	state := riskBlockState{}
	e := enforceRiskTier(25, state, riskTestThresholds(), 10, 2, time.Now(), 30*time.Minute)
	if e.action != riskActChallenge || e.tier != "challenge" {
		t.Fatalf("challenge tier: action=%d tier=%s", e.action, e.tier)
	}
	if e.state.blockedUntil != (time.Time{}) {
		t.Fatal("challenge tier must not block")
	}
}

func TestRiskTierLogBelowChallenge(t *testing.T) {
	t.Parallel()
	e := enforceRiskTier(10, riskBlockState{}, riskTestThresholds(), 10, 2, time.Now(), 30*time.Minute)
	if e.action != riskActLog || e.tier != "log" {
		t.Fatalf("log tier: action=%d tier=%s", e.action, e.tier)
	}
}

func TestRiskTierBlockEscalates(t *testing.T) {
	t.Parallel()
	now := time.Now()
	first := enforceRiskTier(50, riskBlockState{}, riskTestThresholds(), 10, 2, now, 30*time.Minute)
	if first.action != riskActBlock || first.tier != "block" || first.remain != 10*time.Minute {
		t.Fatalf("first block: action=%d tier=%s remain=%v", first.action, first.tier, first.remain)
	}
	// A standing block serves its remaining duration.
	during := enforceRiskTier(20, first.state, riskTestThresholds(), 10, 2, now.Add(time.Minute), 30*time.Minute)
	if during.action != riskActBlock || during.remain != 9*time.Minute {
		t.Fatalf("standing block: action=%d remain=%v", during.action, during.remain)
	}
	// The score decayed below the threshold: the first below-threshold read
	// starts the one-half-life clock, and the reset lands on a later read.
	underAt := enforceRiskTier(5, first.state, riskTestThresholds(), 10, 2, now.Add(31*time.Minute), 30*time.Minute)
	if underAt.action != riskActLog || underAt.state.escalation != 1 || underAt.state.underSince.IsZero() {
		t.Fatalf("first under-threshold read: action=%d escalation=%d underSince set=%v", underAt.action, underAt.state.escalation, !underAt.state.underSince.IsZero())
	}
	afterDecay := enforceRiskTier(5, underAt.state, riskTestThresholds(), 10, 2, now.Add(62*time.Minute), 30*time.Minute)
	if afterDecay.action != riskActLog || afterDecay.state.escalation != 0 {
		t.Fatalf("after a half-life under: action=%d escalation=%d", afterDecay.action, afterDecay.state.escalation)
	}
	second := enforceRiskTier(50, afterDecay.state, riskTestThresholds(), 10, 2, now.Add(63*time.Minute), 30*time.Minute)
	if second.remain != 10*time.Minute {
		t.Fatalf("ladder must restart at the base duration after the reset, got %v", second.remain)
	}
	// Without the full half-life under the threshold, the ladder doubles.
	shortDecay := enforceRiskTier(5, first.state, riskTestThresholds(), 10, 2, now.Add(10*time.Minute), 30*time.Minute)
	doubled := enforceRiskTier(50, shortDecay.state, riskTestThresholds(), 10, 2, now.Add(11*time.Minute), 30*time.Minute)
	if doubled.remain != 20*time.Minute {
		t.Fatalf("escalated block must double, got %v", doubled.remain)
	}
}

func TestRiskTierLongBlock(t *testing.T) {
	t.Parallel()
	now := time.Now()
	e := enforceRiskTier(100, riskBlockState{}, riskTestThresholds(), 10, 2, now, 30*time.Minute)
	if e.action != riskActBlock || e.tier != "long_block" || !e.long || e.remain != 24*time.Hour {
		t.Fatalf("long block: action=%d tier=%s long=%v remain=%v", e.action, e.tier, e.long, e.remain)
	}
	if e.state.blockedUntil.Sub(now) != 24*time.Hour {
		t.Fatalf("long block duration: %v", e.state.blockedUntil.Sub(now))
	}
}

func TestRiskTierBoundaryTolerance(t *testing.T) {
	t.Parallel()
	// The boundary-crossing request is acted on despite burst decay: a score
	// hair below the threshold still fires within the epsilon.
	e := enforceRiskTier(49.9999, riskBlockState{}, riskTestThresholds(), 10, 2, time.Now(), 30*time.Minute)
	if e.action != riskActBlock {
		t.Fatalf("epsilon: action=%d", e.action)
	}
	// But the tolerance can never fire a tier early: a full point below
	// (the smallest earned gap) does not.
	e = enforceRiskTier(49, riskBlockState{}, riskTestThresholds(), 10, 2, time.Now(), 30*time.Minute)
	if e.action == riskActBlock {
		t.Fatal("a full point below the threshold must not block")
	}
}

// TestRiskSharedEnforceLadder drives the Redis ladder end to end: the block
// arrives at the threshold with the base duration, doubles on the next
// block inside the window, and the standing block serves its remainder
// through the script's reply.
func TestRiskSharedEnforceLadder(t *testing.T) {
	address := os.Getenv("TEST_REDIS_ADDRESS")
	if address == "" {
		t.Skip("set TEST_REDIS_ADDRESS for real Redis/Dragonfly tests")
	}
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	// A unique namespace per run: the records persist for ten half-lives, so
	// a rerun against the same server must not inherit a previous run's
	// block state.
	namespace := fmt.Sprintf("risk210-%d", time.Now().UnixNano())
	shared, e := a.compileRateState(storedRateState{Settings: rateStateSettings{Backend: "redis", Address: address, TimeoutMS: 250}, Namespace: namespace, Revision: 1})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(shared.retire)
	ctx := context.WithValue(context.Background(), rateStateKey{}, shared)
	op := riskOperation{site: 1, ip: "198.51.100.9", halfLife: 30 * time.Minute, thresholds: riskTestThresholds(), weights: [riskSignalCount]int{2, 1, 1, 8, 1}, enforce: true, blockMinutes: 10, escalationFactor: 2, writes: []riskWrite{{key: "k1", kind: "ip", counts: [riskSignalCount]int{}}}}
	// A burst of weight-2 managed hits: 25 hits score 50 — the block tier.
	op.writes[0].counts[riskSignalManagedRuleHits] = 25
	result, e := riskUpdate(ctx, &riskLimiter{}, op)
	if e != nil {
		t.Fatal(e)
	}
	if !result.enforced || result.enforcement.action != riskActBlock {
		t.Fatalf("first block: enforced=%v action=%d", result.enforced, result.enforcement.action)
	}
	if result.enforcement.remain != 10*time.Minute {
		t.Fatalf("first block duration: %v", result.enforcement.remain)
	}
	// A standing block serves its remaining time even below the threshold.
	op.writes[0].counts = [riskSignalCount]int{}
	result, e = riskUpdate(ctx, &riskLimiter{}, op)
	if e != nil {
		t.Fatal(e)
	}
	if result.enforcement.action != riskActBlock || result.enforcement.remain >= 10*time.Minute {
		t.Fatalf("standing block: action=%d remain=%v", result.enforcement.action, result.enforcement.remain)
	}
	// The ladder restart: a second record blocks with an instant duration
	// (block minutes 0 expires the block immediately), two below-threshold
	// reads with a zero half-life run the reset clock, and the next block
	// must come back at the base duration — not doubled.
	restart := op
	restart.writes = []riskWrite{{key: "k2", kind: "ip", counts: [riskSignalCount]int{}}}
	restart.halfLife = time.Millisecond
	restart.blockMinutes = 0
	restart.writes[0].counts[riskSignalManagedRuleHits] = 25
	if _, e = riskUpdate(ctx, &riskLimiter{}, restart); e != nil {
		t.Fatal(e)
	}
	restart.writes[0].counts[riskSignalManagedRuleHits] = 0
	for i := 0; i < 2; i++ {
		if _, e = riskUpdate(ctx, &riskLimiter{}, restart); e != nil {
			t.Fatal(e)
		}
		time.Sleep(2 * time.Millisecond)
	}
	restart.writes[0].counts[riskSignalManagedRuleHits] = 25
	restart.blockMinutes = 10
	result, e = riskUpdate(ctx, &riskLimiter{}, restart)
	if e != nil {
		t.Fatal(e)
	}
	if result.enforcement.remain != 10*time.Minute {
		t.Fatalf("ladder must restart at the base duration, got %v", result.enforcement.remain)
	}
}
