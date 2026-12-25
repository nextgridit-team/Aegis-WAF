package app

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

// The shared risk script carries the seven contribution signals across the
// Lua boundary. A canary trip must land in the canary_trips slot: its default
// weight, its counter and its points, with no points leaked into the other
// slots by the widened counter and point field layout.
func TestCanaryTripSharedRiskEvidence(t *testing.T) {
	address := os.Getenv("TEST_REDIS_ADDRESS")
	if address == "" {
		t.Skip("set TEST_REDIS_ADDRESS for real Redis/Dragonfly tests")
	}
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	namespace := fmt.Sprintf("canary-risk-%d", time.Now().UnixNano())
	shared, e := a.compileRateState(storedRateState{Settings: rateStateSettings{Backend: "redis", Address: address, TimeoutMS: 250}, Namespace: namespace, Revision: 1})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(shared.retire)
	ctx := context.WithValue(context.Background(), rateStateKey{}, shared)
	op := riskOperation{site: 1, ip: "198.51.100.9", halfLife: 30 * time.Minute, thresholds: [4]int{10, 25, 50, 100}, weights: defaultClientRiskWeights().array(), enforce: true, blockMinutes: 10, escalationFactor: 2, writes: []riskWrite{{key: "k1", kind: "ip", counts: [riskSignalCount]int{}}}}
	op.writes[0].counts[riskSignalCanaryTrips] = 1
	result, e := riskUpdate(ctx, &riskLimiter{}, op)
	if e != nil {
		t.Fatal(e)
	}
	if result.scores[0] != 100 {
		t.Fatalf("first canary trip score: %v, want 100", result.scores[0])
	}
	if _, e = riskUpdate(ctx, &riskLimiter{}, op); e != nil {
		t.Fatal(e)
	}
	view, ok, e := shared.riskRecord(ctx, "k1")
	if e != nil || !ok {
		t.Fatal("shared risk record missing:", ok, e)
	}
	if view.counts[riskSignalCanaryTrips] != 2 || view.points[riskSignalCanaryTrips] != 200 {
		t.Fatal("canary trip evidence not accumulated:", view.counts, view.points)
	}
	for i := 0; i < riskSignalCount; i++ {
		if i != riskSignalCanaryTrips && (view.counts[i] != 0 || view.points[i] != 0) {
			t.Fatal("canary trip leaked into another contribution slot:", i, view.counts, view.points)
		}
	}
}
