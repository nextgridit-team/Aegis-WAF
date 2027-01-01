package app

import (
	"encoding/json"
	"testing"
	"time"
)

// TestRobotsIgnoredWeightAndScriptLayout pins the new client-risk signal in
// the evidence names, the weights object and the shared-backend argument
// vector: the 12 weights sit at ARGV 4..15, thresholds at 16..19, and each
// write slot is a kind plus 12 counts from ARGV 24 onwards (stride 13).
func TestRobotsIgnoredWeightAndScriptLayout(t *testing.T) {
	if riskContributionNames[riskSignalRobotsIgnored] != "robots_ignored" {
		t.Fatalf("evidence key = %q", riskContributionNames[riskSignalRobotsIgnored])
	}
	if weights := defaultClientRiskWeights(); weights.array()[riskSignalRobotsIgnored] != defaultRobotsIgnoredWeight || defaultRobotsIgnoredWeight != 4 {
		t.Fatalf("default robots_ignored weight = %d, want 4", weights.array()[riskSignalRobotsIgnored])
	}
	var old clientRiskWeights
	if e := json.Unmarshal([]byte(`{"managed_rule_hit":2,"scanner_path":1,"upstream_4xx":1,"challenge_failure":8,"rate_denial":1,"trap_path":8,"canary_trip":100}`), &old); e != nil {
		t.Fatal(e)
	}
	if old.array()[riskSignalRobotsIgnored] != 4 {
		t.Fatal("a stored weights object without robots_ignored must default to 4")
	}
	zero := 0
	explicit := &clientRiskSettings{Mode: "observe", Weights: &clientRiskWeights{RobotsIgnored: &zero}}
	normalized, e := normalizeClientRisk(explicit)
	if e != nil || normalized.Weights.array()[riskSignalRobotsIgnored] != 0 {
		t.Fatalf("an explicit zero robots_ignored weight must stay disabled: %+v %v", normalized, e)
	}
	op := riskOperation{site: 7, ip: "198.51.100.1", halfLife: 1800 * time.Second, weights: [riskSignalCount]int{2, 1, 1, 8, 1, 8, 100, 2, 4, 8, 4, 8}, thresholds: [4]int{10, 25, 50, 100}, blockMinutes: 10, escalationFactor: 2, writes: []riskWrite{{key: "k", kind: "ip", counts: [riskSignalCount]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}}}}
	args := riskScriptArgs(op)
	if len(args) != 49 {
		t.Fatalf("script args = %d, want 49", len(args))
	}
	intArg := func(index int) int {
		value, ok := args[index].(int)
		if !ok {
			t.Fatalf("script arg %d is %T, want int", index, args[index])
		}
		return value
	}
	if intArg(3) != 2 || intArg(13) != 4 || intArg(14) != 8 || intArg(15) != 10 || intArg(18) != 100 {
		t.Fatalf("weights/thresholds offsets wrong: weights=%v thresholds=%v", args[3:15], args[15:19])
	}
	if args[19] != "7" || intArg(20) != 0 || intArg(21) != 10 || intArg(22) != 2 {
		t.Fatalf("site/enforce offsets wrong: %v", args[19:23])
	}
	if args[23] != "ip" || intArg(34) != 1 {
		t.Fatalf("first write offsets wrong: kind=%v c11=%v", args[23], args[34])
	}
	if args[36] != "" || intArg(48) != 0 {
		t.Fatalf("unused second write offsets wrong: kind=%v last=%v", args[36], args[48])
	}
}
