package app

import (
	"encoding/json"
	"testing"
	"time"
)

// TestRobotsIgnoredWeightAndScriptLayout pins the new client-risk signal in
// the evidence names, the weights object and the shared-backend argument
// vector: the 11 weights sit at ARGV 4..14, thresholds at 15..18, and each
// write slot is a kind plus 11 counts from ARGV 23 onwards (stride 12).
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
	op := riskOperation{site: 7, ip: "198.51.100.1", halfLife: 1800 * time.Second, weights: [riskSignalCount]int{2, 1, 1, 8, 1, 8, 100, 2, 4, 8, 4}, thresholds: [4]int{10, 25, 50, 100}, blockMinutes: 10, escalationFactor: 2, writes: []riskWrite{{key: "k", kind: "ip", counts: [riskSignalCount]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}}}
	args := riskScriptArgs(op)
	if len(args) != 46 {
		t.Fatalf("script args = %d, want 46", len(args))
	}
	intArg := func(index int) int {
		value, ok := args[index].(int)
		if !ok {
			t.Fatalf("script arg %d is %T, want int", index, args[index])
		}
		return value
	}
	if intArg(3) != 2 || intArg(13) != 4 || intArg(14) != 10 || intArg(17) != 100 {
		t.Fatalf("weights/thresholds offsets wrong: weights=%v thresholds=%v", args[3:14], args[14:18])
	}
	if args[18] != "7" || intArg(19) != 0 || intArg(20) != 10 || intArg(21) != 2 {
		t.Fatalf("site/enforce offsets wrong: %v", args[18:22])
	}
	if args[22] != "ip" || intArg(33) != 1 {
		t.Fatalf("first write offsets wrong: kind=%v c11=%v", args[22], args[33])
	}
	if args[34] != "" || intArg(45) != 0 {
		t.Fatalf("unused second write offsets wrong: kind=%v last=%v", args[34], args[45])
	}
}
