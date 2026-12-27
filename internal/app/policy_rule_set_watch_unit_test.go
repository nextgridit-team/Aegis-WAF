package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestDecideRuleSetWatch pins the result rules: too little traffic keeps
// watching, a newly blocked request or a request blocked today that would get
// through refuses the switch with the counts named, and the exact result also
// refuses changed rule matches.
func TestDecideRuleSetWatch(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name                                              string
		compared, newlyBlocked, newlyAllowed, wouldChange int64
		min                                               int64
		allowed                                           string
		outcome, reason                                   string
	}{
		{"too little traffic", 5, 0, 0, 0, 20, "clean", "continue", "Too little traffic: 5 of 20 compared requests; watching continues."},
		{"newly blocked", 25, 2, 0, 2, 20, "clean", "kept", "2 requests would be newly blocked"},
		{"newly allowed attack", 25, 0, 1, 1, 20, "clean", "kept", "1 request blocked today would get through"},
		{"both changes", 25, 3, 1, 4, 20, "clean", "kept", "3 requests would be newly blocked; 1 request blocked today would get through"},
		{"clean allows rule changes", 25, 0, 0, 4, 20, "clean", "switch", "No newly blocked or newly allowed request"},
		{"exact refuses rule changes", 25, 0, 0, 4, 20, "exact", "kept", "4 requests would match a different rule set"},
		{"exact clean switches", 25, 0, 0, 0, 20, "exact", "switch", "No newly blocked or newly allowed request"},
	}
	for _, tc := range cases {
		got := decideRuleSetWatch(ruleSetWatchResult{Compared: tc.compared, NewlyBlocked: tc.newlyBlocked, NewlyAllowed: tc.newlyAllowed, WouldChange: tc.wouldChange, MinCompared: tc.min, AllowedResult: tc.allowed})
		if got.Outcome != tc.outcome || !strings.Contains(got.Reason, tc.reason) {
			t.Fatalf("%s: got %+v, want outcome %q reason containing %q", tc.name, got, tc.outcome, tc.reason)
		}
	}
}

// TestDecideRuleSetWatchRefusesDroppedComparisons pins that an incomplete
// count never allows a switch: comparisons the recorder could not persist are
// named as a refusal beside the watched counts.
func TestDecideRuleSetWatchRefusesDroppedComparisons(t *testing.T) {
	t.Parallel()
	got := decideRuleSetWatch(ruleSetWatchResult{Compared: 25, Dropped: 2, MinCompared: 20, AllowedResult: ruleSetWatchAllowedClean})
	if got.Outcome != "kept" || !strings.Contains(got.Reason, "2 comparisons were dropped before they could be counted") {
		t.Fatalf("dropped comparisons: got %+v, want kept naming the dropped count", got)
	}
	one := decideRuleSetWatch(ruleSetWatchResult{Compared: 25, Dropped: 1, MinCompared: 20, AllowedResult: ruleSetWatchAllowedClean})
	if one.Outcome != "kept" || !strings.Contains(one.Reason, "1 comparison was dropped before it could be counted") {
		t.Fatalf("one dropped comparison: got %+v", one)
	}
}

// TestNormalizeRuleSetWatchInput pins defaults, inheritance from the prior
// setting and the accepted bounds.
func TestNormalizeRuleSetWatchInput(t *testing.T) {
	t.Parallel()
	settings, e := normalizeRuleSetWatchInput(ruleSetWatchInput{Enabled: true}, defaultRuleSetWatchSettings())
	if e != nil || !settings.Enabled || settings.WindowMinutes != 60 || settings.MinComparedRequests != 20 || settings.AllowedResult != "clean" {
		t.Fatalf("defaults wrong: %+v %v", settings, e)
	}
	prior := ruleSetWatchSettings{Enabled: true, WindowMinutes: 90, MinComparedRequests: 5, AllowedResult: "exact", DisabledReason: "rolled_back"}
	settings, e = normalizeRuleSetWatchInput(ruleSetWatchInput{Enabled: true}, prior)
	if e != nil || settings.WindowMinutes != 90 || settings.MinComparedRequests != 5 || settings.AllowedResult != "exact" || settings.DisabledReason != "" {
		t.Fatalf("inherited setting wrong: %+v %v", settings, e)
	}
	window, min := 0, 0
	if _, e := normalizeRuleSetWatchInput(ruleSetWatchInput{WindowMinutes: &window}, defaultRuleSetWatchSettings()); e == nil {
		t.Fatal("window 0 accepted")
	}
	if _, e := normalizeRuleSetWatchInput(ruleSetWatchInput{MinComparedRequests: &min}, defaultRuleSetWatchSettings()); e == nil {
		t.Fatal("minimum compared 0 accepted")
	}
	if _, e := normalizeRuleSetWatchInput(ruleSetWatchInput{AllowedResult: "loose"}, defaultRuleSetWatchSettings()); e == nil {
		t.Fatal("unknown allowed result accepted")
	}
}

// TestRuleSetWatchState pins the state derivation for reads.
func TestRuleSetWatchState(t *testing.T) {
	t.Parallel()
	if got := (&policyRuleSetWatchView{}).watchState(); got != "off" {
		t.Fatalf("off state = %q", got)
	}
	if got := (&policyRuleSetWatchView{Enabled: true}).watchState(); got != "waiting" {
		t.Fatalf("waiting state = %q", got)
	}
	for status, want := range map[string]string{"watching": "watching", "kept": "kept", "switched": "switched"} {
		if got := (&policyRuleSetWatchView{Enabled: true, Latest: &policyRuleSetWatchRun{Status: status}}).watchState(); got != want {
			t.Fatalf("state for %s = %q, want %q", status, got, want)
		}
	}
	if got := (&policyRuleSetWatchView{Latest: &policyRuleSetWatchRun{Status: "cancelled"}}).watchState(); got != "stopped" {
		t.Fatalf("stopped state = %q", got)
	}
	if got := (&policyRuleSetWatchView{DisabledReason: "rolled_back", Latest: &policyRuleSetWatchRun{Status: "switched"}}).watchState(); got != "stopped" {
		t.Fatalf("rolled-back state = %q, want stopped", got)
	}
}

// TestRuleSetWatchSnapshotCacheRestore proves the watch shadow survives the
// snapshot cache with its set and engine key, and a drifted key is rejected.
func TestRuleSetWatchSnapshotCacheRestore(t *testing.T) {
	t.Parallel()
	now := time.Now()
	a := canaryCacheTestApp(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		t.Fatal(e)
	}
	key := managedEngineKey(validated)
	cache := canaryCacheWith(now, set, options, key)
	cache.RuleSetWatches = map[int64]cachedRuleSetWatch{9: {WatchID: 4, FromSetID: "old", ToSetID: set.ID, WindowEnd: now.Add(time.Hour), MinCompared: 3, AllowedResult: "clean", ManagedOptions: options, ManagedSetID: set.ID, ManagedKey: key}}
	restored, e := a.decodeSnapshot(canaryCacheSnapshot(t, a, cache), now)
	if e != nil {
		t.Fatalf("a cached watch must restore: %s", e)
	}
	shadow := restored.ruleSetWatches[9]
	if shadow == nil || shadow.WatchID != 4 || shadow.ManagedKey != key || shadow.ManagedSet == nil || shadow.ManagedSet.ID != set.ID {
		t.Fatalf("restored watch lost its engine resolution: %+v", shadow)
	}
	if shadow.FromSetID != "old" || shadow.ToSetID != set.ID || shadow.MinCompared != 3 || shadow.AllowedResult != "clean" || !shadow.WindowEnd.Equal(now.Add(time.Hour)) {
		t.Fatalf("restored watch lost its lifecycle fields: %+v", shadow)
	}
	cache.RuleSetWatches[9] = cachedRuleSetWatch{WatchID: 4, FromSetID: "old", ToSetID: set.ID, WindowEnd: now.Add(time.Hour), MinCompared: 3, AllowedResult: "clean", ManagedOptions: options, ManagedSetID: set.ID, ManagedKey: key + "-wrong"}
	if _, e := a.decodeSnapshot(canaryCacheSnapshot(t, a, cache), now); e == nil {
		t.Fatal("a cached watch key that drifted from its options must be rejected")
	}
}

// TestRuleSetWatchShadowLeavesPrimaryInspectionAlone proves the watch shadow
// is compare-only: it never takes over the primary response transaction,
// returns its inspection slot, and records the comparison.
func TestRuleSetWatchShadowLeavesPrimaryInspectionAlone(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options, e := validateManagedOptions(set, managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20, ResponseMode: "block"})
	if e != nil {
		t.Fatal(e)
	}
	runtime, validated, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	defer closeManagedRuntime(runtime)
	a := &App{engines: newEngineCache(0), managedSlots: make(chan struct{}, 4), ruleSetWatchRecorder: ruleSetWatchRecorder{ch: make(chan ruleSetWatchRecord, 4)}}
	shadow := &ruleSetWatchShadow{WatchID: 3, PolicyID: 7, ManagedOptions: validated, ManagedKey: managedEngineKey(validated), ManagedSet: &set, WindowEnd: time.Now().Add(time.Hour)}
	primaryTx := runtime.WAF.NewTransaction()
	defer func() { _ = primaryTx.Close() }()
	result := managedSignatureResult{RuleIDs: []int{}}
	blocked := false
	state := &managedResponseState{app: a, runtime: runtime, options: validated, result: &result, blocked: &blocked, tx: primaryTx, release: func() {}}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "http://example.com/search", nil)
	request = request.WithContext(context.WithValue(request.Context(), managedResponseKey{}, state))
	a.evaluateRuleSetWatch(shadow, request, primaryDecision{result: result, blocked: false, clientIP: netip.MustParseAddr("192.0.2.10")})
	if state.tx != primaryTx {
		t.Fatal("the watch shadow took over the primary inspection's response transaction")
	}
	if len(a.managedSlots) != 0 {
		t.Fatalf("the watch shadow leaked %d inspection slot(s)", len(a.managedSlots))
	}
	select {
	case record := <-a.ruleSetWatchRecorder.ch:
		if record.watchID != 3 || record.policyID != 7 {
			t.Fatalf("record named the wrong watch: %+v", record)
		}
	default:
		t.Fatal("a complete shadow comparison was not recorded")
	}
}

// TestRuleSetWatchSettingCostIsStated pins the measured cost fields beside the
// setting so the API cannot omit what the dashboard shows next to it.
func TestRuleSetWatchSettingCostIsStated(t *testing.T) {
	t.Parallel()
	if ruleSetWatchCost.PerRequestMilliseconds <= 0 || ruleSetWatchCost.EngineMemoryMiB <= 0 {
		t.Fatalf("watch cost must carry measured values: %+v", ruleSetWatchCost)
	}
	view, e := buildRuleSetWatchView([]byte(`{"enabled":false,"window_minutes":60,"min_compared_requests":20,"allowed_result":"clean"}`), nil, nil, signatureSet{})
	if e != nil || view == nil || view.Cost != ruleSetWatchCost {
		t.Fatalf("read view missing stated cost: %+v %v", view, e)
	}
	raw, e := json.Marshal(view)
	if e != nil || !strings.Contains(string(raw), `"per_request_ms"`) || !strings.Contains(string(raw), `"engine_memory_mib"`) {
		t.Fatalf("serialized setting lacks cost: %s %v", raw, e)
	}
}
