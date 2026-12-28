package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// BenchmarkRuleSetWatchShadow measures what watching a second rule set adds
// per watched request: the compare-only request clone, the candidate set's
// managed inspection on the buffered prefix and the comparison record.
func BenchmarkRuleSetWatchShadow(b *testing.B) {
	bundled, e := bundledSignatureSet()
	if e != nil {
		b.Fatal(e)
	}
	candidateOptions, e := validateManagedOptions(bundled, managedSignatureOptions{SetID: bundled.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20})
	if e != nil {
		b.Fatal(e)
	}
	a := &App{engines: newEngineCache(0), managedSlots: make(chan struct{}, 64), ruleSetWatchRecorder: ruleSetWatchRecorder{ch: make(chan ruleSetWatchRecord, 4096)}}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-a.ruleSetWatchRecorder.ch:
			case <-done:
				return
			}
		}
	}()
	b.Cleanup(func() { close(done) })
	shadow := &ruleSetWatchShadow{
		WatchID: 1, PolicyID: 1, FromSetID: "old", ToSetID: bundled.ID,
		WindowEnd: time.Now().Add(time.Hour), MinCompared: 1, AllowedResult: "clean",
		ManagedOptions: candidateOptions, ManagedKey: managedEngineKey(candidateOptions), ManagedSet: &bundled,
	}
	if runtime, e := a.acquireManagedEngine(shadow.ManagedSet, shadow.ManagedKey, shadow.ManagedOptions); e != nil || runtime == nil {
		b.Fatalf("candidate engine unavailable: %v", e)
	}
	client := makeRequestFactsForBench()
	primary := primaryDecision{result: managedSignatureResult{RuleIDs: []int{}}, blocked: false, clientIP: netip.MustParseAddr("192.0.2.10")}
	a.evaluateRuleSetWatch(shadow, client, primary)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		a.evaluateRuleSetWatch(shadow, client, primary)
	}
	b.StopTimer()
	if len(a.managedSlots) != 0 {
		b.Fatalf("watch shadow leaked %d inspection slot(s)", len(a.managedSlots))
	}
}

func makeRequestFactsForBench() *http.Request {
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com/search?q=hello", nil)
	request.Header.Set("User-Agent", "browser")
	return request
}
