package app

import (
	"testing"
	"time"
)

func TestAccessLossWindowCountsOnlyRequestedWindow(t *testing.T) {
	var loss accessLossCounters
	now := time.Now()
	loss.recordAt(now.Add(-10*time.Minute), 3, 0, 0)
	loss.recordAt(now.Add(-2*time.Minute), 2, 1, 1)
	want := accessLossSnapshot{QueueFull: 2, DatabaseUnavailable: 1, CrashRecovery: 1, Total: 4}
	if got := loss.window(now.Add(-5*time.Minute), now); got != want {
		t.Fatalf("window loss = %+v, want %+v", got, want)
	}
	if got := loss.total(); got != 7 {
		t.Fatalf("lifetime loss = %d, want 7", got)
	}
	all := accessLossSnapshot{QueueFull: 5, DatabaseUnavailable: 1, CrashRecovery: 1, Total: 7}
	if got := loss.window(now.Add(-60*time.Minute), now); got != all {
		t.Fatalf("hour window loss = %+v, want %+v", got, all)
	}
}
