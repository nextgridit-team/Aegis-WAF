package app

import (
	"strings"
	"testing"
	"time"
)

// TestSensitiveNameReadingAcrossRuns: a name whose letters sit between runs
// of separators keeps the verdicts of the spellings without them (#801).
func TestSensitiveNameReadingAcrossRuns(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"credent____ials", "c_r_e_d_e_n_t_i_a_l_s", "p4ss____w0rd",
		"user____pass", "session____key", "sh4____256",
	} {
		if !expressionSensitiveName(name) {
			t.Errorf("not sensitive: %q", name)
		}
	}
	for _, name := range []string{
		"f1e____1d", "t1m____etab1e", "va____1id", "ord1nary____name",
	} {
		if expressionSensitiveName(name) {
			t.Errorf("sensitive: %q", name)
		}
	}
}

// TestSensitiveNameRunEnds: the run ends drive the one-step skip, for a run
// of either separator kind, and a run of one kind ends in front of a run of
// the other (#801).
func TestSensitiveNameRunEnds(t *testing.T) {
	t.Parallel()
	runs := expressionRunEnds("a_12__b_1")
	want := []int{0, 2, 4, 4, 6, 6, 0, 8, 9}
	if len(runs) != len(want) {
		t.Fatalf("runs has %d ends, want %d", len(runs), len(want))
	}
	for i, end := range want {
		if runs[i] != end {
			t.Errorf("runs[%d] = %d, want %d", i, runs[i], end)
		}
	}
}

// TestSensitiveNameReadingRunsBounded: names built of long separator runs,
// up to the size the request path accepts, are read with their verdicts in
// bounded time (#801).
func TestSensitiveNameReadingRunsBounded(t *testing.T) {
	t.Parallel()
	deadline := time.Now().Add(10 * time.Second)
	for _, name := range []string{
		strings.Repeat("_", 4090),
		"a" + strings.Repeat("_", 4088) + "z",
		strings.Repeat("a_", 2045),
		strings.Repeat("_1", 2045),
		strings.Repeat("1_", 2045),
	} {
		if expressionSensitiveName(name) {
			t.Errorf("sensitive: %q", name[:32])
		}
	}
	if !expressionSensitiveName(strings.Repeat("_pass_", 681)) {
		t.Error("separator-run word not sensitive")
	}
	if !onlyFunctionCallExpressions([]string{"trim(" + strings.Repeat("_", 4084) + ")"}) {
		t.Error("separator-run name not confirmed")
	}
	if time.Now().After(deadline) {
		t.Error("reading separator-run names took too long")
	}
}
