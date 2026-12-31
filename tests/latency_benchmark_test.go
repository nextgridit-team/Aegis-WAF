package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestLatencyBenchmarkSelfTest runs the container speed-test driver self-test
// (issue #1240) without Docker, Go or network access.
func TestLatencyBenchmarkSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "latency_benchmark_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("latency benchmark self-test failed: %v\n%s", err, out)
	}
}
