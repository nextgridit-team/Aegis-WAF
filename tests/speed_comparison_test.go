package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestSpeedComparisonSelfTest runs the speed comparison library self-test
// (issue #1240) without Docker, Go or network access.
func TestSpeedComparisonSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "speed_comparison_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("speed comparison self-test failed: %v\n%s", err, out)
	}
}
