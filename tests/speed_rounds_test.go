package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestSpeedRoundsSelfTest runs the paced measurement round self-test
// (issue #1340) without Docker, Go or network access.
func TestSpeedRoundsSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "speed_rounds_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("speed rounds self-test failed: %v\n%s", err, out)
	}
}
