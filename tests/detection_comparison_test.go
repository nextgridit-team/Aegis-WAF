// Package tests carries the repository's cross-language test harnesses.
// The detection comparison library is a Python module with no Go surface of
// its own; this wrapper runs its unittest self-test (no Docker required)
// so it is enforced by the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestDetectionComparisonSelfTest runs the request-by-request detection
// comparison self-test (issue #1265) without Docker or network access.
func TestDetectionComparisonSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "detection_comparison_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("detection comparison self-test failed: %v\n%s", err, out)
	}
}
