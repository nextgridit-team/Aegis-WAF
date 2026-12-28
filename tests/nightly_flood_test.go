// Package tests carries the repository's cross-language test harnesses.
// This wrapper runs the nightly flood workflow guard so `go test ./...`
// enforces the workflow's schedule, permissions, pinning and artifact rules.
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestNightlyFloodWorkflowSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "nightly_flood_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("nightly flood workflow self-test failed: %v\n%s", err, out)
	}
}
