// Package tests carries the repository's cross-language test harnesses.
// The generated-request plan and comparison library have a Python self-test;
// this wrapper runs it without Docker or network access so it is enforced by
// the same `go test ./...` bar as the rest of the suite (issue #1339).
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestGeneratedRequestsSelfTest runs the generated-request plan and
// comparison self-test (issue #1339).
func TestGeneratedRequestsSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "generated_requests_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("generated-request self-test failed: %v\n%s", err, out)
	}
}
