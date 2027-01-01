// Package tests carries the repository's cross-language test harnesses.
// The AI-operator trial harness is a Python script with no Go surface of its
// own; this wrapper runs its unittest self-test (no Docker required) so it
// is enforced by the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"context"
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name.
func TestTrialHarnessSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(context.Background(), python, "ai_operator_trial_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("trial harness self-test failed: %v\n%s", err, out)
	}
}
