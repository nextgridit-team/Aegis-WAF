// Package tests carries the repository's cross-language test harnesses.
// The release-time AI-operator trial is a Python script with no Go surface of
// its own; this wrapper runs its unittest self-test (no Docker or model
// required) so it is enforced by the same `go test ./...` bar as the rest of
// the suite.
package tests

import (
	"os/exec"
	"testing"
)

// TestReleaseTrialSelfTest runs the release-trial Python self-test.
func TestReleaseTrialSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "ai_operator_release_trial_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("release trial self-test failed: %v\n%s", err, out)
	}
}
