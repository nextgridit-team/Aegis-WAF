// Package tests carries the repository's cross-language test harnesses.
// The real-data upgrade rehearsal is Python with no Go surface of its own;
// this wrapper runs its unittest self-test (no Docker or server required) so
// it is enforced by the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"os/exec"
	"testing"
)

// TestUpgradeRehearsalSelfTest runs the upgrade rehearsal Python self-test.
func TestUpgradeRehearsalSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "upgrade_rehearsal_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("upgrade rehearsal self-test failed: %v\n%s", err, out)
	}
}
