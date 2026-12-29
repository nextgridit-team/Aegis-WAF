// Package tests carries the repository's cross-language test harnesses.
// The release rehearsal script is Python with no Go surface of its own; this
// wrapper runs its unittest self-test (no Docker or server required) so it is
// enforced by the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"os/exec"
	"testing"
)

// TestReleaseRehearsalSelfTest runs the release rehearsal Python self-test.
func TestReleaseRehearsalSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "release_rehearsal_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("release rehearsal self-test failed: %v\n%s", err, out)
	}
}
