// Package tests carries the repository's cross-language test harnesses.
// The ARM image smoke check is Python with no Go surface of its own; this
// wrapper runs its unittest self-test (no Docker or ARM host required) so it
// is enforced by the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"os/exec"
	"testing"
)

// TestArmImageSmokeSelfTest runs the ARM image smoke Python self-test.
func TestArmImageSmokeSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "arm_image_smoke_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("ARM image smoke self-test failed: %v\n%s", err, out)
	}
}
