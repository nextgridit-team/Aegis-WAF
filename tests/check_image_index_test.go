// Package tests carries the repository's cross-language test harnesses.
// The multi-platform image check is a Python script wired into the image and
// release workflows; this wrapper runs its stdlib self-test (no registry
// access required) so `go test ./...` enforces the index platform rules.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestImageIndexCheckerSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "check_image_index_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("image index checker self-test failed: %v\n%s", err, out)
	}
}
