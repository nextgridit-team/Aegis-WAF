// Package tests carries the repository's cross-language test harnesses.
// The multi-platform image workflow guard is a Python self-test; this wrapper
// runs it so `go test ./...` keeps the Dockerfile cross-compile, ARM runner
// gate and release bindings enforced.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestMultiPlatformImageWorkflowSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "multi_platform_image_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("multi-platform image workflow self-test failed: %v\n%s", err, out)
	}
}
