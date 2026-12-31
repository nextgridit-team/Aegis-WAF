// Package tests carries the repository's cross-language test harnesses.
// The new-user path harness is a Docker-only Python script; this wrapper runs
// its stdlib self-test (no Docker required) so `go test ./...` enforces its
// guide command extraction, log scan and request path helpers.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name.
func TestNewUserPathSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "new_user_path_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("new-user path harness self-test failed: %v\n%s", err, out)
	}
}
