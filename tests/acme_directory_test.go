// Package tests carries the repository's cross-language test harnesses.
// The ACME staging directory probe is a Python helper with no Go surface of
// its own; this wrapper runs its unittest self-test so `go test ./...`
// enforces it.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestACMEDirectoryProbeSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "acme_directory_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("ACME staging directory probe self-test failed: %v\n%s", err, out)
	}
}
