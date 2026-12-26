// Package tests carries the repository's cross-language test harnesses.
// The documentation checker is a Python script with no Go surface of its own;
// this wrapper runs its unittest self-test (no network, throwaway trees) so
// it is enforced by the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestDocumentationCheckerSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "check_docs_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("documentation checker self-test failed: %v\n%s", err, out)
	}
}
