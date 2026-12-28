// Package tests carries the repository's cross-language test harnesses.
// The complete-browser-suite scope classifier is a Python script wired into
// the merge-queue workflow; this wrapper runs its unittest self-test (no
// network, throwaway repositories) so `go test ./...` enforces the rule and
// the workflow wiring.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestBrowserScopeClassifierSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "browser_scope_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("browser scope classifier self-test failed: %v\n%s", err, out)
	}
}
