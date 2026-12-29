// Package tests carries the repository's cross-language test harnesses.
// The dashboard field layout checker is a Python self-test with no Go surface
// of its own; this wrapper runs it so `go test ./...` enforces the same checks.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestDashboardFieldsSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "dashboard-fields_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("dashboard fields self-test failed: %v\n%s", err, out)
	}
}
