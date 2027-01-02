// Package tests carries the repository's cross-language test harnesses.
// The shared test-network helper is a Python module whose self-test also
// scans every test harness for direct network creation. This wrapper runs
// that self-test so `go test ./...` enforces both the helper and the guard.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestTestNetworkHelperSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "test_networks_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("test network helper self-test failed: %v\n%s", err, out)
	}
}
