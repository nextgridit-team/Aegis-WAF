// Package tests carries the repository's cross-language test harnesses.
// The request-smuggling harness is a Python script with no Go surface of its
// own; this wrapper runs its stdlib self-test (no Docker required) so it is
// enforced by the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name.
func TestRequestSmugglingHarnessSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "request_smuggling_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("request-smuggling harness self-test failed: %v\n%s", err, out)
	}
}
