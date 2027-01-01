// Package tests carries the repository's cross-language test harnesses.
// The traffic benchmark harness is a Docker-only Python script; this wrapper
// runs its stdlib self-test (no Docker required) so `go test ./...` enforces
// its fixture bounds, grading and report helpers.
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name.
func TestTrafficBenchmarkSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "traffic_benchmark_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("traffic benchmark self-test failed: %v\n%s", err, out)
	}
}
