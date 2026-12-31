// Package tests carries the repository's cross-language test harnesses.
// The image capability probe is a Python module with no Go surface of its
// own; this wrapper runs its stdlib self-test (no Docker required) so
// `go test ./...` enforces capability merging and left-out planning.
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestImageCapabilitiesSelfTest runs the capability probe self-test without
// Docker or network access.
func TestImageCapabilitiesSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "image_capabilities_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("image capabilities self-test failed: %v\n%s", err, out)
	}
}
