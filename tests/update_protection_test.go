// Package tests carries the repository's cross-language test harnesses.
// The updated-installation protection comparison is Python with no Go surface
// of its own; this wrapper runs its unittest self-test (no Docker required)
// so it is enforced by the same `go test ./...` bar as the rest of the suite.
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestUpdateProtectionSelfTest runs the update-protection comparison self-test.
func TestUpdateProtectionSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "update_protection_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("update protection self-test failed: %v\n%s", err, out)
	}
}
