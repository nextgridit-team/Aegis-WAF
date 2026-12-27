package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// TestProtectionVariationsSelfTest runs the protection variation generator
// self-test (issue #715) without Docker or network access.
func TestProtectionVariationsSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "protection_variations_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("protection variations self-test failed: %v\n%s", err, out)
	}
}
