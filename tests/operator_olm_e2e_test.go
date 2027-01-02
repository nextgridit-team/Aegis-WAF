// Package tests carries the repository's cross-language test harnesses.
// The Operator end-to-end harness builds a test catalog from the OLM bundle;
// this wrapper runs its unittest self-test so `go test ./...` enforces the
// catalog shape.
package tests

import (
	"os/exec"
	"testing"
)

// TestOperatorOLMEndToEndSelfTest runs the Python self-test.
func TestOperatorOLMEndToEndSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "operator_olm_e2e_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("Operator end-to-end harness self-test failed: %v\n%s", err, out)
	}
}
