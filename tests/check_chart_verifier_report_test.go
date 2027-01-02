// Package tests carries the repository's cross-language test harnesses.
// The chart-verifier report checker is a Python script wired into the Helm
// chart workflow; this wrapper runs its unittest self-test so `go test ./...`
// enforces the report rules.
package tests

import (
	"os/exec"
	"testing"
)

// TestChartVerifierReportCheckerSelfTest runs the Python self-test.
func TestChartVerifierReportCheckerSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "check_chart_verifier_report_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("chart-verifier report checker self-test failed: %v\n%s", err, out)
	}
}
