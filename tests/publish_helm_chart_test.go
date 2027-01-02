// Package tests carries the repository's cross-language test harnesses.
// The Helm chart publisher is a Python script wired into the release
// workflow; this wrapper runs its unittest self-test with stand-in helm and
// cosign tools so `go test ./...` enforces the publication rules.
package tests

import (
	"os/exec"
	"testing"
)

// TestPublishHelmChartSelfTest runs the publisher self-test.
func TestPublishHelmChartSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "publish_helm_chart_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("Helm chart publisher self-test failed: %v\n%s", err, out)
	}
}
