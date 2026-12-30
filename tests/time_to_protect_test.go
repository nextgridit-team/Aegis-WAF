// Package tests carries the repository's cross-language test harnesses.
// The time-to-protect scorecard harness is a Docker-only Python script; this
// wrapper runs its stdlib self-test (no Docker required) so `go test ./...`
// enforces its parsing and reporting helpers.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name.
func TestTimeToProtectSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "time_to_protect_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("time-to-protect harness self-test failed: %v\n%s", err, out)
	}
}
