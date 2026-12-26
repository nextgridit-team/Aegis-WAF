package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. The self-test loads
// tests/matrix_tests.py and checks its raceDetectorEnabled reference
// attribution, so `go test ./...` enforces the checker's promise that a branch
// moved into a helper or a package-level declaration is reported.
func TestMatrixTestsSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "matrix_tests_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("matrix tests self-test failed: %v\n%s", err, out)
	}
}
