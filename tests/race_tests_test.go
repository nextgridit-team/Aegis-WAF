package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. The self-test checks
// the race test part split, test discovery parsing, the command-line part
// validation and the workflow wiring that runs the parts side by side under
// one final required check.
func TestRaceTestsSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "race_tests_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("race tests self-test failed: %v\n%s", err, out)
	}
}
