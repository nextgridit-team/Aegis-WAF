package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. The self-test runs
// the merge-queue lookup step of image.yml against a local stand-in for the
// GitHub API and checks the workflow wiring that lets build-publish skip the
// two suites the merge queue already passed for the same commit.
func TestMergeQueueSkipSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "merge_queue_skip_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("merge-queue skip self-test failed: %v\n%s", err, out)
	}
}
