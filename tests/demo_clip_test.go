// Package tests carries the repository's cross-language test harnesses.
// The README clip recorder is a Python script with a browser driver; this
// wrapper runs its self-test (no Docker, no network) so the committed clip
// and the recorder's helpers are checked by the same `go test ./...` bar as
// the rest of the suite.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestDemoClipSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "demo_clip_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("demo clip self-test failed: %v\n%s", err, out)
	}
}
