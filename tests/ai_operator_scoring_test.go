// Package tests carries the repository's cross-language test harnesses.
// The AI-operator trial's verify scoring predicates are Python with no Go
// surface of their own; this wrapper runs their unittest self-test (no Docker
// required) so they are enforced by the same `go test ./...` bar as the rest
// of the suite.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestTrialScoringPredicateSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "ai-operator-scoring-test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("trial scoring predicate self-test failed: %v\n%s", err, out)
	}
}
