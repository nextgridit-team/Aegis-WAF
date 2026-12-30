// Package tests carries the repository's cross-language test harnesses.
// This wrapper runs the real Authentik login harness self-test so
// `go test ./...` guards its workflow, topology and documentation rules.
package tests

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestAuthentikLoginHarnessSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "authentik_login_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("authentik login harness self-test failed: %v\n%s", err, out)
	}
}
