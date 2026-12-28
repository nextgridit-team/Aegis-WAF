// Package tests carries the repository's cross-language test harnesses.
// install.sh is the one-line installer; this wrapper runs its stdlib self-test
// (stand-in docker, curl and network tools, no daemon or network required) so
// `go test ./...` enforces its checks, options, key generation and safety
// rules.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestInstallScriptSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "install_script_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("install script self-test failed: %v\n%s", err, out)
	}
}
