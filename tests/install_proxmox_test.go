// Package tests carries the repository's cross-language test harnesses.
// install.sh's Proxmox VE path lives in scripts/install-proxmox.sh; this
// wrapper runs its stdlib self-test (stand-in Proxmox commands, host tools and
// network, no Proxmox host or container required) so `go test ./...` enforces
// the recognition, plan, defaults, failure cleanup and secret-handling rules.
package tests

import (
	"os/exec"
	"testing"
)

// go test runs test binaries with the package directory as the working
// directory, so the self-test file is referenced by name. CommandContext
// binds the child to the test's context, so a timeout cancels it.
func TestInstallProxmoxSelfTest(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out, err := exec.CommandContext(t.Context(), python, "install_proxmox_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("Proxmox install self-test failed: %v\n%s", err, out)
	}
}
