package app

import (
	"runtime/debug"
	"strings"
	"testing"
)

// TestManagedEngineVersionMatchesModule pins the Coraza version reported by the
// signature-set catalogue to the module the binary is built with, so a module
// bump cannot leave the reported engine_version stale.
func TestManagedEngineVersionMatchesModule(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("build information unavailable")
	}
	for _, dep := range info.Deps {
		if dep.Path != "github.com/corazawaf/coraza/v3" {
			continue
		}
		if got := strings.TrimPrefix(dep.Version, "v"); got != managedEngineVersion {
			t.Fatalf("managedEngineVersion = %q, built Coraza module is %q", managedEngineVersion, dep.Version)
		}
		return
	}
	t.Fatal("github.com/corazawaf/coraza/v3 is not in the build information")
}
