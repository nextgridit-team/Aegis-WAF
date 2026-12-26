package app

import (
	"os"
	"strings"
	"testing"
)

// TestManagedEngineVersionMatchesModule pins the Coraza version reported by the
// signature-set catalogue to the module version go.mod requires, so a module
// bump cannot leave the reported engine_version stale.
func TestManagedEngineVersionMatchesModule(t *testing.T) {
	raw, e := os.ReadFile("../../go.mod")
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "github.com/corazawaf/coraza/v3" {
			if got := strings.TrimPrefix(fields[1], "v"); got != managedEngineVersion {
				t.Fatalf("managedEngineVersion = %q, go.mod requires coraza/v3 %q", managedEngineVersion, fields[1])
			}
			return
		}
	}
	t.Fatal("github.com/corazawaf/coraza/v3 is not required in go.mod")
}
