package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAgentManagementContractMatchesAreaFiles proves the served contract is
// exactly the area files on disk: the files matching [0-9][0-9]-*.md under
// docs/management-api/, concatenated in numeric name order (#404). This is
// the replacement for the old generate-management-contract.py --check: with
// the generated twins gone, the guarantee that remains is that the runtime
// concatenation loses, reorders or duplicates nothing the area files carry.
func TestAgentManagementContractMatchesAreaFiles(t *testing.T) {
	dir := filepath.Join("..", "..", "docs", "management-api")
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatalf("read the area directory: %v", e)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !areaFileName(name) {
			continue
		}
		if filepath.Ext(name) != ".md" {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		t.Fatal("no area files match docs/management-api/[0-9][0-9]-*.md")
	}
	// os.ReadDir returns entries sorted by name, which for the two-digit
	// numbering is the concatenation order.
	var b strings.Builder
	for _, name := range names {
		data, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatalf("read %s: %v", name, e)
		}
		if len(data) == 0 {
			t.Fatalf("area file is empty: %s", name)
		}
		b.Write(data)
	}
	if b.String() != agentManagementContract {
		t.Fatal("the served contract does not equal the area files concatenated in name order")
	}
}

// TestAgentManagementContractSections pins the contract structure the tooling
// relies on: the # preamble is present, the MCP operation index section
// extracts, and the split of #404 left every area documented under a ##
// header.
func TestAgentManagementContractSections(t *testing.T) {
	if !strings.HasPrefix(agentManagementContract, "# Management API\n") {
		t.Fatal("the contract lost its # Management API preamble")
	}
	index, docs := contractSections()
	if !strings.HasPrefix(index, "## MCP operation index") {
		t.Fatal("the MCP operation index section no longer extracts")
	}
	if len(docs) < 10 {
		t.Fatalf("documentation sections: %d (expected one per area)", len(docs))
	}
	for i, doc := range docs {
		if i == 0 && strings.HasPrefix(doc, "# Management API") {
			continue // the # preamble is the first documentation section
		}
		if !strings.HasPrefix(doc, "## ") {
			t.Fatal("a documentation section does not start with a ## header")
		}
	}
}
