package app

import (
	"strings"
	"testing"
)

// Every operation in the MCP catalog must appear verbatim in the embedded
// management contract, so a new route cannot ship undocumented.
func TestManagementContractCoversOperationCatalog(t *testing.T) {
	missing := 0
	for _, op := range agentOperations() {
		if strings.Contains(agentManagementContract, op.Pattern) {
			continue
		}
		missing++
		if missing <= 12 {
			t.Errorf("catalog operation %q is not documented in the management contract", op.Pattern)
		}
	}
	if missing > 12 {
		t.Errorf("and %d more catalog operations are not documented", missing-12)
	}
}

// The operation index lists every catalog pattern with its required scope;
// the scope column must match the live scope function.
func TestManagementContractOperationIndexScopes(t *testing.T) {
	index, _ := contractSections()
	if index == "" {
		t.Fatal("management contract has no MCP operation index section")
	}
	rows := 0
	for _, op := range agentOperations() {
		row := ""
		for _, ln := range strings.Split(index, "\n") {
			if strings.Contains(ln, "`"+op.Pattern+"`") {
				row = ln
				break
			}
		}
		if row == "" {
			t.Errorf("operation %q has no index row", op.Pattern)
			continue
		}
		rows++
		if !strings.Contains(row, "| "+op.Scope+" |") {
			t.Errorf("operation %q index row %q does not list scope %q", op.Pattern, row, op.Scope)
		}
	}
	if rows != len(agentOperations()) {
		t.Fatalf("index covers %d of %d catalog operations", rows, len(agentOperations()))
	}
}

func TestContractOperationEntry(t *testing.T) {
	rollback := contractOperationEntry("POST /api/policies/{id}/rollback")
	if !strings.Contains(rollback, "target_revision") || !strings.Contains(rollback, "rolled_back") {
		t.Fatal("rollback entry is missing its payload fields")
	}
	if strings.Contains(rollback, "## MCP operation index") {
		t.Fatal("rollback entry returned the operation index instead of documentation")
	}
	update := contractOperationEntry("PUT /api/policies/{id}")
	if !strings.Contains(update, "refresh_rule_ids") || !strings.Contains(update, "policy changed; reload before saving") {
		t.Fatal("policy update entry is missing payload or revision semantics")
	}
	if e := contractOperationEntry("GET /api/does-not-exist"); e != "" {
		t.Fatalf("unknown operation returned %q", e)
	}
	// An operation documented only in the index falls back to its index row.
	row := contractOperationEntry("GET /api/alerts")
	if !strings.HasPrefix(row, "|") || !strings.Contains(row, "| read |") {
		t.Fatalf("index-only entry is not an index row: %q", row)
	}
}
