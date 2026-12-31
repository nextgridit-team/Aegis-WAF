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
	// Relative prose with query filters resolves to its documented section.
	alerts := contractOperationEntry("GET /api/alerts")
	if strings.HasPrefix(alerts, "|") || !strings.Contains(alerts, "after_id") {
		t.Fatalf("alert listing entry is missing its documented filters: %q", alerts)
	}
	// An allowlisted no-body operation documented only in the index returns
	// the row and an explicit note instead of looking like a complete answer.
	row := contractOperationEntry("GET /api/rules/schema")
	if !strings.HasPrefix(row, "|") || !strings.Contains(row, "| read |") || !strings.Contains(row, managementContractNoPayloadNote) {
		t.Fatalf("index-only entry is not an annotated index row: %q", row)
	}
}

// Every catalog operation resolves to payload documentation or is an explicit
// no-body allowlist entry; a new undocumented route fails the test.
func TestContractEveryCatalogOperationHasDocumentation(t *testing.T) {
	catalog := agentOperationCatalog()
	noBody := map[string]bool{}
	for _, pattern := range agentContractNoBodyOperations() {
		if _, known := catalog[pattern]; !known {
			t.Errorf("no-body allowlist names %q, which is not in the operation catalog", pattern)
		}
		noBody[pattern] = true
		if !strings.Contains(contractOperationEntry(pattern), managementContractNoPayloadNote) {
			t.Errorf("allowlisted no-body route %q has documentation; remove it from the allowlist", pattern)
		}
	}
	documented := 0
	for _, op := range agentOperations() {
		entry := contractOperationEntry(op.Pattern)
		if entry == "" {
			t.Errorf("catalog operation %q has no contract entry", op.Pattern)
			continue
		}
		if strings.Contains(entry, managementContractNoPayloadNote) {
			if !noBody[op.Pattern] {
				t.Errorf("catalog operation %q has no payload documentation and is not allowlisted as a no-body route", op.Pattern)
			}
			continue
		}
		documented++
	}
	if documented == 0 {
		t.Fatal("no catalog operation resolved to payload documentation")
	}
}

// Route reference matching is independent of one prose style, so generated or
// reworded contract sections keep resolving.
func TestContractSectionRouteReferenceMatching(t *testing.T) {
	documented := []struct {
		name, section, operation string
	}{
		{"literal with api prefix", "`POST /api/sites` accepts the site payload", "POST /api/sites"},
		{"relative path", "`POST /sites` accepts the site payload", "POST /api/sites"},
		{"grouped verbs", "`GET/POST /address-objects`, `PUT/DELETE /address-objects/{id}`", "POST /api/address-objects"},
		{"grouped verbs first method", "`GET/PUT /rate-state`", "GET /api/rate-state"},
		{"query string", "`GET /client-risk?site_id=1&limit=50`", "GET /api/client-risk"},
		{"placeholder name", "`PUT /traffic-settings/{site_id}`", "PUT /api/traffic-settings/{id}"},
		{"sentence punctuation", "Use POST /sites.", "POST /api/sites"},
	}
	for _, tc := range documented {
		t.Run(tc.name, func(t *testing.T) {
			if !contractSectionHasOperation(tc.section, tc.operation) {
				t.Errorf("%q should document %s", tc.section, tc.operation)
			}
		})
	}
	undocumented := []struct{ section, operation string }{
		{"`GET /sites`", "POST /api/sites"},
		{"`DELETE /api/rules/{id}`", "GET /api/rules/{id}"},
		{"`POST /other-sites`", "POST /api/sites"},
	}
	for _, tc := range undocumented {
		if contractSectionHasOperation(tc.section, tc.operation) {
			t.Errorf("%q should not document %s", tc.section, tc.operation)
		}
	}
}

// agentContractNoBodyOperations lists catalog operations that take no request
// body, so they have no payload documentation to resolve in the contract.
func agentContractNoBodyOperations() []string {
	return []string{
		"GET /api/rules/schema",
		"POST /api/rule-feeds/{id}/import",
		"DELETE /api/rule-feeds/{id}",
		"DELETE /api/rules/{id}",
	}
}
