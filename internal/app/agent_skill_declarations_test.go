package app

import (
	"fmt"
	"strings"
	"testing"
)

// TestAgentSkillDeclarationsPlaybook pins the field-declaration workflow in
// the bundled playbooks reference (#1390): the reads (declarations, revision,
// policy switches and evidence), the narrow choice with the contract's fields
// and limits, the simulation-receipt workflow with legitimate and suspicious
// cases, authorization for scoped and tighten-only keys, readback and the
// revert to the recorded prior set. The limits are compared with the code's
// own constants so a constant change that leaves the playbook stale fails
// here. The skill permissions drift test checks the section's route and scope
// claims against the live catalog.
func TestAgentSkillDeclarationsPlaybook(t *testing.T) {
	files, e := agentSkillFiles()
	if e != nil {
		t.Fatal(e)
	}
	var playbooks, start string
	for _, file := range files {
		switch file.Path {
		case "aegis-waf/references/playbooks.md":
			playbooks = file.Content
		case "aegis-waf/SKILL.md":
			start = file.Content
		}
	}
	section := agentSkillSection(playbooks, "## Declare an application's content fields")
	if section == "" {
		t.Fatal("bundled playbooks reference has no field-declaration workflow section")
	}
	if !strings.Contains(start, "application field declarations") {
		t.Fatal("bundled skill start text does not name the field-declaration playbook")
	}

	t.Run("reads declarations, switches and evidence first", func(t *testing.T) {
		for _, marker := range []string{
			"operator-confirmed",
			"GET /api/application-declarations/{id}",
			"GET /api/application-declarations`",
			"revision",
			"managed_signatures.declarations",
			"declaration_content_types",
			"list_access_logs",
			"get_request_details",
			"explain_request",
			"GET /api/field-learning/drafts",
			"unknown",
			"out_of_scope",
		} {
			if !strings.Contains(section, marker) {
				t.Fatalf("field-declaration playbook is missing %q", marker)
			}
		}
	})

	t.Run("documents the contract fields and limits", func(t *testing.T) {
		for _, marker := range []string{
			"get_management_contract",
			"PUT /api/application-declarations/{id}",
			"path_prefix",
			"1024 bytes",
			"1–64",
			"import_hosts",
			"replaces the whole set",
			fmt.Sprintf("at most %d entries", declarationLimit),
			fmt.Sprintf("at most %d hostnames", declarationImportHostLimit),
		} {
			if !strings.Contains(section, marker) {
				t.Fatalf("field-declaration playbook is missing %q", marker)
			}
		}
		for _, contentType := range declarationContentTypes {
			if !strings.Contains(section, "`"+contentType+"`") {
				t.Fatalf("field-declaration playbook does not name content type %q", contentType)
			}
		}
		for _, location := range declarationLocations {
			if !strings.Contains(section, "`"+location+"`") {
				t.Fatalf("field-declaration playbook does not name location %q", location)
			}
		}
	})

	t.Run("shows the simulation-receipt workflow and its limits", func(t *testing.T) {
		for _, marker := range []string{
			"simulate_rule_impact",
			"test_payloads",
			"simulation_id",
			"management_operation",
			"expected",
			"`allow`",
			"`block`",
			"unknown_reasons",
			"judged_share",
			"receipt_withheld",
			"failed_test_indexes",
			"receipt_stale",
			"two minutes",
			"single-use",
			"test_results",
		} {
			if !strings.Contains(section, marker) {
				t.Fatalf("field-declaration playbook is missing %q", marker)
			}
		}
	})

	t.Run("names authorization, shared policy effects and the revert", func(t *testing.T) {
		for _, marker := range []string{
			"(Enforce)",
			"application_scope",
			"tighten_only",
			"tighten_only_refused",
			"propose_change",
			"list_proposals",
			"shared policy",
			"no history or rollback",
			"recorded prior set",
			"Read back",
		} {
			if !strings.Contains(section, marker) {
				t.Fatalf("field-declaration playbook is missing %q", marker)
			}
		}
	})

	t.Run("orders the steps from reading to reverting", func(t *testing.T) {
		previous := -1
		for _, marker := range []string{
			"### 1. Confirm the need and read the current state",
			"### 2. Choose the narrowest declaration and build the full set",
			"### 3. Simulate the exact update",
			"### 4. Authorize and apply",
			"### 5. Read back and confirm propagation",
			"### 6. Revert to the recorded prior set",
		} {
			at := strings.Index(section, marker)
			if at <= previous {
				t.Fatalf("field-declaration playbook: %q is missing or out of order", marker)
			}
			previous = at
		}
	})
}
