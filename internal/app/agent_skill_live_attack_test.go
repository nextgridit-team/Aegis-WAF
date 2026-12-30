package app

import (
	"strings"
	"testing"
)

// TestAgentSkillLiveAttackPlaybook pins the live-attack response section of the
// bundled playbooks reference: the four responses in smallest-to-largest
// order, the permission each stage names, the source check before a block,
// the ordinary-traffic test, the undo step and when to ask a person. The
// skill drift test checks the same section's tools, routes and scope claims
// against the live catalog; this test checks the flow is present at all.
func TestAgentSkillLiveAttackPlaybook(t *testing.T) {
	files, e := agentSkillFiles()
	if e != nil {
		t.Fatal(e)
	}
	var playbooks string
	for _, file := range files {
		if file.Path == "aegis-waf/references/playbooks.md" {
			playbooks = file.Content
		}
	}
	section := agentSkillSection(playbooks, "## Respond to a live attack")
	if section == "" {
		t.Fatal("bundled playbooks reference has no live-attack response section")
	}
	t.Run("responses run from smallest to largest", func(t *testing.T) {
		previous := -1
		for _, marker := range []string{"block_temporary", "set_flood_limits", "POST /api/emergency-rules", "set_enforcement_mode"} {
			at := strings.Index(section, marker)
			if at <= previous {
				t.Fatalf("live-attack playbook: %q is missing or out of the smallest-to-largest order", marker)
			}
			previous = at
		}
	})
	t.Run("each stage names its permission", func(t *testing.T) {
		for _, claim := range []string{"(Evidence)", "(Read)", "(Draft)", "(Enforce)", "(Propose)"} {
			if !strings.Contains(section, claim) {
				t.Fatalf("live-attack playbook never states the permission %s", claim)
			}
		}
	})
	t.Run("checks the source and tests ordinary traffic", func(t *testing.T) {
		for _, marker := range []string{"simulate_rule_impact", "test_payloads", "trusted_proxies", "GET /api/cloudflare", "shared", "got_through"} {
			if !strings.Contains(section, marker) {
				t.Fatalf("live-attack playbook is missing %q", marker)
			}
		}
	})
	t.Run("rate-limit step requires flood limiting on", func(t *testing.T) {
		for _, marker := range []string{"flood_enabled", "observe"} {
			if !strings.Contains(section, marker) {
				t.Fatalf("live-attack playbook's rate-limit step does not check %q", marker)
			}
		}
	})
	t.Run("undoes every response", func(t *testing.T) {
		for _, marker := range []string{"cancel_temporary_block", "POST /api/emergency-rules/{id}/cancel", "POST /api/policies/{id}/rollback"} {
			if !strings.Contains(section, marker) {
				t.Fatalf("live-attack playbook has no undo step %q", marker)
			}
		}
	})
	t.Run("says when to stop and ask a person", func(t *testing.T) {
		if !strings.Contains(section, "When to stop and ask a person") {
			t.Fatal("live-attack playbook never says when to stop and ask a person")
		}
	})
}

// agentSkillSection returns the body of one level-2 heading in a skill file,
// from its heading line to the next level-2 heading.
func agentSkillSection(content, heading string) string {
	start := strings.Index(content, heading+"\n")
	if start < 0 {
		return ""
	}
	rest := content[start+len(heading)+1:]
	if end := strings.Index(rest, "\n## "); end >= 0 {
		rest = rest[:end]
	}
	return rest
}
