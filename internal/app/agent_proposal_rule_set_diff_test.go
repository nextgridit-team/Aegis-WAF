package app

import (
	"fmt"
	"strings"
	"testing"
)

// TestAgentProposalRuleSetDiffs proves a proposed rule set switch reads as the
// managed signature set and the exclusions the bundled set drops, and that a
// proposed return reads as the prior set and settings coming back, so a person
// never approves a rule set change blind.
func TestAgentProposalRuleSetDiffs(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "proposal-old", "REQUEST-999-PROPOSAL-OLD.conf", `SecRuleRemoveById 949110
SecRule REQUEST_URI "@contains /old-only" "id:942999,phase:1,pass,msg:'Old only excluded',severity:'CRITICAL',tag:'paranoia-level/1',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecRule ARGS "@contains old-scope" "id:942998,phase:1,pass,msg:'Old scoped',severity:'CRITICAL',tag:'paranoia-level/1',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"`)
	id := testPolicyWithOldSet(t, api, site, oldSet, "Old set proposal policy")
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	view := readRuleSetPolicy(t, api, id)
	base := fmt.Sprintf("/api/policies/%d", id)

	switched := proposalDiffOf(t, a, "POST /api/policies/{id}/rule-set/switch", base+"/rule-set/switch", map[string]any{"revision": view.Revision})
	if change := proposalDiffChange(t, switched, "spec.managed_signatures.set_id"); change.Before != oldSet.ID || change.After != bundled.ID {
		t.Fatalf("switch difference set = %+v, want %s -> %s", change, oldSet.ID, bundled.ID)
	}
	exclusions := proposalDiffChange(t, switched, "spec.managed_signatures.excluded_rule_ids")
	if !strings.Contains(exclusions.Before, "942999") || strings.Contains(exclusions.After, "942999") {
		t.Fatalf("switch difference exclusions = %+v, want 942999 dropped", exclusions)
	}
	for _, field := range []string{"spec.managed_signatures.paranoia_level", "spec.managed_signatures.inbound_threshold", "spec.managed_signatures.response_mode", "spec.mode"} {
		if proposalDiffFields(switched)[field] {
			t.Fatalf("switch difference lists unchanged field %q: %+v", field, switched)
		}
	}

	none := proposalDiffOf(t, a, "POST /api/policies/{id}/rule-set/rollback", base+"/rule-set/rollback", map[string]any{"revision": view.Revision})
	if change := proposalDiffChange(t, none, "rule set"); change.After != "(no rule set switch to return from)" {
		t.Fatalf("return without a switch = %+v, want the explicit no-switch line", change)
	}

	api.call("POST", base+"/rule-set/switch", map[string]any{"revision": view.Revision}, 200)
	after := readRuleSetPolicy(t, api, id)
	returned := proposalDiffOf(t, a, "POST /api/policies/{id}/rule-set/rollback", base+"/rule-set/rollback", map[string]any{"revision": after.Revision})
	if change := proposalDiffChange(t, returned, "spec.managed_signatures.set_id"); change.Before != bundled.ID || change.After != oldSet.ID {
		t.Fatalf("return difference set = %+v, want %s -> %s", change, bundled.ID, oldSet.ID)
	}
	if change := proposalDiffChange(t, returned, "spec.managed_signatures.excluded_rule_ids"); !strings.Contains(change.After, "942999") {
		t.Fatalf("return difference exclusions = %+v, want 942999 restored", change)
	}
}
