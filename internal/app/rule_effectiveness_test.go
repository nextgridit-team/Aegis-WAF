package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func effectTestAssignment(id int64, name, mode string, cidrs []string, uses ...int64) ruleEffectAssignment {
	return ruleEffectAssignment{policyID: id, name: name, mode: mode, cidrs: nonNilStrings(cidrs), ruleIDs: intSet(uses)}
}

func effectTestSite(assignments []ruleEffectAssignment, emergency ...int64) *ruleEffectSite {
	sites := map[int64]*ruleEffectSite{}
	for _, assignment := range assignments {
		addRuleEffectAssignment(sites, 1, assignment)
	}
	site := ruleEffectSiteFor(sites, 1)
	for _, id := range emergency {
		site.emergency[id] = true
	}
	return site
}

func TestRuleEffectivenessVerdicts(t *testing.T) {
	t.Parallel()
	const rule = int64(5)
	cases := []struct {
		name       string
		site       *ruleEffectSite
		active     bool
		wantEffect bool
		wantScope  string
		wantSource string
		wantReason string
	}{
		{"standalone active", nil, true, true, ruleScopeAll, ruleSourceStandalone, ""},
		{"standalone inactive", nil, false, false, ruleScopeNone, ruleSourceStandalone, ruleReasonNotActivated},
		{"default policy replaces standalone", effectTestSite([]ruleEffectAssignment{effectTestAssignment(1, "Baseline protection (Observe)", "observe", nil)}), true, false, ruleScopeNone, ruleSourcePolicy, ruleReasonAssigned},
		{"default policy selects the rule", effectTestSite([]ruleEffectAssignment{effectTestAssignment(1, "Baseline protection", "block", nil, rule)}), false, true, ruleScopeAll, ruleSourcePolicy, ""},
		{"selected by an off policy", effectTestSite([]ruleEffectAssignment{effectTestAssignment(1, "Paused policy", "off", nil, rule)}), true, false, ruleScopeNone, ruleSourcePolicy, ruleReasonPolicyOff},
		{"scoped policy selects the rule only", effectTestSite([]ruleEffectAssignment{
			effectTestAssignment(1, "External", "observe", nil),
			effectTestAssignment(2, "Office", "block", []string{"10.0.0.0/8"}, rule),
		}), true, true, ruleScopeSome, ruleSourcePolicy, ruleReasonScoped},
		{"scoped only leaves other clients to standalone", effectTestSite([]ruleEffectAssignment{effectTestAssignment(2, "Office", "observe", []string{"10.0.0.0/8"})}), true, true, ruleScopeSome, ruleSourceStandalone, ruleReasonScoped},
		{"scoped only with every policy selecting", effectTestSite([]ruleEffectAssignment{effectTestAssignment(2, "Office", "block", []string{"10.0.0.0/8"}, rule)}), true, true, ruleScopeAll, ruleSourceMixed, ""},
		{"scoped only inactive still covers policy clients", effectTestSite([]ruleEffectAssignment{effectTestAssignment(2, "Office", "block", []string{"10.0.0.0/8"}, rule)}), false, true, ruleScopeSome, ruleSourcePolicy, ruleReasonScoped},
		{"scoped only inactive and unused", effectTestSite([]ruleEffectAssignment{effectTestAssignment(2, "Office", "observe", []string{"10.0.0.0/8"})}), false, false, ruleScopeNone, ruleSourcePolicy, ruleReasonAssigned},
		{"emergency attachment overrides a policy", effectTestSite([]ruleEffectAssignment{effectTestAssignment(1, "Observe", "observe", nil)}, rule), false, true, ruleScopeAll, ruleSourceEmergency, ""},
		{"stacked default policies with one selecting", effectTestSite([]ruleEffectAssignment{
			effectTestAssignment(1, "Stack block", "block", nil, rule),
			effectTestAssignment(2, "Stack observe", "observe", nil),
		}), true, true, ruleScopeAll, ruleSourcePolicy, ""},
	}
	for _, tc := range cases {
		status := "draft"
		if tc.active {
			status = "block"
		}
		got := tc.site.verdict(rule, status)
		if got.Effective != tc.wantEffect || got.Scope != tc.wantScope || got.Source != tc.wantSource || got.Reason != tc.wantReason {
			t.Errorf("%s: got effective=%v scope=%q source=%q reason=%q, want effective=%v scope=%q source=%q reason=%q",
				tc.name, got.Effective, got.Scope, got.Source, got.Reason, tc.wantEffect, tc.wantScope, tc.wantSource, tc.wantReason)
		}
	}
}

func TestRuleEffectivenessPoliciesCarryScopeAndSelection(t *testing.T) {
	t.Parallel()
	site := effectTestSite([]ruleEffectAssignment{
		effectTestAssignment(1, "External", "observe", nil),
		effectTestAssignment(2, "Office", "block", []string{"10.0.0.0/8"}, 5),
	})
	got := site.verdict(5, "block")
	if len(got.Policies) != 2 || got.Policies[0].Name != "External" || got.Policies[0].UsesRule || len(got.Policies[0].SourceCIDRs) != 0 {
		t.Fatalf("default policy view wrong: %+v", got.Policies)
	}
	if got.Policies[1].Name != "Office" || !got.Policies[1].UsesRule || len(got.Policies[1].SourceCIDRs) != 1 || got.Policies[1].SourceCIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("scoped policy view wrong: %+v", got.Policies)
	}
	data, e := json.Marshal(got)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(data), `"source_cidrs":[]`) || !strings.Contains(string(data), `"effective_policies"`) {
		t.Fatalf("verdict JSON omits policy scope shape: %s", data)
	}
}

func TestRuleEffectMessageNamesPoliciesAndRemedies(t *testing.T) {
	t.Parallel()
	site := effectTestSite([]ruleEffectAssignment{
		effectTestAssignment(1, "Baseline protection (Observe)", "observe", nil),
	})
	got := site.verdict(5, "block")
	message := ruleEffectMessage(got)
	if !strings.Contains(message, "Baseline protection (Observe)") || strings.Contains(message, "(Observe) (Observe)") || !strings.Contains(message, "Add the rule to the policy") || !strings.Contains(message, "emergency rule") {
		t.Fatalf("activation message does not name the policy and remedies: %q", message)
	}
}
