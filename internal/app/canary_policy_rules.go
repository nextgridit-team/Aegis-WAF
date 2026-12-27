package app

import (
	"slices"
	"time"
)

// The policy-rules dimension of the canary shadow (#356). Stage 1 compared
// only the managed-signature decision; the policy's own rule groups evaluate
// purely (no shared rate state, no response handoff), so the pending
// revision's rules can be evaluated on the same request facts and the rule
// decision compared with the active one. Differences are recorded as
// would_change samples with the policy_rules dimension.

// canaryShadowRuleLimit bounds the rules a shadow compiles, the same policy
// capacity a binding enforces.
const canaryShadowRuleLimit = 1000

// compileCanaryShadowRules compiles the pending revision's policy rules for
// the shadow comparison. It mirrors the binding compile in policy.go: a
// policy in off mode enforces no rule, community rules follow the policy's
// mode, and a deception action answers the client like a block. A stored
// revision is not tied to one application and rule evaluation never reads
// the rule's scope site, so compileRule's required site is a constant.
func compileCanaryShadowRules(spec policySpec, policyID, revision int64) ([]compiledRule, bool) {
	if spec.Mode == "off" {
		return []compiledRule{}, true
	}
	rules := []compiledRule{}
	seen := map[int64]bool{}
	for _, group := range effectivePolicyGroups(spec) {
		for _, rule := range group.Rules {
			if seen[rule.RuleID] || len(rules) >= canaryShadowRuleLimit {
				continue
			}
			seen[rule.RuleID] = true
			compiled, ok := compileCanaryShadowRule(spec, rule, policyID, revision)
			if !ok {
				return nil, false
			}
			compiled.GroupName = group.Name
			compiled.GroupPrefix = group.PathPrefix
			compiled.GroupMethods = group.Methods
			rules = append(rules, compiled)
		}
	}
	return rules, true
}

// compileCanaryShadowRule compiles one pending rule the way a binding does.
func compileCanaryShadowRule(spec policySpec, rule policyRule, policyID, revision int64) (compiledRule, bool) {
	ruleSpec := rule.Spec
	ruleSpec.Scope.SiteID = 1
	ruleSpec.Action = effectivePolicyRuleAction(spec, rule)
	if deceptionAction(ruleSpec.Action) {
		ruleSpec.Action = "block"
	}
	compiled, e := compileRule(ruleSpec)
	if e != nil {
		return compiled, false
	}
	compiled.ID = rule.RuleID
	compiled.PolicyID = policyID
	compiled.PolicyRevision = revision
	return compiled, true
}

// recordCanaryPolicyRules evaluates the pending revision's rules on the
// request's facts and records a policy_rules sample where the rule decision
// (blocked or not, and the matched rule IDs) differs from the active
// policy's. Stacked scopes are skipped: the active decision is the composed
// union, which a single policy's pending revision does not predict.
func (a *App) recordCanaryPolicyRules(f *requestFlow, facts *requestFacts, now time.Time) {
	shadow := f.s.canaries[f.policyID]
	if shadow == nil || !shadow.RulesReady || f.selected == nil || len(f.selected.Contributors) > 1 || f.selected.ID != shadow.PolicyID {
		return
	}
	pendingResults, pendingBlocked := evaluateRules(shadow.Rules, facts, now)
	currentIDs := canaryRuleIDs(f.results)
	pendingIDs := canaryRuleIDs(pendingResults)
	if pendingBlocked == f.blocked && slices.Equal(currentIDs, pendingIDs) {
		return
	}
	record := canaryRecord{dimension: canaryDimensionPolicyRules, policyID: shadow.PolicyID, method: f.r.Method, path: f.r.URL.Path, currentBlocked: f.blocked, canaryBlocked: pendingBlocked, currentRuleIDs: currentIDs, canaryRuleIDs: pendingIDs}
	if !a.canaryRecorder.record(record) {
		shadow.dropped.Add(1)
	}
}

// canaryRuleIDs names the matched rule IDs of one rule evaluation, sorted
// and unique so two evaluations of the same rules compare equal whatever
// order the groups produced them in.
func canaryRuleIDs(results []RuleResult) []int64 {
	ids := make([]int64, 0, len(results))
	for _, result := range results {
		ids = append(ids, result.RuleID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
