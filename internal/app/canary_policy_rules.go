package app

import (
	"slices"
	"strings"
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

// canaryShadowCompile carries the inputs a shadow compiles the pending
// revision's rules with, the same per-application inputs a binding compile
// uses: the application's own technology labels decide technology-scoped
// community guards, and the pending revision's deception settings decide
// whether a deception action can execute.
type canaryShadowCompile struct {
	Spec       policySpec
	PolicyID   int64
	Revision   int64
	SiteLabels []string
	Deception  *compiledDeceptionActions
}

// canaryShadowRuleSet compiles the pending revision's rules for one
// application's technology labels. A stored revision is not tied to one
// application and rule evaluation never reads the rule's scope site, so the
// site argument compileRule requires is a constant.
func canaryShadowRuleSet(spec policySpec, policyID, revision int64, siteLabels []string, pool *ruleCompilePool) ([]compiledRule, bool) {
	deception, ok := canaryShadowDeception(spec)
	if !ok {
		return nil, false
	}
	return compileCanaryShadowRules(canaryShadowCompile{Spec: spec, PolicyID: policyID, Revision: revision, SiteLabels: siteLabels, Deception: deception}, pool)
}

// compileCanaryShadowRules compiles the pending revision's policy rules the
// way a binding compiles them: a policy in off mode enforces no rule,
// community rules follow the policy's mode and the application's technology
// labels, and a deception action whose settings cannot execute it degrades to
// a plain block. Distinct snapshots share the snapshot's compile pool with
// the active bindings and other canaries.
func compileCanaryShadowRules(c canaryShadowCompile, pool *ruleCompilePool) ([]compiledRule, bool) {
	if c.Spec.Mode == "off" {
		return []compiledRule{}, true
	}
	rules := []compiledRule{}
	seen := map[int64]bool{}
	for _, group := range effectivePolicyGroups(c.Spec) {
		for _, rule := range group.Rules {
			if seen[rule.RuleID] || len(rules) >= canaryShadowRuleLimit {
				continue
			}
			seen[rule.RuleID] = true
			compiled, ok := compileCanaryShadowRule(c, rule, pool)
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
func compileCanaryShadowRule(c canaryShadowCompile, rule policyRule, pool *ruleCompilePool) (compiledRule, bool) {
	action := effectivePolicyRuleActionForSite(c.Spec, rule, c.SiteLabels)
	if deceptionAction(action) && !deceptionReady(c.Deception, action) {
		action = "block"
	}
	body, e := pool.intern(rule.Spec, action)
	if e != nil {
		return compiledRule{}, false
	}
	return compiledRule{compiledRuleBody: body, ID: rule.RuleID, SiteID: 1, Action: action, PolicyID: c.PolicyID, PolicyRevision: c.Revision}, true
}

// canaryShadowDeception resolves the pending revision's deception settings the
// way a binding compile does, so a deception action the settings can execute
// keeps its action and one they cannot degrades to a plain block.
func canaryShadowDeception(spec policySpec) (*compiledDeceptionActions, bool) {
	settings := normalizeDeceptionActions(spec.DeceptionActions)
	if settings == nil {
		return nil, true
	}
	target, e := divertTargetFor(settings.DivertUpstream)
	if e != nil {
		return nil, false
	}
	return &compiledDeceptionActions{Settings: *settings, DivertTarget: target}, true
}

// canaryShadowSiteRules compiles the pending revision's rules for every
// application that carries its own technology labels: a binding compiles
// technology-scoped community guards with the application's labels
// (effectiveTechnologyLabels), so the shadow judges them with the same labels
// or records differences on unchanged rules. Applications without own labels,
// and any the snapshot does not serve, keep the base rules compiled with the
// policy's own selection.
func canaryShadowSiteRules(next *snapshot, spec policySpec, policyID, revision int64) (map[int64][]compiledRule, bool) {
	deception, ok := canaryShadowDeception(spec)
	if !ok {
		return nil, false
	}
	pool := next.compilePool()
	byLabels := map[string][]compiledRule{}
	bySite := map[int64][]compiledRule{}
	for _, route := range next.routes {
		site := route.site
		if len(site.Technologies) == 0 {
			continue
		}
		key := strings.Join(site.Technologies, "\x00")
		compiled, shared := byLabels[key]
		if !shared {
			var compiledOK bool
			compiled, compiledOK = compileCanaryShadowRules(canaryShadowCompile{Spec: spec, PolicyID: policyID, Revision: revision, SiteLabels: site.Technologies, Deception: deception}, pool)
			if !compiledOK {
				return nil, false
			}
			byLabels[key] = compiled
		}
		bySite[site.ID] = compiled
	}
	return bySite, true
}

// canaryShadowRulesForSite picks the pending rule set compiled for the
// application serving the request, falling back to the base set.
func canaryShadowRulesForSite(shadow *canaryShadow, site int64) []compiledRule {
	if rules, ok := shadow.SiteRules[site]; ok {
		return rules
	}
	return shadow.Rules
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
	pendingResults, pendingBlocked := evaluateRules(canaryShadowRulesForSite(shadow, f.rt.site.ID), facts, now)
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
