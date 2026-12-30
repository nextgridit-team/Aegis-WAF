package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// maxDistinctAssignedRules bounds the distinct rule snapshots assigned across
// every policy and application. It is checked when a policy is saved and
// when the configuration loads; each policy still holds at most 100 rules.
// Applications sharing a policy share its compiled rules, so the ceiling
// counts distinct rules once, not one instance per application.
const maxDistinctAssignedRules = 10000

func policyRuleCount(s policySpec) int {
	count := 0
	grouped := map[int64]bool{}
	for _, g := range s.Groups {
		count += len(g.Rules)
		for _, r := range g.Rules {
			if r.Feed != nil {
				grouped[r.RuleID] = true
			}
		}
	}
	if s.Community != nil {
		for _, r := range s.Community.Rules {
			if !grouped[r.RuleID] {
				count++
			}
		}
	}
	return count
}

// policyIdentityProblems lists the name and description bounds that fail in
// one save, so one refusal reports both (#873).
func policyIdentityProblems(s policySpec) []refusalProblem {
	problems := []refusalProblem{}
	if strings.TrimSpace(s.Name) == "" {
		problems = append(problems, refusalProblem{Code: codeMissingField, Field: "spec.name", Hint: "give the policy a name of 1–120 bytes"})
	} else if len(s.Name) > 120 {
		problems = append(problems, refusalProblem{Code: codeTooLarge, Field: "spec.name", Received: len(s.Name), Limit: maxLimit(120, "bytes"), Hint: "shorten the policy name to at most 120 bytes"})
	}
	if len(s.Description) > 2000 {
		problems = append(problems, refusalProblem{Code: codeTooLarge, Field: "spec.description", Received: len(s.Description), Limit: maxLimit(2000, "bytes"), Hint: "shorten the description to at most 2000 bytes"})
	}
	return problems
}

// policyGroupBudgetProblems lists the group and rule count caps one policy
// save breaks, so one refusal reports both (#873).
func policyGroupBudgetProblems(s policySpec) []refusalProblem {
	problems := []refusalProblem{}
	if len(s.Groups) > 10 {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: "spec.groups", Received: len(s.Groups), Limit: maxLimit(10, "groups"), Hint: "keep at most 10 groups per policy"})
	}
	if count := policyRuleCount(s); count > 100 {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: "spec.groups", Received: count, Limit: maxLimit(100, "rules"), Hint: "keep at most 100 rules per policy"})
	}
	return problems
}

// viewRuleIDs derives the write-native rule id list from the read view's
// expanded `rules` entries. Everything else in an entry (frozen spec, feed
// provenance) is read-only echo: the write path re-resolves every id.
func viewRuleIDs(rules []policyRule) []int64 {
	ids := make([]int64, 0, len(rules))
	for _, rule := range rules {
		ids = append(ids, rule.RuleID)
	}
	return ids
}

func normalizeAssignments(assignments []policyAssignment) ([]policyAssignment, error) {
	if len(assignments) > 100 {
		return nil, refused("at most 100 application assignments per policy", refusalProblem{Code: codeTooMany, Field: "applications", Received: len(assignments), Limit: maxLimit(100, "assignments"), Hint: "assign the policy to at most 100 applications"})
	}
	seen := map[int64]bool{}
	for n := range assignments {
		assignment := &assignments[n]
		if assignment.SiteID < 1 || seen[assignment.SiteID] {
			return nil, refused("select each application once per policy", refusalProblem{Code: codeDuplicate, Field: fmt.Sprintf("applications[%d].site_id", n), Received: assignment.SiteID, Hint: "name each application once per policy assignment list"})
		}
		seen[assignment.SiteID] = true
		settings := defaultProtection()
		settings.FloodExemptCIDRs = assignment.SourceCIDRs
		p, e := compileProtection(settings)
		if e != nil {
			return nil, e
		}
		assignment.SourceCIDRs = p.FloodExemptCIDRs
		if len(assignment.SourceCIDRs) == 0 {
			assignment.Priority = 10000
		} else if assignment.Priority < 0 || assignment.Priority >= 10000 {
			return nil, refused("CIDR assignment priority must be 0–9999; smaller values match first", refusalProblem{Code: codeOutOfRange, Field: fmt.Sprintf("applications[%d].priority", n), Received: assignment.Priority, Limit: rangeLimit(0, 9999), Hint: "use a priority 0–9999; smaller values match first"})
		}
	}
	return assignments, nil
}

// Count the distinct rule snapshots assigned across the workspace — the
// resource one compiled body per snapshot actually holds — rather than one
// instance per application. An optional replacement lets bootstrap upgrades
// check their change before saving.
func checkAssignedRuleCapacity(ctx context.Context, tx pgx.Tx, replacementID int64, replacement *policySpec) error {
	capacity := newAssignedRuleCapacity(maxDistinctAssignedRules)
	assigned, e := tx.Query(ctx, "SELECT p.id,p.spec,count(*) FROM policy_assignments b JOIN policies p ON p.id=b.policy_id GROUP BY p.id")
	if e != nil {
		return e
	}
	for assigned.Next() {
		var id, instances int64
		var raw []byte
		if e = assigned.Scan(&id, &raw, &instances); e != nil {
			assigned.Close()
			return e
		}
		var spec policySpec
		if replacement != nil && id == replacementID {
			spec = *replacement
		} else if e = json.Unmarshal(raw, &spec); e != nil {
			assigned.Close()
			return e
		}
		for _, group := range effectivePolicyGroups(spec) {
			for _, rule := range group.Rules {
				if e := capacity.add(rule.Spec); errors.Is(e, errAssignedRuleCapacity) {
					assigned.Close()
					return capacityRefusal()
				} else if e != nil {
					assigned.Close()
					return e
				}
			}
		}
	}
	e = assigned.Err()
	assigned.Close()
	if e != nil {
		return e
	}
	return nil
}

// capacityRefusal is the policy-save refusal naming the distinct-rule ceiling.
func capacityRefusal() error {
	return refusedAt(409, fmt.Sprintf("policy capacity exceeded: at most %d distinct assigned rules", maxDistinctAssignedRules), refusalProblem{Code: codeTooMany, Field: "applications", Limit: maxLimit(maxDistinctAssignedRules, "distinct assigned rules"), Hint: fmt.Sprintf("reduce assigned rules or scope so the workspace holds at most %d distinct assigned rules", maxDistinctAssignedRules)})
}
func checkPolicyAssignments(ctx context.Context, tx pgx.Tx) error {
	if e := checkAssignedRuleCapacity(ctx, tx, 0, nil); e != nil {
		return e
	}
	scopes, e := loadPolicyScopes(ctx, tx, 0, nil)
	if e != nil {
		return e
	}
	for site, siteScopes := range scopes {
		if e := checkPolicyComposition(site, siteScopes); e != nil {
			return e
		}
	}
	// No engine-count budget remains (issue #236): managed engines compile on
	// first use inside the replica's memory budget with LRU eviction, so the
	// number of distinct engine keys a policy set produces no longer fails a
	// save. The capacity endpoint reports the estimated memory and eviction
	// activity as guidance.
	return nil
}

// checkPolicyComposition enforces the per-application policy-composition
// rules: at most 10 policies per application, at most policyCompositionLimit
// per client scope, every application with scoped policies keeps a default
// policy, and stacked policies must compose into one valid protection.
func checkPolicyComposition(site int64, siteScopes []policyScope) error {
	assignments, defaults, scoped := 0, 0, 0
	for n := range siteScopes {
		scope := &siteScopes[n]
		assignments += len(scope.Members)
		if len(scope.CIDRs) == 0 {
			defaults++
		} else {
			scoped++
		}
		if len(scope.Members) > policyCompositionLimit {
			lead := scope.Members[0]
			return refusedAt(409, fmt.Sprintf("application %d already stacks %d policies in this client scope (led by %q); at most %d policies may compose per scope", site, len(scope.Members), lead.Name, policyCompositionLimit), refusalProblem{Code: codeTooMany, Field: "applications", Received: len(scope.Members), Limit: maxLimit(policyCompositionLimit, "policies"), Hint: "unassign a policy from this application's client scope before adding another"})
		}
		if len(scope.Members) > 1 {
			composed, e := composePolicySpecs(scope.Members)
			if e != nil {
				return refusedAt(409, "stacked policies do not compose: "+e.Error(), refusalProblem{Code: codeConflict, Field: "applications", Hint: "change the stacked policies so their options compose: " + e.Error()})
			}
			if _, e = policyProtection(nil, composed, 0); e != nil {
				return refusedAt(409, "stacked policies do not compose: "+e.Error(), refusalProblem{Code: codeConflict, Field: "applications", Hint: "change the stacked policies so their options compose: " + e.Error()})
			}
		}
	}
	if assignments > 10 {
		return refusedAt(409, "at most 10 policies per application", refusalProblem{Code: codeTooMany, Field: "applications", Received: assignments, Limit: maxLimit(10, "policies"), Hint: "assign at most 10 policies to one application"})
	}
	if scoped > 0 && defaults == 0 {
		return refusedAt(409, "each application with scoped policies needs one default policy", refusalProblem{Code: codeMissingField, Field: "applications", Hint: "keep one default (unscoped) policy assignment on this application"})
	}
	return nil
}

// rejectUnknownPolicyKeys runs every raw-body key check a policy edit accepts,
// in one place so a policy save and a canary submit reject the same unknown
// keys.
func rejectUnknownPolicyKeys(body []byte) error {
	for _, reject := range []func([]byte) error{rejectUnknownScopedExclusionKeys, rejectPolicyRichTextFieldKeys, rejectUnknownEndpointRateKeys, rejectUnknownDeceptionKeys} {
		if e := reject(body); e != nil {
			return e
		}
	}
	return nil
}

// applyNewPolicyWebsocketDefaults starts a newly created policy in Observe
// with WebSocket control on; existing policies keep today's behavior (#900).
func applyNewPolicyWebsocketDefaults(spec *policySpecInput) {
	if spec.Websocket == nil {
		spec.Websocket = defaultWebsocketSettings()
	}
}

// inheritSaveWebsocket keeps an update that omits the WebSocket block from
// clearing a stored one; send an explicit mode (for example "off") to change
// or disable it. Existing policies without a block stay without one.
func inheritSaveWebsocket(input *policySpecInput, prior *policySpec) {
	if input.Websocket != nil || prior.Websocket == nil {
		return
	}
	v := *prior.Websocket
	if prior.Websocket.AllowedOrigins != nil {
		v.AllowedOrigins = append([]string{}, prior.Websocket.AllowedOrigins...)
	}
	input.Websocket = &v
}

// narrowRefreshRules removes the targeted rule refreshes from the frozen
// snapshot map after checking the request bounds.
func narrowRefreshRules(ids []int64, frozen map[int64]policyRule) error {
	if len(ids) > 100 {
		return refused("at most 100 targeted rule refreshes", refusalProblem{Code: codeTooMany, Field: "refresh_rule_ids", Received: len(ids), Limit: maxLimit(100, "rule ids"), Hint: "refresh at most 100 rules per save"})
	}
	for n, ruleID := range ids {
		if ruleID < 1 {
			return refused("invalid targeted rule ID", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("refresh_rule_ids[%d]", n), Received: ruleID, Limit: rangeLimit(1, 1<<62), Hint: "use positive rule ids"})
		}
		delete(frozen, ruleID)
	}
	return nil
}

// normalizeSavePolicy normalizes the incoming spec and runs the tighten-only
// classifier against the canonical stored spec inside the save's transaction.
func (a *App) normalizeSavePolicy(ctx context.Context, tx pgx.Tx, input *policyInput, prior policySavePrior, i identity) (policySpec, error) {
	spec, e := a.normalizePolicy(ctx, tx, input.Spec, prior.frozen)
	if e != nil {
		return policySpec{}, e
	}
	if e := requireFutureExclusions(prior.spec.ManagedSignatures.ScopedExclusions, spec.ManagedSignatures.ScopedExclusions); e != nil {
		return policySpec{}, e
	}
	if !i.TightenOnly || !prior.hasPrior {
		return spec, nil
	}
	// #224: a tighten-only key's policy save must not loosen protection — the
	// delta classifier runs inside this transaction, against the spec and
	// assignments the key actually sees. The stored spec is re-resolved
	// through the same normalization the incoming spec passes, from the
	// policy's own stored rule snapshots, so the comparison sees the policy's
	// settings, not the shape either spec was stored in.
	priorCanon, e := a.canonicalPolicySpec(ctx, tx, prior.raw, prior.priorFrozen)
	if e != nil {
		return policySpec{}, e
	}
	check := tightenPolicyCheck{policyID: prior.id, actor: i.Username, caps: i.AgentCaps, prior: priorCanon, next: spec, assignments: input.Applications}
	if e := a.tightenPolicySave(ctx, tx, check); e != nil {
		return policySpec{}, e
	}
	return spec, nil
}
