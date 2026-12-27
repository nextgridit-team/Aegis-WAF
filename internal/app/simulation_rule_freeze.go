package app

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// simulationRuleLibraryTouched reports whether a candidate route can change
// rule-library rows or the policies that keep frozen copies of them.
func simulationRuleLibraryTouched(pattern string) bool {
	_, path, ok := strings.Cut(pattern, " ")
	if !ok {
		return false
	}
	return strings.HasPrefix(path, "/api/rules") || strings.HasPrefix(path, "/api/policies")
}

// frozenRuleWarnings names the policies whose stored snapshot still holds an
// earlier definition of a rule the candidate changed (#555). A policy stores
// frozen rule snapshots, so a rule edit alone changes nothing that policy
// enforces until the policy is saved with refresh_rule_ids or refresh_rules;
// the warning points at that save and at carrying the rule change inline as
// rule_updates so one candidate and one receipt cover both.
func (a *App) frozenRuleWarnings(ctx context.Context, tx pgx.Tx, before simulationConfigState) ([]string, error) {
	changed, e := simulationChangedRuleSpecs(ctx, tx, before.Rules)
	if e != nil || len(changed) == 0 {
		return nil, e
	}
	assigned, e := simulationAssignedPolicySpecs(ctx, tx)
	if e != nil {
		return nil, e
	}
	stale := map[int64]map[int64]bool{}
	for policyID, spec := range assigned {
		collectStaleFrozenRules(policyID, spec, changed, stale)
	}
	return frozenRuleWarningLines(stale), nil
}

// simulationAssignedPolicySpecs loads the stored specs of the policies that
// have at least one application assignment.
func simulationAssignedPolicySpecs(ctx context.Context, tx pgx.Tx) (map[int64]policySpec, error) {
	state := simulationConfigState{Policies: map[int64]json.RawMessage{}}
	if e := loadSimulationPolicies(ctx, tx, &state); e != nil {
		return nil, e
	}
	assigned := map[int64]bool{}
	for _, assignment := range state.Assignments {
		assigned[assignment.PolicyID] = true
	}
	out := map[int64]policySpec{}
	for _, policyID := range sortedPolicyKeys(state.Policies) {
		if !assigned[policyID] {
			continue
		}
		var spec policySpec
		if e := json.Unmarshal(state.Policies[policyID], &spec); e != nil {
			continue
		}
		out[policyID] = spec
	}
	return out, nil
}

// collectStaleFrozenRules records, per changed rule, the policies whose
// stored groups still carry an earlier snapshot of it.
func collectStaleFrozenRules(policyID int64, spec policySpec, changed map[int64]RuleSpec, stale map[int64]map[int64]bool) {
	for _, group := range effectivePolicyGroups(spec) {
		for _, rule := range group.Rules {
			updated, ok := changed[rule.RuleID]
			if !ok || reflect.DeepEqual(rule.Spec, updated) {
				continue
			}
			if stale[rule.RuleID] == nil {
				stale[rule.RuleID] = map[int64]bool{}
			}
			stale[rule.RuleID][policyID] = true
		}
	}
}

// simulationChangedRuleSpecs lists the stored rules whose specification
// differs from the pre-candidate state, with the evidence ids cleared as a
// policy snapshot clears them.
func simulationChangedRuleSpecs(ctx context.Context, tx pgx.Tx, before []simulationRuleRow) (map[int64]RuleSpec, error) {
	now := simulationConfigState{Rules: []simulationRuleRow{}}
	if e := loadSimulationRuleRows(ctx, tx, &now); e != nil {
		return nil, e
	}
	prior := make(map[int64]string, len(before))
	for _, row := range before {
		prior[row.ID] = string(row.Spec)
	}
	changed := map[int64]RuleSpec{}
	for _, row := range now.Rules {
		old, ok := prior[row.ID]
		if !ok || old == string(row.Spec) {
			continue
		}
		var spec RuleSpec
		if e := json.Unmarshal(row.Spec, &spec); e != nil {
			continue
		}
		spec.EvidenceIDs = nil
		changed[row.ID] = spec
	}
	return changed, nil
}

// sortedPolicyKeys returns the policy ids of a stored policy map in order.
func sortedPolicyKeys(policies map[int64]json.RawMessage) []int64 {
	ids := make([]int64, 0, len(policies))
	for id := range policies {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// frozenRuleWarningLines renders one warning per changed rule naming the
// policies that still store its earlier snapshot.
func frozenRuleWarningLines(stale map[int64]map[int64]bool) []string {
	if len(stale) == 0 {
		return nil
	}
	ruleIDs := make([]int64, 0, len(stale))
	for id := range stale {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Slice(ruleIDs, func(i, j int) bool { return ruleIDs[i] < ruleIDs[j] })
	warnings := make([]string, 0, len(ruleIDs))
	for _, ruleID := range ruleIDs {
		warnings = append(warnings, frozenRuleWarningLine(ruleID, sortedPolicyIDs(stale[ruleID])))
	}
	return warnings
}

// sortedPolicyIDs lists the members of a policy set in order.
func sortedPolicyIDs(policies map[int64]bool) []int64 {
	ids := make([]int64, 0, len(policies))
	for id := range policies {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// frozenRuleWarningLine names one changed rule and the assigned policies that
// still enforce an earlier snapshot of it.
func frozenRuleWarningLine(ruleID int64, policyIDs []int64) string {
	number := strconv.FormatInt(ruleID, 10)
	if len(policyIDs) == 1 {
		policy := strconv.FormatInt(policyIDs[0], 10)
		return "Rule " + number + " changed, but policy " + policy + " still stores an earlier snapshot of it, so this candidate alone does not change what policy " + policy + " enforces. Save policy " + policy + " with refresh_rule_ids [" + number + "] or refresh_rules:true to adopt the current definition, or send the rule change inline as rule_updates in that policy save to edit the rule and refresh its snapshot in one candidate and one receipt."
	}
	labels := make([]string, 0, len(policyIDs))
	for _, id := range policyIDs {
		labels = append(labels, strconv.FormatInt(id, 10))
	}
	return "Rule " + number + " changed, but policies " + strings.Join(labels, ", ") + " still store an earlier snapshot of it, so this candidate alone does not change what they enforce. Save each with refresh_rule_ids [" + number + "] or refresh_rules:true to adopt the current definition, or send the rule change inline as rule_updates in that policy save to edit the rule and refresh its snapshot in one candidate and one receipt."
}
