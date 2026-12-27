package app

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// maxPolicyRuleUpdates bounds the inline rule changes one policy save carries,
// matching the targeted refresh cap.
const maxPolicyRuleUpdates = 100

// policySpecGroupRuleIDs lists the library rule ids a policy input selects in
// its rule groups, reading the same explicit or echo-derived ids the policy
// normalization resolves.
func policySpecGroupRuleIDs(spec policySpecInput) map[int64]bool {
	ids := map[int64]bool{}
	for _, group := range spec.Groups {
		listed := group.RuleIDs
		if len(listed) == 0 {
			listed = viewRuleIDs(group.Rules)
		}
		for _, id := range listed {
			ids[id] = true
		}
	}
	return ids
}

// validatePolicyRuleUpdates checks the inline rule changes a policy save
// carries before any rule row is touched: a bounded list of positive,
// distinct rule ids whose specifications compile, each named by the save's
// refresh selection and selected by the policy's own rule groups (#555).
func validatePolicyRuleUpdates(input policyInput) error {
	if len(input.RuleUpdates) == 0 {
		return nil
	}
	if len(input.RuleUpdates) > maxPolicyRuleUpdates {
		return invalid("at most " + strconv.Itoa(maxPolicyRuleUpdates) + " rule updates per policy save")
	}
	selected := policySpecGroupRuleIDs(input.Spec)
	seen := map[int64]bool{}
	for _, update := range input.RuleUpdates {
		if update.RuleID < 1 {
			return invalid("rule_updates requires a positive rule_id")
		}
		label := strconv.FormatInt(update.RuleID, 10)
		if seen[update.RuleID] {
			return invalid("rule_updates names rule " + label + " more than once")
		}
		seen[update.RuleID] = true
		if _, e := compileRule(update.Spec); e != nil {
			return invalid("rule_updates for rule " + label + " is invalid: " + e.Error())
		}
		if !input.RefreshRules && !slices.Contains(input.RefreshRuleIDs, update.RuleID) {
			return invalid("rule_updates for rule " + label + " needs refresh_rule_ids naming it or refresh_rules:true")
		}
		if !selected[update.RuleID] {
			return invalid("rule_updates names rule " + label + ", which this policy does not select in a rule group")
		}
	}
	return nil
}

// applyPolicyRuleUpdates stores the inline rule changes of one policy save
// inside the save's transaction, before the policy resolves its rule snapshots
// from the library, so the refresh adopts the new definition (#555). Each
// change passes the same ownership, tighten-only, evidence, history and audit
// checks as PUT /api/rules/{id}, and a rule outside the caller's application
// scope is refused.
func (a *App) applyPolicyRuleUpdates(ctx context.Context, tx pgx.Tx, input policyInput, i identity) error {
	if len(input.RuleUpdates) == 0 {
		return nil
	}
	if e := validatePolicyRuleUpdates(input); e != nil {
		return e
	}
	for _, update := range input.RuleUpdates {
		label := strconv.FormatInt(update.RuleID, 10)
		if e := a.checkRuleUpdateScope(ctx, tx, update, i); e != nil {
			return e
		}
		if e := validateRuleEvidence(ctx, tx, update.Spec); e != nil {
			return e
		}
		if _, e := a.updateRuleTx(ctx, tx, update.RuleID, update.Spec, i); e != nil {
			return e
		}
		if e := audit(ctx, tx, i.Username, "rule.updated", label); e != nil {
			return e
		}
	}
	return nil
}

// checkRuleUpdateScope refuses an inline rule change naming a rule whose
// stored application sits outside the caller's application scope, so a policy
// save cannot reach a rule the caller could not edit directly.
func (a *App) checkRuleUpdateScope(ctx context.Context, tx pgx.Tx, update policyRuleUpdate, i identity) error {
	if i.ApplicationScope == nil {
		return nil
	}
	var site int64
	e := tx.QueryRow(ctx, "SELECT site_id FROM rules WHERE id=$1", update.RuleID).Scan(&site)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{404, "rule not found"}
	}
	if e != nil {
		return e
	}
	if !scopeCovers(i.ApplicationScope, []int64{site, update.Spec.Scope.SiteID}) {
		return apiError{403, "rule " + strconv.FormatInt(update.RuleID, 10) + " is outside the caller's application scope"}
	}
	return nil
}
