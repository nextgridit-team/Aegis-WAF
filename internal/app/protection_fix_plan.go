package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// protectionFixPlan describes what the Start blocking fix would do for an
// application's watching client scopes before the operator confirms it.
type protectionFixPlan struct {
	Action string                   `json:"action"`
	Scopes []protectionFixScopePlan `json:"scopes"`
}

// protectionFixScopePlan is one watching client scope's planned outcome:
// switching the application's sole policy to Block, moving to an existing
// matching blocking policy, or creating a blocking copy named after the
// application.
type protectionFixScopePlan struct {
	Addresses         []string `json:"addresses"`
	PolicyID          int64    `json:"policy_id,omitempty"`
	PolicyName        string   `json:"policy_name,omitempty"`
	Outcome           string   `json:"outcome,omitempty"`
	TargetID          int64    `json:"target_id,omitempty"`
	TargetName        string   `json:"target_name,omitempty"`
	OtherApplications []string `json:"other_applications,omitempty"`
	Reason            string   `json:"reason,omitempty"`
}

// protectionFixPlanHandler answers the read-only plan the Start blocking
// confirmation dialog shows before the click. It reads the same protection
// state and applied scope selection the POST applies.
func (a *App) protectionFixPlanHandler(w http.ResponseWriter, r *http.Request, _ identity) error {
	siteID, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return e
	}
	defer rollbackTx(ctx, tx, "protection fix plan")
	site, e := statusSiteByID(ctx, tx, siteID)
	if e != nil {
		return e
	}
	status, inputs, e := evaluateSiteProtectionTx(ctx, tx, site)
	if e != nil {
		return e
	}
	scopes, e := planBlockScopes(ctx, tx, site, inputs[site.id], status)
	if e != nil {
		return e
	}
	respond(w, 200, protectionFixPlan{Action: "block", Scopes: scopes})
	return nil
}

func planBlockScopes(ctx context.Context, tx pgx.Tx, site statusSite, inputs []protectionScopeInput, status protectionStatus) ([]protectionFixScopePlan, error) {
	watching := selectFixScopes(status.Scopes, nil, protectionStateWatching)
	plans := make([]protectionFixScopePlan, 0, len(watching))
	for _, scope := range watching {
		plan, e := planBlockScope(ctx, tx, site, inputs, scope)
		if e != nil {
			return nil, e
		}
		plans = append(plans, plan)
	}
	return plans, nil
}

func planBlockScope(ctx context.Context, tx pgx.Tx, site statusSite, inputs []protectionScopeInput, scope protectionScopeStatus) (protectionFixScopePlan, error) {
	plan := protectionFixScopePlan{Addresses: scope.Addresses}
	input, e := watchingScopeMemberInput(inputs, scope.Addresses)
	if e != nil {
		plan.Reason = scopeRefusalReason(e)
		return plan, nil
	}
	member := input.members[0].member
	plan.PolicyID, plan.PolicyName = member.ID, member.Name
	shares, e := policyShareNames(ctx, tx, member.ID, site.id)
	if e != nil {
		return plan, e
	}
	if len(shares) == 0 {
		plan.Outcome, plan.TargetID, plan.TargetName = "switch", member.ID, member.Name
		return plan, nil
	}
	plan.OtherApplications = shares
	spec, e := loadPolicySpecTx(ctx, tx, member.ID)
	if e != nil {
		return plan, e
	}
	target, e := findBlockingMatch(ctx, tx, site, blockingSpec(spec), member.ID)
	if e != nil {
		return plan, e
	}
	if target.id != 0 {
		plan.Outcome, plan.TargetID, plan.TargetName = "move", target.id, target.name
		return plan, nil
	}
	plan.Outcome = "create"
	plan.TargetName = blockingCopyName(member.Name, site.name, scope.Addresses)
	return plan, nil
}

// scopeRefusalReason renders the refusal a scope's plan carries so the dialog
// can say why POST would refuse it.
func scopeRefusalReason(e error) string {
	var api apiError
	if errors.As(e, &api) {
		return api.message
	}
	return e.Error()
}
