package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// The client-risk notice (#564): a policy saved by the earlier five-field
// policy editor stored trap_path and canary_trip at zero instead of the API
// defaults 8 and 100. The dashboard offers to restore the defaults (a normal
// policy save) or keep them off; the choice is remembered per policy here.
// Nothing reads this table while serving traffic and no upgrade or load path
// ever changes a stored policy.
const policyNoticeClientRiskZeroWeights = "client_risk_zero_weights"

// policyZeroWeightsNoticeExpr is the SQL boolean for the client-risk
// zero-weights notice: true while a policy stores both deception weights at
// zero and no operator choice has been recorded.
func policyZeroWeightsNoticeExpr() string {
	return "coalesce(jsonb_typeof(p.spec->'client_risk'->'weights')='object' AND coalesce(p.spec #>> '{client_risk,weights,trap_path}','0')='0' AND coalesce(p.spec #>> '{client_risk,weights,canary_trip}','0')='0' AND NOT EXISTS(SELECT 1 FROM policy_notice_decisions d WHERE d.policy_id=p.id AND d.notice='" + policyNoticeClientRiskZeroWeights + "'),false)"
}

// policyListColumns is the shared policy list projection for administrator
// and agent reads.
func policyListColumns() string {
	return "p.id,p.revision,p.spec," + policyZeroWeightsNoticeExpr() + " AS client_risk_zero_weights_notice," + communitySelectionNoticeExpr() + " AS community_selection_notice"
}

// clientRiskZeroWeights reports whether a stored spec carries both deception
// client-risk weights at zero.
func clientRiskZeroWeights(spec policySpec) bool {
	if spec.ClientRisk == nil || spec.ClientRisk.Weights == nil {
		return false
	}
	return spec.ClientRisk.Weights.TrapPath == 0 && spec.ClientRisk.Weights.CanaryTrip == 0
}

// policyNoticeChoice names one notice decision and who made it.
type policyNoticeChoice struct {
	Notice string
	Choice string
	Actor  string
}

// recordPolicyNoticeDecision stores the operator's choice for one policy
// notice, replacing an earlier choice for the same notice.
func recordPolicyNoticeDecision(ctx context.Context, tx pgx.Tx, policyID int64, d policyNoticeChoice) error {
	_, e := tx.Exec(ctx, "INSERT INTO policy_notice_decisions(policy_id,notice,choice,decided_by) VALUES($1,$2,$3,$4) ON CONFLICT(policy_id,notice) DO UPDATE SET choice=EXCLUDED.choice,decided_at=now(),decided_by=EXCLUDED.decided_by", policyID, d.Notice, d.Choice, d.Actor)
	return e
}

// keepClientRiskZeroWeightsOff remembers that the operator chose to keep the
// zero trap-path and canary-trip weights. It changes neither the stored policy
// nor its revision; only a normal policy save changes the values.
func (a *App) keepClientRiskZeroWeightsOff(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var body struct {
		Revision int64 `json:"revision"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var revision int64
		var raw []byte
		if e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&revision, &raw); errors.Is(e, pgx.ErrNoRows) {
			return apiError{404, "policy not found"}
		} else if e != nil {
			return e
		}
		if revision != body.Revision {
			return apiError{409, "policy changed; reload before saving"}
		}
		var spec policySpec
		if e := json.Unmarshal(raw, &spec); e != nil {
			return e
		}
		if !clientRiskZeroWeights(spec) {
			return apiError{409, "trap-path and canary-trip weights are not both zero on this policy"}
		}
		if e := recordPolicyNoticeDecision(ctx, tx, id, policyNoticeChoice{Notice: policyNoticeClientRiskZeroWeights, Choice: "keep_off", Actor: i.Username}); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "policy.client_risk_zero_kept", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"kept_off": true})
	return nil
}
