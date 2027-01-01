package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// loadPolicySavePrior locks the policy row, checks the caller's revision,
// inherits community defaults that older clients omit, and loads the stored
// frozen rule snapshots.
func (a *App) loadPolicySavePrior(ctx context.Context, tx pgx.Tx, id int64, input *policyInput) (policySavePrior, error) {
	prior := policySavePrior{id: id, frozen: map[int64]policyRule{}}
	if id == 0 {
		return prior, nil
	}
	var version int64
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&version, &raw); errors.Is(e, pgx.ErrNoRows) {
		return prior, refusedAt(404, "policy not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list policies to find a current policy id"})
	} else if e != nil {
		return prior, e
	}
	if version != input.Revision {
		return prior, refusedAt(409, "policy changed; reload before saving", refusalProblem{Code: codeConflict, Field: "revision", Received: input.Revision, Hint: fmt.Sprintf("the policy is at revision %d; reload it and retry with that revision", version)})
	}
	var stored policySpec
	if e := json.Unmarshal(raw, &stored); e != nil {
		return prior, e
	}
	prior.spec, prior.raw, prior.hasPrior = stored, raw, true
	inheritSaveWebsocket(&input.Spec, &stored)
	inheritSaveCommunityDefaults(&input.Spec, &stored)
	// The stored side always resolves from the policy's own snapshots; the
	// incoming side may drop entries from its map through refresh input, so
	// the two maps stay separate.
	prior.priorFrozen = storedPolicyRuleSnapshots(stored)
	if !input.RefreshRules {
		prior.frozen = storedPolicyRuleSnapshots(stored)
	}
	return prior, nil
}

// storePolicyRow inserts or updates the stored policy spec and returns the
// policy id and stored revision this write produced.
func storePolicyRow(ctx context.Context, tx pgx.Tx, id, expectedRevision int64, raw []byte) (int64, int64, error) {
	var revision int64
	if id == 0 {
		// No policy-count cap: scale is bounded by hardware, not by the
		// number of policies (#236 — shared engines mean each policy no
		// longer mints its own Coraza engine).
		if e := tx.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id,revision", raw).Scan(&id, &revision); e != nil {
			return 0, 0, e
		}
		return id, revision, nil
	}
	var version int64
	if e := tx.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&version); errors.Is(e, pgx.ErrNoRows) {
		return 0, 0, refusedAt(404, "policy not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list policies to find a current policy id"})
	} else if e != nil {
		return 0, 0, e
	}
	if version != expectedRevision {
		return 0, 0, refusedAt(409, "policy changed; reload before saving", refusalProblem{Code: codeConflict, Field: "revision", Received: expectedRevision, Hint: fmt.Sprintf("the policy is at revision %d; reload it and retry with that revision", version)})
	}
	if e := tx.QueryRow(ctx, "UPDATE policies SET spec=$2,revision=revision+1 WHERE id=$1 RETURNING revision", id, raw).Scan(&revision); e != nil {
		return 0, 0, e
	}
	return id, revision, nil
}

// replacePolicyAssignments stores the complete intended assignment set and
// re-checks composition.
func replacePolicyAssignments(ctx context.Context, tx pgx.Tx, id int64, assignments []policyAssignment) error {
	if _, e := tx.Exec(ctx, "DELETE FROM policy_assignments WHERE policy_id=$1", id); e != nil {
		return e
	}
	for _, assignment := range assignments {
		var exists bool
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", assignment.SiteID).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			return refused("an assigned application no longer exists", refusalProblem{Code: codeNotFound, Field: "applications", Received: assignment.SiteID, Hint: "read GET /api/sites and assign a current application id"})
		}
		// Stacked scopes: assignments with the same client scope compose at
		// compile time, so a second default or same-scope CIDR policy joins
		// the scope instead of displacing it. Priority orders scopes and the
		// members inside a scope (ties break by policy id); the uniqueness
		// constraint is gone; composition caps apply in checkPolicyAssignments.
		if _, e := tx.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,$3,$4)", id, assignment.SiteID, assignment.SourceCIDRs, assignment.Priority); e != nil {
			return e
		}
	}
	return checkPolicyAssignments(ctx, tx)
}

// recordPolicySave writes the revision-history row, the client-risk notice
// decision when a save restores defaults, addresses-consumer validation and
// the policy.saved audit row.
func recordPolicySave(ctx context.Context, tx pgx.Tx, record policySaveRecord) error {
	id, actor := record.id, record.actor
	if _, e := tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) SELECT id,revision,spec,$2 FROM policies WHERE id=$1", id, actor); e != nil {
		return e
	}
	if record.prior.hasPrior && clientRiskZeroWeights(record.prior.spec) && !clientRiskZeroWeights(record.spec) {
		if e := recordPolicyNoticeDecision(ctx, tx, id, policyNoticeChoice{Notice: policyNoticeClientRiskZeroWeights, Choice: "restore_defaults", Actor: actor}); e != nil {
			return e
		}
	}
	if e := recordCommunitySelectionSave(ctx, tx, record); e != nil {
		return e
	}
	if e := validateAddressConsumers(ctx, tx); e != nil {
		return e
	}
	return audit(ctx, tx, actor, "policy.saved", strconv.FormatInt(id, 10))
}
