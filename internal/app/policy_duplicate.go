package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"
)

type policyDuplicateInput struct {
	Revision int64 `json:"revision"`
}

type policyCopyResult struct {
	ID       int64
	Revision int64
	Name     string
}

// duplicatePolicy copies one stored policy to a new policy with no
// applications. The body carries the revision being copied; a stale revision
// returns 409 and the copy is stored with its own history row and policy.saved
// audit entry.
func (a *App) duplicatePolicy(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var input policyDuplicateInput
	if e = decode(w, r, &input); e != nil {
		return e
	}
	ctx := r.Context()
	var result policyCopyResult
	e = a.change(ctx, func(tx pgx.Tx) error {
		var err error
		result, err = duplicatePolicyTx(ctx, tx, id, input.Revision, i.Username)
		return err
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": result.ID, "revision": result.Revision, "name": result.Name, "applications": []policyAssignment{}})
	return nil
}

func duplicatePolicyTx(ctx context.Context, tx pgx.Tx, id, revision int64, actor string) (policyCopyResult, error) {
	var stored int64
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&stored, &raw); errors.Is(e, pgx.ErrNoRows) {
		return policyCopyResult{}, refusedAt(404, "policy not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list policies to find a current policy id"})
	} else if e != nil {
		return policyCopyResult{}, e
	}
	if stored != revision {
		return policyCopyResult{}, refusedAt(409, "policy changed; reload before saving", refusalProblem{Code: codeConflict, Field: "revision", Received: revision, Hint: fmt.Sprintf("the policy is at revision %d; reload it and retry with that revision", stored)})
	}
	spec, e := copiedPolicySpec(raw)
	if e != nil {
		return policyCopyResult{}, e
	}
	encoded, e := json.Marshal(spec)
	if e != nil {
		return policyCopyResult{}, e
	}
	newID, e := insertCopiedPolicy(ctx, tx, encoded, actor, "policy.saved")
	if e != nil {
		return policyCopyResult{}, e
	}
	return policyCopyResult{ID: newID, Revision: 1, Name: spec.Name}, nil
}

// copiedPolicySpec decodes a stored policy and gives its copy a distinct name
// that fits the stored name bound.
func copiedPolicySpec(raw []byte) (policySpec, error) {
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		return spec, e
	}
	spec.Name = duplicatedPolicyName(spec.Name)
	if e := validatePolicySpec(spec); e != nil {
		return spec, e
	}
	return spec, nil
}
