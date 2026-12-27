package app

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

func init() {
	registerProposalDiffContributor(addPolicyRuleSetProposalDiffs)
}

// addPolicyRuleSetProposalDiffs registers the readable difference for each
// policy rule set switch and return route (#716), so a person approving a
// proposal sees the managed signature set and settings move, and which
// exclusions the target set drops.
func addPolicyRuleSetProposalDiffs(a *App, builders map[string]proposalDiffBuilder) {
	builders["POST /api/policies/{id}/rule-set/switch"] = a.proposalRuleSetSwitchDiff
	builders["POST /api/policies/{id}/rule-set/rollback"] = a.proposalRuleSetRollbackDiff
}

// proposalRuleSetSpec reads the policy's stored spec as the canonical generic
// object the difference walker compares, so both sides spell every field the
// same way and only real changes read as lines. A missing policy reads as an
// empty object.
func (a *App) proposalRuleSetSpec(ctx context.Context, pattern, path string) (policySpec, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return policySpec{}, nil, e
	}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", id).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return policySpec{}, map[string]any{}, nil
	}
	if e != nil {
		return policySpec{}, nil, e
	}
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		return policySpec{}, nil, e
	}
	before, e := proposalSpecObject(spec)
	if e != nil {
		return policySpec{}, nil, e
	}
	return spec, before, nil
}

// proposalSpecObject renders one policy spec as a generic JSON object.
func proposalSpecObject(spec policySpec) (map[string]any, error) {
	raw, e := json.Marshal(spec)
	if e != nil {
		return nil, e
	}
	return proposalJSONObject(raw)
}

// proposalRuleSetSwitchDiff shows the policy moving to the bundled signature
// set, with the exclusions the bundled set no longer knows removed.
func (a *App) proposalRuleSetSwitchDiff(ctx context.Context, pattern, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	spec, before, e := a.proposalRuleSetSpec(ctx, pattern, path)
	if e != nil || len(before) == 0 {
		return before, before, e
	}
	bundled, e := bundledSignatureSet()
	if e != nil {
		return nil, nil, e
	}
	candidate, _ := policyRuleSetCandidate(spec, bundled)
	after, e := proposalSpecObject(candidate)
	if e != nil {
		return nil, nil, e
	}
	return map[string]any{"spec": before}, map[string]any{"spec": after}, nil
}

// proposalRuleSetRollbackDiff shows the policy returning to the signature set
// and managed signature settings kept by the open switch.
func (a *App) proposalRuleSetRollbackDiff(ctx context.Context, pattern, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	spec, before, e := a.proposalRuleSetSpec(ctx, pattern, path)
	if e != nil || len(before) == 0 {
		return before, before, e
	}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT from_managed FROM policy_rule_set_switches WHERE policy_id=$1 AND rolled_back_at IS NULL AND superseded_at IS NULL ORDER BY id DESC LIMIT 1", id).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return map[string]any{"rule set": proposalValueText(spec.ManagedSignatures.SetID)}, map[string]any{"rule set": "(no rule set switch to return from)"}, nil
	}
	if e != nil {
		return nil, nil, e
	}
	var prior managedSignatureOptions
	if e := json.Unmarshal(raw, &prior); e != nil {
		return nil, nil, invalid("the previous rule set settings could not be read")
	}
	spec.ManagedSignatures = prior
	after, e := proposalSpecObject(spec)
	if e != nil {
		return nil, nil, e
	}
	return map[string]any{"spec": before}, map[string]any{"spec": after}, nil
}
