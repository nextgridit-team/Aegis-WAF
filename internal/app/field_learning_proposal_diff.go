package app

import (
	"context"
	"encoding/json"
	"slices"
)

// The readable difference for a field-learning review decision: accept and
// edit both add one declaration to the application's stored set, so a person
// reviewing a proposed change sees the declaration set before and after the
// write. Registered through the proposal-diff contributor hook so the shared
// builder map is not edited.

func init() {
	registerProposalDiffContributor(addFieldLearningProposalDiffs)
}

// addFieldLearningProposalDiffs registers the review routes' diff readers.
func addFieldLearningProposalDiffs(a *App, builders map[string]proposalDiffBuilder) {
	for _, pattern := range []string{"POST /api/field-learning/drafts/accept", "POST /api/field-learning/drafts/edit"} {
		builders[pattern] = a.proposalFieldDeclarationDiff
	}
}

// proposalFieldDeclarationDiff compares the application's stored declaration
// set with the set after the proposal adds its declaration.
func (a *App) proposalFieldDeclarationDiff(ctx context.Context, _, _ string, input json.RawMessage) (map[string]any, map[string]any, error) {
	var body struct {
		SiteID      int64            `json:"site_id"`
		Declaration fieldDeclaration `json:"declaration"`
	}
	if e := json.Unmarshal(input, &body); e != nil {
		return nil, nil, e
	}
	before, e := storedFieldDeclarations(ctx, a.db, body.SiteID)
	if e != nil {
		return nil, nil, e
	}
	after, e := normalizeFieldDeclarations(append(slices.Clone(before), body.Declaration))
	if e != nil {
		return nil, nil, e
	}
	return map[string]any{"declarations": proposalNormalizeJSON(before)}, map[string]any{"declarations": proposalNormalizeJSON(after)}, nil
}
