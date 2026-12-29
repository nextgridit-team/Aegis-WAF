package app

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

func init() {
	registerProposalDiffContributor(addAPIContractEnforcementProposalDiffs)
}

// addAPIContractEnforcementProposalDiffs registers the readable difference for
// the optional API contract enforcement route, so an approver sees the
// observe/block switches and endpoint exceptions before and after the change.
func addAPIContractEnforcementProposalDiffs(a *App, builders map[string]proposalDiffBuilder) {
	builders["PUT /api/sites/{id}/api-contract/enforcement"] = a.proposalContractEnforcementDiff
}

func (a *App) proposalContractEnforcementDiff(ctx context.Context, _ string, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, "PUT /api/sites/{id}/api-contract/enforcement", path)
	if e != nil {
		return nil, nil, e
	}
	var raw []byte
	e = a.db.QueryRow(ctx, "SELECT jsonb_build_object('schema_violations',schema_violations,'undeclared_endpoints',undeclared_endpoints,'exceptions',exceptions) FROM api_contract_enforcement WHERE site_id=$1", id).Scan(&raw)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return nil, nil, e
	}
	before := map[string]any{"schema_violations": contractEnforcementObserve, "undeclared_endpoints": contractEnforcementObserve, "exceptions": []any{}}
	if normalized, ok := proposalNormalizeJSON(json.RawMessage(raw)).(map[string]any); ok {
		before = normalized
	}
	body, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	after := map[string]any{}
	for _, key := range []string{"schema_violations", "undeclared_endpoints", "exceptions"} {
		if value, ok := body[key]; ok {
			after[key] = proposalNormalizeJSON(value)
		}
	}
	return before, after, nil
}
