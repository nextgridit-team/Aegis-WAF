package app

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

func init() { registerProposalDiffContributor(addGroupActionProposalDiffs) }

// addGroupActionProposalDiffs registers readable differences for the
// attacker-view group-action routes so an agent proposal shows the action,
// its addresses, its applications and its end time before approval.
func addGroupActionProposalDiffs(a *App, builders map[string]proposalDiffBuilder) {
	builders["POST /api/attacker-group-actions"] = proposalCreateDiff
	builders["POST /api/attacker-group-actions/{id}/extend"] = a.proposalGroupActionExtendDiff
	builders["POST /api/attacker-group-actions/{id}/end"] = a.proposalGroupActionEndDiff
	builders["POST /api/attacker-group-actions/{id}/members"] = a.proposalGroupActionMembersDiff
	builders["POST /api/attacker-group-actions/{id}/members/remove"] = a.proposalGroupActionRemoveDiff
}

// proposalGroupActionState reads the current action state for a proposal diff.
func (a *App) proposalGroupActionState(ctx context.Context, pattern, path string) (map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, e
	}
	var action, status string
	var expires time.Time
	if e = a.db.QueryRow(ctx, `SELECT action,'active',expires_at FROM attacker_group_actions WHERE id=$1 AND cancelled_at IS NULL AND expires_at>now()
		UNION ALL SELECT action,'ended',expires_at FROM attacker_group_actions WHERE id=$1 AND (cancelled_at IS NOT NULL OR expires_at<=now()) LIMIT 1`, id).Scan(&action, &status, &expires); e != nil {
		return map[string]any{}, nil
	}
	addresses := []string{}
	if rows, queryErr := a.db.Query(ctx, "SELECT address FROM attacker_group_action_members WHERE action_id=$1 AND removed_at IS NULL ORDER BY address", id); queryErr == nil {
		defer rows.Close()
		for rows.Next() {
			var address string
			if scanErr := rows.Scan(&address); scanErr == nil {
				addresses = append(addresses, address)
			}
		}
	}
	return map[string]any{"action": action, "status": status, "expires_at": expires.UTC().Format(time.RFC3339), "addresses": addresses}, nil
}

// proposalGroupActionExtendDiff shows the old and new end time.
func (a *App) proposalGroupActionExtendDiff(ctx context.Context, pattern, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	before, e := a.proposalGroupActionState(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	after := map[string]any{"status": "extended"}
	body, e := proposalJSONObject(input)
	if e == nil {
		after["ttl_seconds"] = body["ttl_seconds"]
	}
	return before, after, e
}

// proposalGroupActionEndDiff shows the action moving to ended.
func (a *App) proposalGroupActionEndDiff(ctx context.Context, pattern, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	before, e := a.proposalGroupActionState(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	return before, map[string]any{"status": "ended"}, nil
}

// proposalGroupActionMembersDiff shows the addresses added to the action.
func (a *App) proposalGroupActionMembersDiff(ctx context.Context, pattern, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	before, e := a.proposalGroupActionState(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	body, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	added := proposalStringList(body["addresses"])
	existing := proposalStringList(before["addresses"])
	after := map[string]any{"addresses": proposalUnionStrings(existing, added)}
	return before, after, nil
}

// proposalGroupActionRemoveDiff shows one address taken out of the action.
func (a *App) proposalGroupActionRemoveDiff(ctx context.Context, pattern, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	before, e := a.proposalGroupActionState(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	body, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	removed := proposalStringValue(body["address"])
	existing := proposalStringList(before["addresses"])
	after := make([]string, 0, len(existing))
	for _, address := range existing {
		if address != removed {
			after = append(after, address)
		}
	}
	return before, map[string]any{"addresses": after, "removed": removed}, nil
}

// proposalStringList reads a JSON string array from a decoded proposal body.
func proposalStringList(raw any) []string {
	if items, ok := raw.([]string); ok {
		return append([]string{}, items...)
	}
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

// proposalStringValue reads one JSON string value, empty when absent.
func proposalStringValue(raw any) string {
	if text, ok := raw.(string); ok {
		return text
	}
	return ""
}

// proposalUnionStrings returns the distinct strings of both lists in order.
func proposalUnionStrings(left, right []string) []string {
	out := append([]string{}, left...)
	for _, value := range right {
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}
