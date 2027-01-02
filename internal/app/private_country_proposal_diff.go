package app

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

func init() {
	registerProposalDiffContributor(addPrivateCountryProposalDiffs)
}

// addPrivateCountryProposalDiffs registers the readable difference of the
// allow-network action: for each policy the proposal names, its allow CIDR
// list beside the list the network would be added to.
func addPrivateCountryProposalDiffs(a *App, builders map[string]proposalDiffBuilder) {
	builders[privateCountryAllowRoute] = a.proposalAllowPrivateNetworkDiff
}

// proposalAllowPrivateNetworkDiff renders one allow-network proposal as the
// allow list of every named policy before and after the added network.
func (a *App) proposalAllowPrivateNetworkDiff(ctx context.Context, _, _ string, input json.RawMessage) (map[string]any, map[string]any, error) {
	var request privateNetworkAllowInput
	if e := json.Unmarshal(input, &request); e != nil {
		return nil, nil, invalid("invalid allow-network proposal")
	}
	before := map[string]any{"site_id": strconv.FormatInt(request.SiteID, 10)}
	after := map[string]any{"site_id": strconv.FormatInt(request.SiteID, 10)}
	for _, ref := range request.Policies {
		current, found, e := a.proposalPolicyAllowCIDRs(ctx, ref.ID)
		if e != nil {
			return nil, nil, e
		}
		label := "policy " + strconv.FormatInt(ref.ID, 10)
		if !found {
			before[label] = "(policy not found)"
			after[label] = "(not applied: policy not found)"
			continue
		}
		entry := label + " allow_cidrs"
		before[entry] = strings.Join(current, ", ")
		after[entry] = strings.Join(proposalAllowWithNetwork(current, request.Network), ", ")
	}
	return before, after, nil
}

// proposalPolicyAllowCIDRs reads one policy's present allow CIDR list and
// reports whether the policy exists, so a proposal naming a deleted or unknown
// policy marks it instead of rendering an add to an empty list.
func (a *App) proposalPolicyAllowCIDRs(ctx context.Context, id int64) ([]string, bool, error) {
	var raw []byte
	e := a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", id).Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if e != nil {
		return nil, false, e
	}
	spec, e := proposalJSONObject(raw)
	if e != nil {
		return nil, false, e
	}
	network, ok := spec["network_access"].(map[string]any)
	if !ok {
		return []string{}, true, nil
	}
	list, ok := network["allow_cidrs"].([]any)
	if !ok {
		return []string{}, true, nil
	}
	out := make([]string, 0, len(list)+1)
	for _, entry := range list {
		if value, ok := entry.(string); ok {
			out = append(out, value)
		}
	}
	return out, true, nil
}

// proposalAllowWithNetwork returns the allow list with the network added once.
func proposalAllowWithNetwork(current []string, network string) []string {
	out := append([]string{}, current...)
	for _, entry := range out {
		if entry == network {
			return out
		}
	}
	out = append(out, network)
	sort.Strings(out)
	return out
}
