package app

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// siteListColumns is the sites projection for application list reads. It
// names every column a client may see; recovery_enable is internal restore
// intent and stays out of the management API (#410).
const siteListColumns = "s.id,s.name,s.hostnames,s.technologies,s.upstream,s.certificate_id,s.redirect_https,s.preserve_host,s.enabled,s.traffic_profile,s.stream_window_bytes,s.upstream_tls,s.block_title,s.block_contact,s.block_reference,s.recovery_pending,s.recovery_dependencies"

func (a *App) listSites(w http.ResponseWriter, r *http.Request, i identity) error {
	return a.serveSiteList(w, r, i.ApplicationScope)
}

// resolveInitialPolicyID picks the default Observe baseline when the create
// request omits initial_policy_id. An explicit 0 keeps the pre-default
// behaviour and an explicit id is used as given.
func resolveInitialPolicyID(ctx context.Context, tx pgx.Tx, requested *int64) (int64, error) {
	if requested != nil {
		return *requested, nil
	}
	var id *int64
	e := tx.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key=$1", baselineObservePolicyKey).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) || (e == nil && id == nil) {
		return 0, refusedAt(409, "the baseline Observe policy is unavailable; choose an initial policy or create the application without a policy", refusalProblem{Code: codeConflict, Field: "initial_policy_id", Hint: "choose an existing initial_policy_id or send 0 to create the application without a policy"})
	}
	if e != nil {
		return 0, e
	}
	return *id, nil
}

// assignInitialPolicy attaches a policy as the application's default scope in
// the same transaction as its creation.
func assignInitialPolicy(ctx context.Context, tx pgx.Tx, siteID, policyID int64, actor string) error {
	var revision int64
	var raw []byte
	e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", policyID).Scan(&revision, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return refused("selected initial policy no longer exists", refusalProblem{Code: codeNotFound, Field: "initial_policy_id", Received: policyID, Hint: "list policies and choose a current policy id"})
	}
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,'{}',10000)", policyID, siteID); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE policies SET revision=revision+1 WHERE id=$1", policyID); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,$2,$3,$4)", policyID, revision+1, raw, actor); e != nil {
		return e
	}
	return audit(ctx, tx, actor, "policy.application_assigned", strconv.FormatInt(policyID, 10))
}

// siteSaveInput is the application save payload, including the create-only
// initial policy and the optional upstream TLS override.
type siteSaveInput struct {
	Site
	InitialPolicyID *int64               `json:"initial_policy_id"`
	UpstreamTLS     *upstreamTLSSettings `json:"upstream_tls"`
}

// siteSave carries one application save through the transaction steps.
type siteSave struct {
	input  siteSaveInput
	site   Site
	method string
	actor  string
}
