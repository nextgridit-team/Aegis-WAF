package app

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

func init() {
	registerProposalDiffContributor(addPolicyCanaryProposalDiffs)
}

// addPolicyCanaryProposalDiffs registers the readable difference for the three
// policy-canary lifecycle routes the MCP catalog exposes, so a person
// approving a proposal sees the canary window, its promotion rule, the pending
// revision and the policy fields it would observe or promote.
func addPolicyCanaryProposalDiffs(a *App, builders map[string]proposalDiffBuilder) {
	builders["POST /api/policies/{id}/canary"] = a.proposalCanaryStartDiff
	builders["POST /api/policies/{id}/canary/promote"] = a.proposalCanaryPromoteDiff
	builders["POST /api/policies/{id}/canary/cancel"] = a.proposalCanaryCancelDiff
}

// proposalCanaryState is one policy's present state for a canary difference:
// its active revision and spec beside the canary row it reports.
type proposalCanaryState struct {
	Policy   string
	Revision int64
	Spec     map[string]any
	Raw      []byte
	Status   string
	Pending  int64
}

// proposalCanaryState reads the active policy and its reported canary row: an
// open canary first, otherwise the latest decided one. A policy with no canary
// row reports status "none".
func (a *App) proposalCanaryState(ctx context.Context, id int64) (proposalCanaryState, error) {
	state := proposalCanaryState{Spec: map[string]any{}, Status: "none"}
	e := a.db.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1", id).Scan(&state.Revision, &state.Raw)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return state, e
	}
	if e == nil {
		spec, pe := proposalJSONObject(state.Raw)
		if pe != nil {
			return state, pe
		}
		state.Spec = spec
		state.Policy = proposalValueText(spec["name"])
	}
	var status string
	e = a.db.QueryRow(ctx, "SELECT status,pending_revision FROM policy_canaries WHERE policy_id=$1 ORDER BY (status='canary') DESC, started_at DESC LIMIT 1", id).Scan(&status, &state.Pending)
	if errors.Is(e, pgx.ErrNoRows) {
		return state, nil
	}
	if e != nil {
		return state, e
	}
	state.Status = status
	return state, nil
}

// proposalCanaryBefore is the present-state side of a promote or cancel
// difference. A pending revision is named only while a canary is open: a
// decided canary keeps its row in the read shape, but nothing is pending.
func proposalCanaryBefore(state proposalCanaryState) map[string]any {
	before := map[string]any{
		"policy":   state.Policy,
		"status":   state.Status,
		"revision": strconv.FormatInt(state.Revision, 10),
		"spec":     state.Spec,
	}
	if state.Status == "canary" {
		before["pending_revision"] = strconv.FormatInt(state.Pending, 10)
	}
	return before
}

// proposalCanaryAfter applies the changed fields to the present-state side, so
// the difference lists only what changes.
func proposalCanaryAfter(before, changes map[string]any) map[string]any {
	after := make(map[string]any, len(before)+len(changes))
	for k, v := range before {
		after[k] = v
	}
	for k, v := range changes {
		after[k] = v
	}
	return after
}

// proposalCanaryStartDiff shows the canary a submit starts: its window, its
// promotion rule, the pending revision and the policy spec that revision
// holds beside the active one. The active revision and spec do not change.
// A submit for a policy that already has an open canary is refused by the
// handler, so its difference keeps the open canary's true present state and
// names the refusal instead of showing a start from nothing.
func (a *App) proposalCanaryStartDiff(ctx context.Context, pattern, path string, input json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	state, e := a.proposalCanaryState(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	before := proposalCanaryBefore(state)
	if state.Status == "canary" {
		after := proposalCanaryAfter(before, map[string]any{
			"pending_revision": "(a canary is already running for this policy)",
		})
		return before, after, nil
	}
	body, e := proposalJSONObject(input)
	if e != nil {
		return nil, nil, e
	}
	window, e := proposalCanaryWindowText(body["canary_window_minutes"])
	if e != nil {
		return nil, nil, e
	}
	pending, e := a.proposalCanaryNextRevision(ctx, id, state.Revision)
	if e != nil {
		return nil, nil, e
	}
	pendingSpec, e := a.proposalCanaryPendingSpec(ctx, state, body["spec"])
	if e != nil {
		return nil, nil, e
	}
	before["pending_revision"] = "none"
	before["canary_window"] = "none"
	before["promotion"] = "none"
	after := proposalCanaryAfter(before, map[string]any{
		"status":           "canary",
		"pending_revision": strconv.FormatInt(pending, 10),
		"canary_window":    window,
		"promotion":        proposalCanaryPromotionText(body["auto_promote"]),
		"spec":             pendingSpec,
	})
	return before, after, nil
}

// proposalCanaryPromoteDiff shows the active policy moving to the pending
// revision's revision and spec while the canary closes as promoted.
func (a *App) proposalCanaryPromoteDiff(ctx context.Context, pattern, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	state, e := a.proposalCanaryState(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	before := proposalCanaryBefore(state)
	if state.Status != "canary" {
		return before, proposalCanaryAfter(before, nil), nil
	}
	pendingSpec, e := a.proposalCanaryRevisionSpec(ctx, id, state.Pending)
	if e != nil {
		return nil, nil, e
	}
	after := proposalCanaryAfter(before, map[string]any{
		"status":   "promoted",
		"revision": strconv.FormatInt(state.Pending, 10),
		"spec":     pendingSpec,
	})
	return before, after, nil
}

// proposalCanaryCancelDiff shows the open canary closing as cancelled: the
// active revision and spec stay as they are and the pending revision is never
// applied.
func (a *App) proposalCanaryCancelDiff(ctx context.Context, pattern, path string, _ json.RawMessage) (map[string]any, map[string]any, error) {
	id, e := proposalPathID(ctx, pattern, path)
	if e != nil {
		return nil, nil, e
	}
	state, e := a.proposalCanaryState(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	before := proposalCanaryBefore(state)
	changes := map[string]any{}
	if state.Status == "canary" {
		changes["status"] = "cancelled"
	}
	return before, proposalCanaryAfter(before, changes), nil
}

// proposalCanaryNextRevision names the pending revision a submit would record:
// one past the policy history, every pending revision any canary row of the
// policy recorded and the active revision, the same arithmetic the submit
// handler runs (a rolled-back or cancelled canary's number is never reused).
func (a *App) proposalCanaryNextRevision(ctx context.Context, id, active int64) (int64, error) {
	var highest int64
	e := a.db.QueryRow(ctx, `SELECT greatest(
		coalesce((SELECT max(revision) FROM policy_revisions WHERE policy_id=$1),0),
		coalesce((SELECT max(pending_revision) FROM policy_canaries WHERE policy_id=$1),0),
		$2)`, id, active).Scan(&highest)
	if e != nil {
		return 0, e
	}
	return highest + 1, nil
}

// proposalCanaryPendingSpec renders the pending revision's stored spec for a
// canary submit through the same edit, default inheritance and normalisation
// the submit handler runs, so the difference compares canonical specs and only
// real field changes read as lines. The work runs in a rolled-back transaction
// because normalisation reads the rule library through one.
func (a *App) proposalCanaryPendingSpec(ctx context.Context, state proposalCanaryState, submitted any) (map[string]any, error) {
	if len(state.Raw) == 0 {
		return nil, apiError{404, "policy not found"}
	}
	encoded, e := json.Marshal(submitted)
	if e != nil {
		return nil, e
	}
	var input policySpecInput
	if e := json.Unmarshal(encoded, &input); e != nil {
		return nil, invalid("the canary submit's policy spec could not be read")
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer proposalRollback(ctx, tx)
	stored, e := a.canaryEditSpec(ctx, tx, input, state.Raw)
	if e != nil {
		return nil, e
	}
	return proposalJSONObject(stored)
}

// proposalCanaryRevisionSpec reads one recorded policy revision's spec.
func (a *App) proposalCanaryRevisionSpec(ctx context.Context, id, revision int64) (map[string]any, error) {
	var raw []byte
	if e := a.db.QueryRow(ctx, "SELECT spec FROM policy_revisions WHERE policy_id=$1 AND revision=$2", id, revision).Scan(&raw); e != nil {
		return nil, e
	}
	return proposalJSONObject(raw)
}

// proposalCanaryWindowText renders the requested canary window the way the
// submit records it, defaulting like the handler when none is named.
func proposalCanaryWindowText(value any) (string, error) {
	raw, ok := value.(json.Number)
	if !ok {
		raw = ""
	}
	window, e := canaryWindow(raw)
	if e != nil {
		return "", e
	}
	minutes := int(window / time.Minute)
	if minutes == 1 {
		return "1 minute", nil
	}
	return strconv.Itoa(minutes) + " minutes", nil
}

// proposalCanaryPromotionText names how the canary promotes when its window
// ends: automatically at window end, or only by an explicit promotion.
func proposalCanaryPromotionText(value any) string {
	if promote, ok := value.(bool); ok && promote {
		return "automatic at window end"
	}
	return "manual"
}
