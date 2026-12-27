package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// Policy canaries (issue #225, stage 1; rollback trigger #356, stage 2). An
// agent-made policy edit can be applied in observe for a bounded window
// before it governs responses:
//
//   - submit stores the edited spec as the policy's NEXT revision and records
//     a canary row; the active spec is untouched, so no response changes.
//   - during the window the gateway evaluates the managed-signature and the
//     policy-rules decisions of both the active and the pending revision on
//     the same request, and records where they differ as would_change
//     samples (canary_eval.go, canary_policy_rules.go).
//   - promotion is an explicit, audited step, or automatic at the end of the
//     window when the edit was submitted with auto_promote and nothing fired.
//   - the baseline-route 403 and 5xx rates are watched while the canary is
//     open and through the post-promotion watch; a rise past the configured
//     multiple rolls the edit back as rolled_back (canary_rollback.go).

// canaryDefaultWindow is the observe window a canary runs when the submit
// does not name one.
const canaryDefaultWindow = 15 * time.Minute

// canaryMaxWindow bounds the window an operator or agent can ask for.
const canaryMaxWindow = 24 * time.Hour

// canarySampleCap bounds the stored would_change samples per canary. Past the
// cap the counters keep counting and the state endpoint reports the grouped
// summary; a chatty site cannot grow the table without bound.
const canarySampleCap = 200

// canaryWindowBounds the accepted window values.
func canaryWindow(raw json.Number) (time.Duration, error) {
	if raw == "" {
		return canaryDefaultWindow, nil
	}
	minutes, e := raw.Int64()
	if e != nil || minutes < 1 {
		return 0, apiError{400, "canary_window_minutes must be a whole number of minutes of at least 1"}
	}
	window := time.Duration(minutes) * time.Minute
	if window > canaryMaxWindow {
		return 0, apiError{400, "canary_window_minutes exceeds the maximum of " + strconv.Itoa(int(canaryMaxWindow/time.Minute))}
	}
	return window, nil
}

// canarySubmitInput is the canary submission body: the policy save payload
// plus the window, the promotion rule and the rollback settings.
type canarySubmitInput struct {
	policyInput
	CanaryWindowMinutes  json.Number `json:"canary_window_minutes"`
	AutoPromote          bool        `json:"auto_promote"`
	RollbackMultiple     json.Number `json:"rollback_multiple"`
	RollbackWatchMinutes json.Number `json:"rollback_watch_minutes"`
}

// canarySubmitResult is what one canary submission recorded.
type canarySubmitResult struct {
	PendingRevision int64
	CanaryID        int64
	StartedAt       time.Time
	Sites           []int64
	Multiple        float64
	WatchMinutes    int
}

// submitCanary stores a policy edit as the pending next revision with a
// canary window. The active spec is not changed: responses keep the prior
// revision until promotion.
func (a *App) submitCanary(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if readErr != nil {
		return invalid("the policy request body could not be read")
	}
	if e := rejectUnknownPolicyKeys(body); e != nil {
		return e
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	var input canarySubmitInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	window, e := canaryWindow(input.CanaryWindowMinutes)
	if e != nil {
		return e
	}
	input.Applications, e = normalizeAssignments(input.Applications)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var result canarySubmitResult
	e = a.change(ctx, func(tx pgx.Tx) error {
		result, e = a.canarySubmitTx(ctx, tx, id, input, i.Username)
		return e
	})
	if e != nil {
		return e
	}
	// The baseline is read after the canary commits, so a slow or failed
	// baseline query never refuses the canary: it records why the trigger
	// cannot evaluate (the state endpoint names it unavailable). A simulated
	// candidate runs inside a rolled-back transaction and records nothing, so
	// it skips the baseline read.
	if ctx.Value(simulationTransactionKey{}) == nil {
		a.ensureCanaryBaseline(ctx, result.CanaryID, result.Sites, result.StartedAt)
	}
	respond(w, http.StatusCreated, map[string]any{"policy_id": id, "pending_revision": result.PendingRevision, "window": window.Minutes(), "auto_promote": input.AutoPromote, "rollback_multiple": result.Multiple, "rollback_watch_minutes": result.WatchMinutes})
	return nil
}

// canarySubmitTx validates the edit, stores it as the pending next revision
// and records the canary row. The pending revision continues past any
// recorded dead end a cancelled canary left in the history.
func (a *App) canarySubmitTx(ctx context.Context, tx pgx.Tx, id int64, input canarySubmitInput, actor string) (canarySubmitResult, error) {
	var result canarySubmitResult
	if len(input.RuleUpdates) > 0 {
		return result, invalid("a canary submission cannot carry rule_updates; save the policy to edit the rule and refresh its snapshot")
	}
	window, e := canaryWindow(input.CanaryWindowMinutes)
	if e != nil {
		return result, e
	}
	result.Multiple, result.WatchMinutes, e = canaryRollbackSettings(input.RollbackMultiple, input.RollbackWatchMinutes)
	if e != nil {
		return result, e
	}
	revision, raw, e := canaryPriorSpec(ctx, tx, id, input.Revision)
	if e != nil {
		return result, e
	}
	stored, e := a.canaryEditSpec(ctx, tx, input.Spec, raw)
	if e != nil {
		return result, e
	}
	result.PendingRevision, e = canaryStorePendingRevision(ctx, tx, canaryPendingRow{policyID: id, revision: revision, spec: stored, actor: actor})
	if e != nil {
		return result, e
	}
	result.Sites, e = canaryPolicySites(ctx, tx, id)
	if e != nil {
		return result, e
	}
	e = tx.QueryRow(ctx, "INSERT INTO policy_canaries(policy_id,prior_revision,pending_revision,window_end,auto_promote,actor,rollback_multiple,rollback_watch_minutes,sites) VALUES($1,$2,$3,now()+$4::interval,$5,$6,$7,$8,$9) RETURNING id,started_at", id, revision, result.PendingRevision, strconv.Itoa(int(window/time.Minute))+" minutes", input.AutoPromote, actor, result.Multiple, result.WatchMinutes, result.Sites).Scan(&result.CanaryID, &result.StartedAt)
	if e != nil {
		return result, e
	}
	return result, audit(ctx, tx, actor, "policy.canary_started", strconv.FormatInt(id, 10))
}

// canaryPendingRow is one pending policy revision a canary submission stores.
type canaryPendingRow struct {
	policyID, revision int64
	spec               []byte
	actor              string
}

// canaryStorePendingRevision records the pending revision row. The pending
// revision must not collide with a recorded dead end: a cancelled canary
// leaves its pending revision in the history, so the next canary continues
// past the highest recorded revision.
func canaryStorePendingRevision(ctx context.Context, tx pgx.Tx, row canaryPendingRow) (int64, error) {
	pendingRevision, e := nextPolicyRevision(ctx, tx, row.policyID, row.revision)
	if e != nil {
		return 0, e
	}
	if _, e := tx.Exec(ctx, "INSERT INTO policy_revisions(policy_id,revision,spec,actor) VALUES($1,$2,$3,$4)", row.policyID, pendingRevision, row.spec, row.actor); e != nil {
		return 0, e
	}
	return pendingRevision, nil
}

// canaryPolicySites lists the applications the policy is assigned to: the
// applications whose baseline routes the rollback trigger watches.
func canaryPolicySites(ctx context.Context, tx pgx.Tx, id int64) ([]int64, error) {
	rows, e := tx.Query(ctx, "SELECT site_id FROM policy_assignments WHERE policy_id=$1 ORDER BY site_id", id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	sites := []int64{}
	for rows.Next() {
		var site int64
		if e := rows.Scan(&site); e != nil {
			return nil, e
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

// promoteCanary makes a canary's pending revision the active spec. The
// promotion is explicit and audited; the auto path (decided_by 'auto') runs
// the same apply from the refresh loop when the window ends.
func (a *App) promoteCanary(ctx context.Context, tx pgx.Tx, id int64, decidedBy string) error {
	var prior, pending int64
	var raw []byte
	var autoPromote bool
	var windowEnd time.Time
	if e := tx.QueryRow(ctx, "SELECT prior_revision,pending_revision,auto_promote,window_end FROM policy_canaries WHERE policy_id=$1 AND status='canary' FOR UPDATE", id).Scan(&prior, &pending, &autoPromote, &windowEnd); errors.Is(e, pgx.ErrNoRows) {
		return apiError{404, "no canary running for this policy"}
	} else if e != nil {
		return e
	}
	if decidedBy == "auto" && windowEnd.After(time.Now()) {
		return apiError{409, "canary window has not ended; automatic promotion runs at window end"}
	}
	if e := tx.QueryRow(ctx, "SELECT spec FROM policy_revisions WHERE policy_id=$1 AND revision=$2", id, pending).Scan(&raw); e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, "UPDATE policies SET spec=$3,revision=$4 WHERE id=$1 AND revision=$2", id, prior, raw, pending)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return apiError{409, "policy changed underneath the canary; promote manually from the current revision"}
	}
	action := "policy.canary_promoted"
	if decidedBy == "auto" {
		action = "policy.canary_auto_promoted"
	}
	if e := audit(ctx, tx, decidedBy, action, strconv.FormatInt(id, 10)); e != nil {
		return e
	}
	// Promotion opens the post-promotion watch the rollback trigger reads.
	_, e = tx.Exec(ctx, "UPDATE policy_canaries SET status='promoted',decided_at=now(),decided_by=$2,promoted_at=now(),watch_until=now()+rollback_watch_minutes*interval '1 minute' WHERE policy_id=$1 AND status='canary'", id, decidedBy)
	return e
}

// promoteCanaryEndpoint is the explicit promotion step.
func (a *App) promoteCanaryEndpoint(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	if e = a.change(ctx, func(tx pgx.Tx) error {
		return a.promoteCanary(ctx, tx, id, i.Username)
	}); e != nil {
		return e
	}
	respond(w, http.StatusOK, map[string]any{"policy_id": id, "status": "promoted"})
	return nil
}

// cancelCanary drops a canary without applying its pending revision; the
// pending revision stays in the policy history as a recorded dead end.
func (a *App) cancelCanary(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, "UPDATE policy_canaries SET status='cancelled',decided_at=now(),decided_by=$2 WHERE policy_id=$1 AND status='canary'", id, i.Username)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return apiError{404, "no canary running for this policy"}
		}
		return audit(ctx, tx, i.Username, "policy.canary_cancelled", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, http.StatusOK, map[string]any{"policy_id": id, "status": "cancelled"})
	return nil
}

// canaryState is the grouped summary one policy's canary reports. While the
// canary is open, Comparison names whether the shadow can evaluate on this
// window: "active", or "inactive" with ComparisonReason naming the silent side
// ("active_revision_inspects_nothing" or "pending_revision_inspects_nothing").
// A zero summary under an inactive comparison is not a clean result. The
// managed-signature counters are the top-level ones; the policy-rules
// comparison has its own policy_rules_* counters. RollbackBaseline names
// whether the rollback trigger has a baseline to compare with ("ready",
// "unavailable" with rollback_baseline_error, or "pending"); a rolled-back
// canary carries the trigger, rates, routes and revision IDs in Rollback.
type canaryState struct {
	PolicyID                  int64                 `json:"policy_id"`
	PriorRevision             int64                 `json:"prior_revision"`
	PendingRevision           int64                 `json:"pending_revision"`
	Status                    string                `json:"status"`
	StartedAt                 time.Time             `json:"started_at"`
	WindowEnd                 time.Time             `json:"window_end"`
	AutoPromote               bool                  `json:"auto_promote"`
	RollbackMultiple          float64               `json:"rollback_multiple"`
	RollbackWatchMinutes      int                   `json:"rollback_watch_minutes"`
	RollbackBaseline          string                `json:"rollback_baseline"`
	RollbackBaselineError     string                `json:"rollback_baseline_error,omitempty"`
	Rollback                  *canaryRollbackDetail `json:"rollback,omitempty"`
	Compared                  int64                 `json:"compared"`
	WouldChange               int64                 `json:"would_change"`
	WouldBlockMore            int64                 `json:"would_block_more"`
	WouldAllowMore            int64                 `json:"would_allow_more"`
	PolicyRulesCompared       int64                 `json:"policy_rules_compared"`
	PolicyRulesWouldChange    int64                 `json:"policy_rules_would_change"`
	PolicyRulesWouldBlockMore int64                 `json:"policy_rules_would_block_more"`
	PolicyRulesWouldAllowMore int64                 `json:"policy_rules_would_allow_more"`
	Comparison                string                `json:"comparison"`
	ComparisonReason          string                `json:"comparison_reason,omitempty"`
	Samples                   []canarySample        `json:"samples"`
}

// canarySample is one recorded decision difference. Dimension names which
// comparison produced it: managed_signatures or policy_rules.
type canarySample struct {
	At             time.Time `json:"at"`
	Dimension      string    `json:"dimension"`
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	CurrentBlocked bool      `json:"current_blocked"`
	CanaryBlocked  bool      `json:"canary_blocked"`
	CurrentRuleIDs []int64   `json:"current_rule_ids"`
	CanaryRuleIDs  []int64   `json:"canary_rule_ids"`
}

// canaryStateEndpoint returns the canary's state and its would_change sample
// as a grouped summary: the counters, the directional splits, and the bounded
// recent differences — never raw request bodies.
func (a *App) canaryStateEndpoint(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	state, e := a.readCanaryState(r.Context(), id)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{404, "no canary recorded for this policy"}
	}
	if e != nil {
		return e
	}
	respond(w, http.StatusOK, state)
	return nil
}

func (a *App) readCanaryState(ctx context.Context, id int64) (canaryState, error) {
	state := canaryState{PolicyID: id, Samples: []canarySample{}}
	var rollbackDetail []byte
	row := a.db.QueryRow(ctx, `SELECT prior_revision,pending_revision,status,started_at,window_end,auto_promote,rollback_multiple,rollback_watch_minutes,
		CASE WHEN baseline IS NOT NULL THEN 'ready' WHEN baseline_error<>'' THEN 'unavailable' ELSE 'pending' END,
		baseline_error,rollback_detail
		FROM policy_canaries WHERE policy_id=$1 ORDER BY (status='canary') DESC, started_at DESC LIMIT 1`, id)
	if e := row.Scan(&state.PriorRevision, &state.PendingRevision, &state.Status, &state.StartedAt, &state.WindowEnd, &state.AutoPromote, &state.RollbackMultiple, &state.RollbackWatchMinutes, &state.RollbackBaseline, &state.RollbackBaselineError, &rollbackDetail); e != nil {
		return state, e
	}
	if state.Status == "rolled_back" {
		state.Rollback = canaryRollbackRead(rollbackDetail)
		return state, nil
	}
	if state.Status != "canary" {
		return state, nil
	}
	if e := a.readCanarySummary(ctx, id, &state); e != nil {
		return state, e
	}
	return state, a.readCanarySamples(ctx, id, &state)
}

// canaryRollbackRead parses the rollback detail stored on a rolled-back row.
func canaryRollbackRead(raw []byte) *canaryRollbackDetail {
	var detail canaryRollbackDetail
	if len(raw) == 0 || json.Unmarshal(raw, &detail) != nil || detail.Trigger == "" {
		return nil
	}
	return &detail
}

// readCanarySummary fills the comparison state and the grouped counters of an
// open canary: the managed-signature dimension in the top-level counters and
// the policy-rules dimension in its own.
func (a *App) readCanarySummary(ctx context.Context, id int64, state *canaryState) error {
	comparison, reason, e := a.canaryComparisonState(ctx, id, state.PendingRevision)
	if e != nil {
		return e
	}
	state.Comparison, state.ComparisonReason = comparison, reason
	if e := a.db.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE c.dimension='managed_signatures'),
		coalesce(sum(CASE WHEN c.dimension='managed_signatures' AND c.canary_blocked AND NOT c.current_blocked THEN 1 ELSE 0 END),0),
		coalesce(sum(CASE WHEN c.dimension='managed_signatures' AND c.current_blocked AND NOT c.canary_blocked THEN 1 ELSE 0 END),0),
		count(*) FILTER (WHERE c.dimension='policy_rules'),
		coalesce(sum(CASE WHEN c.dimension='policy_rules' AND c.canary_blocked AND NOT c.current_blocked THEN 1 ELSE 0 END),0),
		coalesce(sum(CASE WHEN c.dimension='policy_rules' AND c.current_blocked AND NOT c.canary_blocked THEN 1 ELSE 0 END),0)
		FROM canary_samples c JOIN policy_canaries p ON p.id=c.canary_id WHERE p.policy_id=$1 AND p.status='canary'`, id).Scan(&state.Compared, &state.WouldBlockMore, &state.WouldAllowMore, &state.PolicyRulesCompared, &state.PolicyRulesWouldBlockMore, &state.PolicyRulesWouldAllowMore); e != nil {
		return e
	}
	state.WouldChange = state.WouldBlockMore + state.WouldAllowMore
	state.PolicyRulesWouldChange = state.PolicyRulesWouldBlockMore + state.PolicyRulesWouldAllowMore
	return nil
}

// readCanarySamples fills the bounded recent would_change samples of an open
// canary, both dimensions newest first.
func (a *App) readCanarySamples(ctx context.Context, id int64, state *canaryState) error {
	rows, e := a.db.Query(ctx, "SELECT c.at,c.dimension,c.method,c.path,c.current_blocked,c.canary_blocked,c.current_rule_ids,c.canary_rule_ids FROM canary_samples c JOIN policy_canaries p ON p.id=c.canary_id WHERE p.policy_id=$1 AND p.status='canary' ORDER BY c.at DESC LIMIT 20", id)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var s canarySample
		if e := rows.Scan(&s.At, &s.Dimension, &s.Method, &s.Path, &s.CurrentBlocked, &s.CanaryBlocked, &s.CurrentRuleIDs, &s.CanaryRuleIDs); e != nil {
			return e
		}
		state.Samples = append(state.Samples, s)
	}
	return rows.Err()
}

// canaryComparisonState names whether the shadow can compare on this canary's
// window: the active policy and the pending revision must both inspect managed
// signatures for a sample to be possible.
func (a *App) canaryComparisonState(ctx context.Context, id, pendingRevision int64) (string, string, error) {
	var activeRaw, pendingRaw []byte
	if e := a.db.QueryRow(ctx, "SELECT p.spec,r.spec FROM policies p JOIN policy_revisions r ON r.policy_id=p.id AND r.revision=$2 WHERE p.id=$1", id, pendingRevision).Scan(&activeRaw, &pendingRaw); e != nil {
		return "", "", e
	}
	activeInspects, e := canaryRevisionInspects(activeRaw)
	if e != nil {
		return "", "", e
	}
	pendingInspects, e := canaryRevisionInspects(pendingRaw)
	if e != nil {
		return "", "", e
	}
	comparison, reason := canaryComparison(activeInspects, pendingInspects)
	return comparison, reason, nil
}

// canaryRevisionInspects reports whether a stored revision's effective
// managed-signature configuration inspects managed signatures. A revision
// whose effective mode is off never reaches the managed inspection, so a
// shadow on it records nothing.
func canaryRevisionInspects(raw []byte) (bool, error) {
	var spec policySpec
	if e := json.Unmarshal(raw, &spec); e != nil {
		return false, e
	}
	options, e := normalizeManagedSignatures(spec.ManagedSignatures)
	if e != nil {
		return false, e
	}
	options = effectiveManagedOptions(options, spec.Mode)
	return options.Mode != "off" && options.Mode != "", nil
}

// canaryComparison names whether the shadow can compare and which side is
// silent when it cannot, so an agent reading a zero summary can tell it from a
// window that compared traffic and found no differences.
func canaryComparison(activeInspects, pendingInspects bool) (comparison, reason string) {
	switch {
	case !activeInspects:
		return "inactive", "active_revision_inspects_nothing"
	case !pendingInspects:
		return "inactive", "pending_revision_inspects_nothing"
	default:
		return "active", ""
	}
}

// promoteDueCanaries advances every canary whose window ended and whose
// submit asked for automatic promotion. The refresh loop calls it once per
// pass; each promotion bumps config_version so the snapshot rebuilds.
func (a *App) promoteDueCanaries(ctx context.Context) {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return
	}
	defer rollbackConfigExport(ctx, tx)
	due := dueCanaries(ctx, tx)
	if len(due) == 0 {
		return
	}
	if _, e = tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return
	}
	for _, id := range due {
		if e := a.promoteCanary(ctx, tx, id, "auto"); e != nil {
			slog.Warn("canary auto-promotion failed", "policy_id", id, "error", e)
			continue
		}
	}
	if _, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return
	}
	if e = tx.Commit(ctx); e != nil {
		return
	}
}

// dueCanaries lists the policies whose auto-promote canaries' windows ended.
func dueCanaries(ctx context.Context, tx pgx.Tx) []int64 {
	rows, e := tx.Query(ctx, "SELECT DISTINCT policy_id FROM policy_canaries WHERE status='canary' AND auto_promote AND window_end<=now()")
	if e != nil {
		return nil
	}
	defer rows.Close()
	due := []int64{}
	for rows.Next() {
		var id int64
		if e := rows.Scan(&id); e == nil {
			due = append(due, id)
		}
	}
	return due
}

// canaryEditSpec normalizes and stores the edited spec for the pending
// revision, inheriting the prior spec's community selection defaults the
// same way a save does so a listed spec round-trips.
func (a *App) canaryEditSpec(ctx context.Context, tx pgx.Tx, input policySpecInput, raw []byte) ([]byte, error) {
	var prior policySpec
	if e := json.Unmarshal(raw, &prior); e != nil {
		return nil, e
	}
	inheritCommunityDefaults(&input, &prior)
	spec, e := a.normalizePolicy(ctx, tx, input, map[int64]policyRule{})
	if e != nil {
		return nil, e
	}
	if e := requireFutureExclusions(prior.ManagedSignatures.ScopedExclusions, spec.ManagedSignatures.ScopedExclusions); e != nil {
		return nil, e
	}
	return json.Marshal(spec)
}

// inheritCommunityDefaults fills a submit's community selection from the
// prior spec the same way a save does, so a canary round-trips a listed spec.
func inheritCommunityDefaults(input *policySpecInput, prior *policySpec) {
	if input.Community == nil && prior.Community != nil {
		input.Community = &policyCommunityInput{Enabled: prior.Community.Enabled, Mode: prior.Community.Mode, RuleIDs: []int64{}}
		for _, rule := range prior.Community.Rules {
			input.Community.RuleIDs = append(input.Community.RuleIDs, rule.RuleID)
		}
	}
	if input.Community != nil && input.Community.Mode == "" && prior.Community != nil {
		input.Community.Mode = prior.Community.Mode
	}
	if input.Community != nil && input.Community.UpdateMode == "" && prior.Community != nil {
		input.Community.UpdateMode = prior.Community.UpdateMode
	}
	if input.Community != nil && input.Community.Selection == "" && prior.Community != nil {
		if prior.Community.Selection != "" {
			input.Community.Selection = prior.Community.Selection
		} else if prior.Community.UpdateMode == "follow" {
			input.Community.Selection = "all"
		}
	}
}

// canaryPriorSpec locks the policy row, checks the expected revision and that
// no canary is already open, and returns the prior revision and its spec.
func canaryPriorSpec(ctx context.Context, tx pgx.Tx, id, expected int64) (int64, []byte, error) {
	var revision int64
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT revision,spec FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&revision, &raw); errors.Is(e, pgx.ErrNoRows) {
		return 0, nil, apiError{404, "policy not found"}
	} else if e != nil {
		return 0, nil, e
	}
	if revision != expected {
		return 0, nil, apiError{409, "policy changed; reload before canarying"}
	}
	if e := tx.QueryRow(ctx, "SELECT 1 FROM policy_canaries WHERE policy_id=$1 AND status='canary'", id).Scan(new(bool)); e == nil {
		return 0, nil, apiError{409, "a canary is already running for this policy"}
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return 0, nil, e
	}
	return revision, raw, nil
}
