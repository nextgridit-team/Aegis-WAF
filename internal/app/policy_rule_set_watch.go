package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// Opt-in rule set watching (#717). A policy can opt in to watching a newer
// bundled rule set beside the current one for a bounded window: the current
// set keeps protecting while the candidate set's managed-signature decision is
// compared on the same live requests. At the window end the policy switches
// automatically only when enough traffic was compared and the result is
// clean; otherwise the watch reports why and keeps or stops watching.

const (
	ruleSetWatchDefaultWindowMinutes = 60
	ruleSetWatchMaxWindowMinutes     = 1440
	ruleSetWatchDefaultMinCompared   = 20
	ruleSetWatchMaxMinCompared       = 1000000
	ruleSetWatchSampleCap            = 200
	ruleSetWatchAllowedClean         = "clean"
	ruleSetWatchAllowedExact         = "exact"
)

// policyRuleSetWatchCost states what watching a second set costs, measured by
// BenchmarkRuleSetWatchShadow and the engine measurements in docs/benchmarks.md.
type policyRuleSetWatchCost struct {
	PerRequestMilliseconds float64 `json:"per_request_ms"`
	EngineMemoryMiB        int     `json:"engine_memory_mib"`
}

// ruleSetWatchCost reports the measured cost of a shadowed second set: one
// extra inspection per watched request and a second compiled engine per
// watched policy when its configuration does not already exist on the replica.
var ruleSetWatchCost = policyRuleSetWatchCost{PerRequestMilliseconds: 0.95, EngineMemoryMiB: 25}

type ruleSetWatchSettings struct {
	Enabled             bool
	WindowMinutes       int
	MinComparedRequests int
	AllowedResult       string
	DisabledReason      string
}

type ruleSetWatchInput struct {
	Revision            int64  `json:"revision"`
	Enabled             bool   `json:"enabled"`
	WindowMinutes       *int   `json:"window_minutes,omitempty"`
	MinComparedRequests *int   `json:"min_compared_requests,omitempty"`
	AllowedResult       string `json:"allowed_result,omitempty"`
}

type policyRuleSetWatchRun struct {
	WatchID             int64      `json:"watch_id"`
	Status              string     `json:"status"`
	FromSetID           string     `json:"from_set_id"`
	FromVersion         string     `json:"from_version"`
	ToSetID             string     `json:"to_set_id"`
	ToVersion           string     `json:"to_version"`
	WindowMinutes       int        `json:"window_minutes"`
	MinComparedRequests int        `json:"min_compared_requests"`
	AllowedResult       string     `json:"allowed_result"`
	StartedAt           time.Time  `json:"started_at"`
	WindowEnd           time.Time  `json:"window_end"`
	DecidedAt           *time.Time `json:"decided_at,omitempty"`
	DecidedBy           string     `json:"decided_by,omitempty"`
	Compared            int64      `json:"compared"`
	NewlyBlocked        int64      `json:"newly_blocked"`
	NewlyAllowed        int64      `json:"newly_allowed"`
	WouldChange         int64      `json:"would_change"`
	Dropped             int64      `json:"dropped"`
	DecisionReason      string     `json:"decision_reason,omitempty"`
}

type policyRuleSetWatchView struct {
	Enabled             bool                   `json:"enabled"`
	WindowMinutes       int                    `json:"window_minutes"`
	MinComparedRequests int                    `json:"min_compared_requests"`
	AllowedResult       string                 `json:"allowed_result"`
	DisabledReason      string                 `json:"disabled_reason,omitempty"`
	Cost                policyRuleSetWatchCost `json:"cost"`
	State               string                 `json:"state"`
	Comparison          string                 `json:"comparison,omitempty"`
	ComparisonReason    string                 `json:"comparison_reason,omitempty"`
	Latest              *policyRuleSetWatchRun `json:"latest,omitempty"`
}

func defaultRuleSetWatchSettings() ruleSetWatchSettings {
	return ruleSetWatchSettings{WindowMinutes: ruleSetWatchDefaultWindowMinutes, MinComparedRequests: ruleSetWatchDefaultMinCompared, AllowedResult: ruleSetWatchAllowedClean}
}

// applyRuleSetWatchInput fills omitted fields from the base setting and takes
// the explicit ones.
func applyRuleSetWatchInput(base ruleSetWatchSettings, in ruleSetWatchInput) ruleSetWatchSettings {
	out := base
	out.Enabled = in.Enabled
	out.DisabledReason = ""
	if in.WindowMinutes != nil {
		out.WindowMinutes = *in.WindowMinutes
	}
	if in.MinComparedRequests != nil {
		out.MinComparedRequests = *in.MinComparedRequests
	}
	if in.AllowedResult != "" {
		out.AllowedResult = in.AllowedResult
	}
	return out
}

func validateRuleSetWatchSettings(settings ruleSetWatchSettings) error {
	if settings.WindowMinutes < 1 || settings.WindowMinutes > ruleSetWatchMaxWindowMinutes {
		return invalid(fmt.Sprintf("window_minutes must be between 1 and %d", ruleSetWatchMaxWindowMinutes))
	}
	if settings.MinComparedRequests < 1 || settings.MinComparedRequests > ruleSetWatchMaxMinCompared {
		return invalid(fmt.Sprintf("min_compared_requests must be between 1 and %d", ruleSetWatchMaxMinCompared))
	}
	if settings.AllowedResult != ruleSetWatchAllowedClean && settings.AllowedResult != ruleSetWatchAllowedExact {
		return invalid("allowed_result must be clean or exact")
	}
	return nil
}

// normalizeRuleSetWatchInput applies the input over the base setting and
// validates the bounds.
func normalizeRuleSetWatchInput(in ruleSetWatchInput, base ruleSetWatchSettings) (ruleSetWatchSettings, error) {
	out := applyRuleSetWatchInput(base, in)
	if e := validateRuleSetWatchSettings(out); e != nil {
		return out, e
	}
	return out, nil
}

type ruleSetWatchResult struct {
	Compared, NewlyBlocked, NewlyAllowed, WouldChange int64
	Dropped                                           int64
	MinCompared                                       int64
	AllowedResult                                     string
}

type ruleSetWatchDecision struct {
	Outcome string
	Reason  string
}

// decideRuleSetWatch decides what a finished watch window does from its
// grouped result. Too little traffic keeps watching; a newly blocked request
// or a request blocked today that would get through refuses the switch and
// names the counts; the exact result also refuses changed rule matches.
func decideRuleSetWatch(result ruleSetWatchResult) ruleSetWatchDecision {
	if result.Compared < result.MinCompared {
		return ruleSetWatchDecision{Outcome: "continue", Reason: fmt.Sprintf("Too little traffic: %d of %d compared requests; watching continues.", result.Compared, result.MinCompared)}
	}
	reasons := ruleSetWatchRefusals(result)
	if len(reasons) > 0 {
		reason := reasons[0]
		for _, part := range reasons[1:] {
			reason += "; " + part
		}
		return ruleSetWatchDecision{Outcome: "kept", Reason: fmt.Sprintf("Not switched: %s.", reason)}
	}
	return ruleSetWatchDecision{Outcome: "switch", Reason: fmt.Sprintf("No newly blocked or newly allowed request among %d compared requests.", result.Compared)}
}

func ruleSetWatchRefusals(result ruleSetWatchResult) []string {
	reasons := []string{}
	if result.Dropped > 0 {
		reasons = append(reasons, countPhrase(result.Dropped, "comparison was dropped before it could be counted", "comparisons were dropped before they could be counted"))
	}
	if result.NewlyBlocked > 0 {
		reasons = append(reasons, countPhrase(result.NewlyBlocked, "request would be newly blocked", "requests would be newly blocked"))
	}
	if result.NewlyAllowed > 0 {
		reasons = append(reasons, countPhrase(result.NewlyAllowed, "request blocked today would get through", "requests blocked today would get through"))
	}
	if result.AllowedResult == ruleSetWatchAllowedExact && result.WouldChange > 0 {
		reasons = append(reasons, countPhrase(result.WouldChange, "request would match a different rule set", "requests would match a different rule set"))
	}
	return reasons
}

func countPhrase(n int64, singular, plural string) string {
	word := plural
	if n == 1 {
		word = singular
	}
	return fmt.Sprintf("%d %s", n, word)
}

func policyRuleSetWatchSettingsExpr() string {
	return "coalesce((SELECT jsonb_build_object('enabled',ws.enabled,'window_minutes',ws.window_minutes,'min_compared_requests',ws.min_compared_requests,'allowed_result',ws.allowed_result,'disabled_reason',ws.disabled_reason) FROM policy_rule_set_watch_settings ws WHERE ws.policy_id=p.id),'null'::jsonb)"
}

func policyRuleSetWatchLatestExpr() string {
	return "coalesce((SELECT jsonb_build_object('watch_id',w.id,'status',w.status,'from_set_id',w.from_set_id,'from_version',w.from_version,'to_set_id',w.to_set_id,'to_version',w.to_version,'window_minutes',w.window_minutes,'min_compared_requests',w.min_compared_requests,'allowed_result',w.allowed_result,'started_at',w.started_at,'window_end',w.window_end,'decided_at',w.decided_at,'decided_by',w.decided_by,'compared',w.compared,'newly_blocked',w.newly_blocked,'newly_allowed',w.newly_allowed,'would_change',w.would_change,'dropped',w.dropped,'decision_reason',w.decision_reason) FROM policy_rule_set_watches w WHERE w.policy_id=p.id ORDER BY w.id DESC LIMIT 1),'null'::jsonb)"
}

type ruleSetWatchStoredSettings struct {
	Enabled             bool   `json:"enabled"`
	WindowMinutes       int    `json:"window_minutes"`
	MinComparedRequests int    `json:"min_compared_requests"`
	AllowedResult       string `json:"allowed_result"`
	DisabledReason      string `json:"disabled_reason"`
}

// buildRuleSetWatchView merges the stored setting and the latest watch run
// into the public policy object. A policy with neither has no object at all,
// so the default stays off and existing reads keep their shape.
func buildRuleSetWatchView(settingsRaw, latestRaw, specRaw []byte, bundled signatureSet) (*policyRuleSetWatchView, error) {
	hasSettings := len(settingsRaw) > 0 && string(settingsRaw) != "null"
	hasLatest := len(latestRaw) > 0 && string(latestRaw) != "null"
	if !hasSettings && !hasLatest {
		return nil, nil
	}
	settings := defaultRuleSetWatchSettings()
	if hasSettings {
		var stored ruleSetWatchStoredSettings
		if e := json.Unmarshal(settingsRaw, &stored); e != nil {
			return nil, e
		}
		settings = ruleSetWatchSettings(stored)
	}
	view := &policyRuleSetWatchView{
		Enabled: settings.Enabled, WindowMinutes: settings.WindowMinutes, MinComparedRequests: settings.MinComparedRequests,
		AllowedResult: settings.AllowedResult, DisabledReason: settings.DisabledReason, Cost: ruleSetWatchCost,
	}
	if hasLatest {
		if e := view.attachLatestRun(latestRaw, specRaw, bundled); e != nil {
			return nil, e
		}
	}
	view.State = view.watchState()
	return view, nil
}

func (v *policyRuleSetWatchView) attachLatestRun(latestRaw, specRaw []byte, bundled signatureSet) error {
	var run policyRuleSetWatchRun
	if e := json.Unmarshal(latestRaw, &run); e != nil {
		return e
	}
	v.Latest = &run
	if run.Status != "watching" || len(specRaw) == 0 {
		return nil
	}
	comparison, reason, e := ruleSetWatchComparison(specRaw, bundled)
	if e != nil {
		return e
	}
	v.Comparison, v.ComparisonReason = comparison, reason
	return nil
}

func defaultPolicyRuleSetWatchView() *policyRuleSetWatchView {
	settings := defaultRuleSetWatchSettings()
	return &policyRuleSetWatchView{WindowMinutes: settings.WindowMinutes, MinComparedRequests: settings.MinComparedRequests, AllowedResult: settings.AllowedResult, Cost: ruleSetWatchCost, State: "off"}
}

func (v *policyRuleSetWatchView) watchState() string {
	if v.Latest != nil && v.Latest.Status == "watching" {
		return "watching"
	}
	if !v.Enabled && v.DisabledReason == "rolled_back" {
		return "stopped"
	}
	if state, ok := ruleSetWatchFinishedState(v.Latest); ok {
		return state
	}
	if v.Enabled {
		return "waiting"
	}
	if v.Latest != nil && v.Latest.Status == "cancelled" {
		return "stopped"
	}
	return "off"
}

func ruleSetWatchFinishedState(latest *policyRuleSetWatchRun) (string, bool) {
	if latest == nil {
		return "", false
	}
	switch latest.Status {
	case "kept":
		return "kept", true
	case "switched":
		return "switched", true
	}
	return "", false
}

// ruleSetWatchComparison names whether the shadow can compare live requests:
// the active policy and the candidate spec must both inspect managed
// signatures. A zero summary under an inactive comparison is not a clean
// result.
func ruleSetWatchComparison(specRaw []byte, bundled signatureSet) (string, string, error) {
	var spec policySpec
	if e := json.Unmarshal(specRaw, &spec); e != nil {
		return "", "", e
	}
	activeInspects, e := policySpecInspects(spec)
	if e != nil {
		return "", "", e
	}
	candidate, _ := policyRuleSetCandidate(spec, bundled)
	pendingInspects, e := policySpecInspects(candidate)
	if e != nil {
		return "", "", e
	}
	comparison, reason := canaryComparison(activeInspects, pendingInspects)
	return comparison, reason, nil
}

func policySpecInspects(spec policySpec) (bool, error) {
	options, e := normalizeManagedSignatures(spec.ManagedSignatures)
	if e != nil {
		return false, e
	}
	options = effectiveManagedOptions(options, spec.Mode)
	return options.Mode != "off" && options.Mode != "", nil
}

// readRuleSetWatchView loads the public watch object for one policy. A policy
// with no setting and no run returns nil.
func (a *App) readRuleSetWatchView(ctx context.Context, id int64) (*policyRuleSetWatchView, error) {
	var specRaw, settingsRaw, latestRaw []byte
	e := a.db.QueryRow(ctx, "SELECT p.spec,"+policyRuleSetWatchSettingsExpr()+","+policyRuleSetWatchLatestExpr()+" FROM policies p WHERE p.id=$1", id).Scan(&specRaw, &settingsRaw, &latestRaw)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, apiError{404, "policy not found"}
	}
	if e != nil {
		return nil, e
	}
	bundled, e := bundledSignatureSet()
	if e != nil {
		return nil, e
	}
	return buildRuleSetWatchView(settingsRaw, latestRaw, specRaw, bundled)
}

func readRuleSetWatchSettings(ctx context.Context, tx pgx.Tx, id int64) (ruleSetWatchSettings, bool, error) {
	var stored ruleSetWatchStoredSettings
	e := tx.QueryRow(ctx, "SELECT enabled,window_minutes,min_compared_requests,allowed_result,disabled_reason FROM policy_rule_set_watch_settings WHERE policy_id=$1", id).Scan(&stored.Enabled, &stored.WindowMinutes, &stored.MinComparedRequests, &stored.AllowedResult, &stored.DisabledReason)
	if errors.Is(e, pgx.ErrNoRows) {
		return ruleSetWatchSettings{}, false, nil
	}
	if e != nil {
		return ruleSetWatchSettings{}, false, e
	}
	return ruleSetWatchSettings(stored), true, nil
}

func saveRuleSetWatchSettings(ctx context.Context, tx pgx.Tx, id int64, settings ruleSetWatchSettings, actor string) error {
	_, e := tx.Exec(ctx, "INSERT INTO policy_rule_set_watch_settings(policy_id,enabled,window_minutes,min_compared_requests,allowed_result,disabled_reason,updated_at,updated_by) VALUES($1,$2,$3,$4,$5,$6,now(),$7) ON CONFLICT(policy_id) DO UPDATE SET enabled=EXCLUDED.enabled,window_minutes=EXCLUDED.window_minutes,min_compared_requests=EXCLUDED.min_compared_requests,allowed_result=EXCLUDED.allowed_result,disabled_reason=EXCLUDED.disabled_reason,updated_at=now(),updated_by=EXCLUDED.updated_by", id, settings.Enabled, settings.WindowMinutes, settings.MinComparedRequests, settings.AllowedResult, settings.DisabledReason, actor)
	return e
}

type ruleSetWatchStart struct {
	PolicyID int64
	Plan     policyRuleSetPlan
	Settings ruleSetWatchSettings
	Actor    string
}

// startRuleSetWatchTx opens one watch row for a policy whose current set is
// older than the bundled set. The bundled set row is ensured first so the
// snapshot can resolve the candidate engine like any stored set.
func startRuleSetWatchTx(ctx context.Context, tx pgx.Tx, start ruleSetWatchStart) error {
	set, inserted, e := insertBundledSignatureSetRow(ctx, tx)
	if e != nil {
		return e
	}
	if inserted {
		if e := audit(ctx, tx, start.Actor, "signature_set.loaded", set.ID); e != nil {
			return e
		}
	}
	var watchID int64
	e = tx.QueryRow(ctx, "INSERT INTO policy_rule_set_watches(policy_id,from_set_id,from_version,to_set_id,to_version,window_minutes,min_compared_requests,allowed_result,window_end,actor) VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+($6::int*interval '1 minute'),$9) RETURNING id", start.PolicyID, start.Plan.Ref.SetID, start.Plan.Ref.Version, set.ID, set.Version, start.Settings.WindowMinutes, start.Settings.MinComparedRequests, start.Settings.AllowedResult, start.Actor).Scan(&watchID)
	if e != nil {
		return e
	}
	detail := fmt.Sprintf("%d from=%s to=%s window=%dm min=%d result=%s", start.PolicyID, start.Plan.Ref.SetID, set.ID, start.Settings.WindowMinutes, start.Settings.MinComparedRequests, start.Settings.AllowedResult)
	return audit(ctx, tx, start.Actor, "policy.rule_set_watch_started", detail)
}

// policyRuleSetWatchHandler serves PUT /api/policies/{id}/rule-set-watch.
// Administrator-session only, like the canary routes.
func (a *App) policyRuleSetWatchHandler(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var input ruleSetWatchInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	ctx := r.Context()
	var view *policyRuleSetWatchView
	e = a.change(ctx, func(tx pgx.Tx) error {
		var e error
		view, e = a.saveRuleSetWatchSettingTx(ctx, tx, id, input, i.Username)
		return e
	})
	if e != nil {
		return e
	}
	if view == nil {
		view = defaultPolicyRuleSetWatchView()
	}
	respond(w, 200, view)
	return nil
}

func loadRuleSetWatchPolicyForUpdate(ctx context.Context, tx pgx.Tx, id, expectedRevision int64) error {
	var revision int64
	e := tx.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1 FOR UPDATE", id).Scan(&revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{404, "policy not found"}
	}
	if e != nil {
		return e
	}
	if revision != expectedRevision {
		return apiError{409, "policy changed; reload before changing the watch setting"}
	}
	return nil
}

func (a *App) prepareRuleSetWatchPlan(ctx context.Context, tx pgx.Tx, id int64) (policyRuleSetPlan, error) {
	plan, e := a.loadRuleSetPlan(ctx, tx, id)
	if e != nil {
		return plan, e
	}
	if plan.Notice != nil && plan.Notice.NeedsReview {
		return plan, apiError{409, plan.Notice.ReviewReason}
	}
	return plan, nil
}

func (a *App) saveRuleSetWatchSettingTx(ctx context.Context, tx pgx.Tx, id int64, input ruleSetWatchInput, actor string) (*policyRuleSetWatchView, error) {
	if e := loadRuleSetWatchPolicyForUpdate(ctx, tx, id, input.Revision); e != nil {
		return nil, e
	}
	prior, hasPrior, e := readRuleSetWatchSettings(ctx, tx, id)
	if e != nil {
		return nil, e
	}
	base := defaultRuleSetWatchSettings()
	if hasPrior {
		base = prior
	}
	settings, e := normalizeRuleSetWatchInput(input, base)
	if e != nil {
		return nil, e
	}
	plan := policyRuleSetPlan{}
	if settings.Enabled {
		if plan, e = a.prepareRuleSetWatchPlan(ctx, tx, id); e != nil {
			return nil, e
		}
	}
	if e := saveRuleSetWatchSettings(ctx, tx, id, settings, actor); e != nil {
		return nil, e
	}
	if e := a.applyRuleSetWatchSettingTx(ctx, tx, ruleSetWatchSettingApply{PolicyID: id, Settings: settings, Plan: plan, Actor: actor}); e != nil {
		return nil, e
	}
	return a.ruleSetWatchViewInTx(ctx, tx, id)
}

type ruleSetWatchSettingApply struct {
	PolicyID int64
	Settings ruleSetWatchSettings
	Plan     policyRuleSetPlan
	Actor    string
}

func (a *App) applyRuleSetWatchSettingTx(ctx context.Context, tx pgx.Tx, apply ruleSetWatchSettingApply) error {
	if !apply.Settings.Enabled {
		return stopRuleSetWatchTx(ctx, tx, apply.PolicyID, apply.Actor)
	}
	var openID int64
	e := tx.QueryRow(ctx, "SELECT id FROM policy_rule_set_watches WHERE policy_id=$1 AND status='watching' FOR UPDATE", apply.PolicyID).Scan(&openID)
	if e == nil {
		_, e = tx.Exec(ctx, "UPDATE policy_rule_set_watches SET window_minutes=$2,min_compared_requests=$3,allowed_result=$4,window_end=now()+($2::int*interval '1 minute') WHERE id=$1", openID, apply.Settings.WindowMinutes, apply.Settings.MinComparedRequests, apply.Settings.AllowedResult)
		return e
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	if apply.Plan.Notice == nil || !apply.Plan.Notice.SwitchAvailable {
		return audit(ctx, tx, apply.Actor, "policy.rule_set_watch_enabled", strconv.FormatInt(apply.PolicyID, 10))
	}
	return startRuleSetWatchTx(ctx, tx, ruleSetWatchStart{PolicyID: apply.PolicyID, Plan: apply.Plan, Settings: apply.Settings, Actor: apply.Actor})
}

func stopRuleSetWatchTx(ctx context.Context, tx pgx.Tx, id int64, actor string) error {
	tag, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET status='cancelled',decided_at=now(),decided_by=$2,decision_reason='Stopped by operator' WHERE policy_id=$1 AND status='watching'", id, actor)
	if e != nil {
		return e
	}
	if tag.RowsAffected() > 0 {
		return audit(ctx, tx, actor, "policy.rule_set_watch_stopped", strconv.FormatInt(id, 10))
	}
	return nil
}

func (a *App) ruleSetWatchViewInTx(ctx context.Context, tx pgx.Tx, id int64) (*policyRuleSetWatchView, error) {
	var specRaw, settingsRaw, latestRaw []byte
	if e := tx.QueryRow(ctx, "SELECT p.spec,"+policyRuleSetWatchSettingsExpr()+","+policyRuleSetWatchLatestExpr()+" FROM policies p WHERE p.id=$1", id).Scan(&specRaw, &settingsRaw, &latestRaw); e != nil {
		return nil, e
	}
	bundled, e := bundledSignatureSet()
	if e != nil {
		return nil, e
	}
	return buildRuleSetWatchView(settingsRaw, latestRaw, specRaw, bundled)
}

// ruleSetWatchStateHandler serves GET /api/policies/{id}/rule-set-watch.
func (a *App) ruleSetWatchStateHandler(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	view, e := a.readRuleSetWatchView(r.Context(), id)
	if e != nil {
		return e
	}
	if view == nil {
		view = defaultPolicyRuleSetWatchView()
	}
	respond(w, 200, view)
	return nil
}

type ruleSetWatchRow struct {
	WatchID             int64
	PolicyID            int64
	FromSetID           string
	ToSetID             string
	WindowMinutes       int
	MinComparedRequests int
	AllowedResult       string
	Compared            int64
	NewlyBlocked        int64
	NewlyAllowed        int64
	WouldChange         int64
	Dropped             int64
}

// advanceRuleSetWatches runs once per background refresh pass: it decides
// watches whose window ended and starts watches whose opt-in is on when a
// newer bundled set appears. Every change bumps config_version so the
// snapshot reloads the shadows. The decision waits for the recorder first: a
// comparison still buffered when the window ends must be counted, and a pass
// that cannot confirm the buffer leaves the decision to the next pass.
func (a *App) advanceRuleSetWatches(ctx context.Context) {
	if !a.ruleSetWatchRecorder.flush(ctx) {
		slog.Warn("rule set watch decision pass skipped: buffered comparisons not confirmed")
		return
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return
	}
	defer rollbackConfigExport(ctx, tx)
	if _, e = tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return
	}
	changed, e := a.runRuleSetWatchPass(ctx, tx)
	if e != nil || !changed {
		return
	}
	if _, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return
	}
	if e = tx.Commit(ctx); e != nil {
		slog.Warn("rule set watch pass commit failed", "error", e)
	}
}

// runRuleSetWatchPass decides due watches and starts opted-in ones inside the
// locked configuration transaction, reporting whether anything changed.
func (a *App) runRuleSetWatchPass(ctx context.Context, tx pgx.Tx) (bool, error) {
	changed, e := a.decideDueRuleSetWatches(ctx, tx)
	if e != nil {
		slog.Warn("rule set watch decision pass failed", "error", e)
		return false, e
	}
	started, e := a.startAutoRuleSetWatches(ctx, tx)
	if e != nil {
		slog.Warn("rule set watch start pass failed", "error", e)
		return changed, e
	}
	return changed || started, nil
}

func (a *App) decideDueRuleSetWatches(ctx context.Context, tx pgx.Tx) (bool, error) {
	rows, e := tx.Query(ctx, "SELECT id,policy_id,from_set_id,to_set_id,window_minutes,min_compared_requests,allowed_result,compared,newly_blocked,newly_allowed,would_change,dropped FROM policy_rule_set_watches WHERE status='watching' AND window_end<=now() ORDER BY id FOR UPDATE")
	if e != nil {
		return false, e
	}
	due, e := scanDueRuleSetWatches(rows)
	rows.Close()
	if e != nil {
		return false, e
	}
	changed := false
	for _, row := range due {
		ok, e := a.decideRuleSetWatchRow(ctx, tx, row)
		if e != nil {
			return changed, e
		}
		changed = changed || ok
	}
	return changed, nil
}

func scanDueRuleSetWatches(rows pgx.Rows) ([]ruleSetWatchRow, error) {
	due := []ruleSetWatchRow{}
	for rows.Next() {
		var row ruleSetWatchRow
		if e := rows.Scan(&row.WatchID, &row.PolicyID, &row.FromSetID, &row.ToSetID, &row.WindowMinutes, &row.MinComparedRequests, &row.AllowedResult, &row.Compared, &row.NewlyBlocked, &row.NewlyAllowed, &row.WouldChange, &row.Dropped); e != nil {
			return nil, e
		}
		due = append(due, row)
	}
	if e := rows.Err(); e != nil {
		return nil, e
	}
	return due, nil
}

func (a *App) decideRuleSetWatchRow(ctx context.Context, tx pgx.Tx, row ruleSetWatchRow) (bool, error) {
	plan, e := a.loadRuleSetPlan(ctx, tx, row.PolicyID)
	if e != nil {
		return false, e
	}
	if plan.Ref.SetID != row.FromSetID || plan.Notice == nil || !plan.Notice.SwitchAvailable {
		if e := cancelRuleSetWatchTx(ctx, tx, row.WatchID, "system", "Policy changed while watching"); e != nil {
			return false, e
		}
		return true, audit(ctx, tx, "system", "policy.rule_set_watch_stopped", strconv.FormatInt(row.PolicyID, 10))
	}
	decision := decideRuleSetWatch(ruleSetWatchResult{Compared: row.Compared, NewlyBlocked: row.NewlyBlocked, NewlyAllowed: row.NewlyAllowed, WouldChange: row.WouldChange, Dropped: row.Dropped, MinCompared: int64(row.MinComparedRequests), AllowedResult: row.AllowedResult})
	switch decision.Outcome {
	case "continue":
		if _, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET window_end=now()+($2::int*interval '1 minute'),decision_reason=$3 WHERE id=$1", row.WatchID, row.WindowMinutes, decision.Reason); e != nil {
			return false, e
		}
		return true, audit(ctx, tx, "system", "policy.rule_set_watch_continued", fmt.Sprintf("%d watch=%d compared=%d minimum=%d", row.PolicyID, row.WatchID, row.Compared, row.MinComparedRequests))
	case "kept":
		if _, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET status='kept',decided_at=now(),decided_by='system',decision_reason=$2 WHERE id=$1", row.WatchID, decision.Reason); e != nil {
			return false, e
		}
		return true, audit(ctx, tx, "system", "policy.rule_set_watch_kept", fmt.Sprintf("%d watch=%d compared=%d newly_blocked=%d newly_allowed=%d would_change=%d dropped=%d", row.PolicyID, row.WatchID, row.Compared, row.NewlyBlocked, row.NewlyAllowed, row.WouldChange, row.Dropped))
	}
	return a.switchAfterRuleSetWatch(ctx, tx, row, decision.Reason)
}

func cancelRuleSetWatchTx(ctx context.Context, tx pgx.Tx, watchID int64, actor, reason string) error {
	_, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET status='cancelled',decided_at=now(),decided_by=$2,decision_reason=$3 WHERE id=$1", watchID, actor, reason)
	return e
}

func (a *App) switchAfterRuleSetWatch(ctx context.Context, tx pgx.Tx, row ruleSetWatchRow, reason string) (bool, error) {
	var revision int64
	if e := tx.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1", row.PolicyID).Scan(&revision); e != nil {
		return false, e
	}
	req := ruleSetChangeRequest{ID: row.PolicyID, Revision: revision, Actor: identity{Username: "system"}}
	state, e := a.loadRuleSetSwitchState(ctx, tx, req)
	if e != nil {
		return false, e
	}
	if _, e := a.applyRuleSetSwitch(ctx, tx, req, state); e != nil {
		return false, e
	}
	if _, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET status='switched',decided_at=now(),decided_by='system',decision_reason=$2 WHERE id=$1", row.WatchID, reason); e != nil {
		return false, e
	}
	return true, audit(ctx, tx, "system", "policy.rule_set_watch_switched", fmt.Sprintf("%d watch=%d from=%s to=%s compared=%d", row.PolicyID, row.WatchID, row.FromSetID, row.ToSetID, row.Compared))
}

type ruleSetWatchStartCandidate struct {
	PolicyID int64
	SpecRaw  []byte
	Ref      policyRuleSetRef
	Settings ruleSetWatchSettings
}

func (a *App) startAutoRuleSetWatches(ctx context.Context, tx pgx.Tx) (bool, error) {
	bundled, e := bundledSignatureSet()
	if e != nil {
		return false, e
	}
	candidates, e := loadAutoRuleSetWatchCandidates(ctx, tx)
	if e != nil {
		return false, e
	}
	changed := false
	for _, item := range candidates {
		started, e := a.startAutoRuleSetWatch(ctx, tx, item, bundled)
		if e != nil {
			return changed, e
		}
		changed = changed || started
	}
	return changed, nil
}

func loadAutoRuleSetWatchCandidates(ctx context.Context, tx pgx.Tx) ([]ruleSetWatchStartCandidate, error) {
	rows, e := tx.Query(ctx, "SELECT p.id,p.spec,s.id,s.name,s.version,s.curation,ws.window_minutes,ws.min_compared_requests,ws.allowed_result FROM policy_rule_set_watch_settings ws JOIN policies p ON p.id=ws.policy_id LEFT JOIN signature_sets s ON s.id=p.spec->'managed_signatures'->>'set_id' WHERE ws.enabled ORDER BY p.id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	candidates := []ruleSetWatchStartCandidate{}
	for rows.Next() {
		var item ruleSetWatchStartCandidate
		var setID, setName, setVersion string
		var curationRaw []byte
		if e := rows.Scan(&item.PolicyID, &item.SpecRaw, &setID, &setName, &setVersion, &curationRaw, &item.Settings.WindowMinutes, &item.Settings.MinComparedRequests, &item.Settings.AllowedResult); e != nil {
			return nil, e
		}
		item.Ref = decodeRuleSetRef(setID, setName, setVersion, curationRaw)
		candidates = append(candidates, item)
	}
	return candidates, rows.Err()
}

func (a *App) startAutoRuleSetWatch(ctx context.Context, tx pgx.Tx, item ruleSetWatchStartCandidate, bundled signatureSet) (bool, error) {
	notice := policyRuleSetNotice(item.Ref, bundled)
	if notice == nil || !notice.SwitchAvailable {
		return false, nil
	}
	skip, e := ruleSetWatchAutoStartSkipped(ctx, tx, item.PolicyID, bundled.ID)
	if e != nil {
		return false, e
	}
	if skip {
		return false, nil
	}
	plan, e := a.loadRuleSetPlan(ctx, tx, item.PolicyID)
	if e != nil {
		return false, e
	}
	if plan.Notice == nil || !plan.Notice.SwitchAvailable {
		return false, nil
	}
	if e := startRuleSetWatchTx(ctx, tx, ruleSetWatchStart{PolicyID: item.PolicyID, Plan: plan, Settings: item.Settings, Actor: "system"}); e != nil {
		return false, e
	}
	return true, nil
}

// ruleSetWatchAutoStartSkipped holds off when a watch is already open or when
// the same target set already watched and did not switch: a refused result is
// reported once and is not retried automatically for that set.
func ruleSetWatchAutoStartSkipped(ctx context.Context, tx pgx.Tx, policyID int64, targetSetID string) (bool, error) {
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM policy_rule_set_watches WHERE policy_id=$1 AND (status='watching' OR (status='kept' AND to_set_id=$2)))", policyID, targetSetID).Scan(&exists); e != nil {
		return false, e
	}
	return exists, nil
}

// policyRuleSetWatchAfterRollback turns automatic switching off after someone
// goes back to the previous set, until the setting is turned on again. Only a
// setting that was on is changed: one the operator already turned off stays
// off and keeps no rollback reason.
func policyRuleSetWatchAfterRollback(ctx context.Context, tx pgx.Tx, policyID int64, actor string) error {
	tag, e := tx.Exec(ctx, "UPDATE policy_rule_set_watch_settings SET enabled=false,disabled_reason='rolled_back',updated_at=now(),updated_by=$2 WHERE policy_id=$1 AND enabled", policyID, actor)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	stopped, e := tx.Exec(ctx, "UPDATE policy_rule_set_watches SET status='cancelled',decided_at=now(),decided_by=$2,decision_reason='Returned to the previous rule set' WHERE policy_id=$1 AND status='watching'", policyID, actor)
	if e != nil {
		return e
	}
	if stopped.RowsAffected() > 0 {
		if e := audit(ctx, tx, actor, "policy.rule_set_watch_stopped", strconv.FormatInt(policyID, 10)); e != nil {
			return e
		}
	}
	return audit(ctx, tx, actor, "policy.rule_set_watch_disabled", strconv.FormatInt(policyID, 10))
}
