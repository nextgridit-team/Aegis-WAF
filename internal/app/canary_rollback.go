package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// The automatic rollback trigger (issue #356, stage 2 of #225). A canary
// records the baseline routes of the applications the policy is assigned to:
// the routes with steady normal traffic in the hour before the canary
// started. While the canary is open and for the watch window after its
// promotion, the background loop compares the 403 and 5xx rates of those
// routes over the latest five minutes with their baseline rates. A rate past
// the configured multiple rolls the edit back with no operator action: the
// canary closes as rolled_back, a promoted edit is restored to the prior
// revision exactly, and the rollback's trigger, rates, routes and revision
// IDs are written to the audit trail and onto the canary row.

const (
	// canaryDefaultRollbackMultiple is how many times the baseline rate a
	// route's 403 or 5xx rate may reach before the edit rolls back when the
	// submit names no multiple.
	canaryDefaultRollbackMultiple = 3.0
	// canaryMaxRollbackMultiple bounds the multiple a submit can ask for.
	canaryMaxRollbackMultiple = 100.0
	// canaryDefaultWatchMinutes is the post-promotion watch when the submit
	// names no watch.
	canaryDefaultWatchMinutes = 30
	// canaryMaxWatchMinutes bounds the post-promotion watch.
	canaryMaxWatchMinutes = 1440
	// canaryBaselineLookback is the hour before a canary starts its
	// baseline rates describe.
	canaryBaselineLookback = time.Hour
	// canaryBaselineMinRequests is the traffic a route needs in the baseline
	// hour to count as a baseline route with steady normal traffic.
	canaryBaselineMinRequests = 20
	// canaryBaselineRoutesPerSite bounds the baseline routes kept per
	// application, busiest first, so the stored baseline stays small.
	canaryBaselineRoutesPerSite = 50
	// canaryCurrentWindow is how far back the watched rates look.
	canaryCurrentWindow = 5 * time.Minute
	// canaryTriggerMinRequests is the traffic a baseline route needs in the
	// current window before its rate is compared: a handful of requests
	// cannot make a rate.
	canaryTriggerMinRequests = 5
	// canaryRollbackRoutesInDetail bounds the offending routes named in one
	// rollback detail.
	canaryRollbackRoutesInDetail = 10
	// canaryBaselineCaptureTimeout bounds the baseline query at submit.
	canaryBaselineCaptureTimeout = 10 * time.Second
	// canaryRollbackCheckEvery is how often the background loop evaluates
	// the trigger. The evaluation reads recent access rows, so it runs less
	// often than the two-second refresh tick.
	canaryRollbackCheckEvery = 15 * time.Second
	// canaryTrigger403 and canaryTrigger5xx name the two triggers.
	canaryTrigger403 = "403_rate"
	canaryTrigger5xx = "5xx_rate"
)

// canaryBaselineRoute is one baseline route: an application's path class
// with steady normal traffic in the hour before the canary started, and its
// baseline counts.
type canaryBaselineRoute struct {
	SiteID    int64  `json:"site_id"`
	Route     string `json:"route"`
	Requests  int64  `json:"requests"`
	Status403 int64  `json:"status_403"`
	Status5xx int64  `json:"status_5xx"`
}

// canaryRollbackRoute is one offending route named in a rollback: its
// baseline and current rates and counts for the trigger that fired.
type canaryRollbackRoute struct {
	SiteID           int64   `json:"site_id"`
	Route            string  `json:"route"`
	BaselineRate     float64 `json:"baseline_rate"`
	CurrentRate      float64 `json:"current_rate"`
	BaselineRequests int64   `json:"baseline_requests"`
	CurrentRequests  int64   `json:"current_requests"`
	BaselineErrors   int64   `json:"baseline_errors"`
	Errors           int64   `json:"errors"`
}

// canaryRollbackDetail is what a rollback records on the canary row and in
// the audit event's detail: the trigger, the multiple, the rates and routes
// that tripped it, and the revision IDs involved.
type canaryRollbackDetail struct {
	Trigger          string                `json:"trigger"`
	Multiple         float64               `json:"multiple"`
	PriorRevision    int64                 `json:"prior_revision"`
	PendingRevision  int64                 `json:"pending_revision"`
	RestoredRevision int64                 `json:"restored_revision"`
	Restored         bool                  `json:"restored"`
	Routes           []canaryRollbackRoute `json:"routes"`
}

// canaryRouteKey names one application route.
type canaryRouteKey struct {
	SiteID int64
	Route  string
}

// canaryRouteCounts is one route's request, 403 and 5xx counts in a window.
type canaryRouteCounts struct {
	Requests  int64
	Status403 int64
	Status5xx int64
}

// canaryWatchCandidate is one row the background check evaluates: an open
// canary, or a promoted one inside its post-promotion watch.
type canaryWatchCandidate struct {
	ID              int64
	PolicyID        int64
	PriorRevision   int64
	PendingRevision int64
	Status          string
	StartedAt       time.Time
	PromotedAt      *time.Time
	Multiple        float64
	Sites           []int64
	Baseline        []byte
	BaselineError   string
}

// canaryRollbackSettings reads the rollback multiple and post-promotion
// watch a submit names, applying the defaults and bounds.
func canaryRollbackSettings(multipleRaw, watchRaw json.Number) (float64, int, error) {
	multiple, e := canaryRollbackMultiple(multipleRaw)
	if e != nil {
		return 0, 0, e
	}
	watch, e := canaryRollbackWatch(watchRaw)
	if e != nil {
		return 0, 0, e
	}
	return multiple, watch, nil
}

// canaryRollbackMultiple validates the configured multiple of the baseline
// rate: greater than 1 and at most canaryMaxRollbackMultiple.
func canaryRollbackMultiple(raw json.Number) (float64, error) {
	if raw == "" {
		return canaryDefaultRollbackMultiple, nil
	}
	multiple, e := strconv.ParseFloat(raw.String(), 64)
	if e != nil || math.IsNaN(multiple) || math.IsInf(multiple, 0) || multiple <= 1 || multiple > canaryMaxRollbackMultiple {
		return 0, apiError{400, "rollback_multiple must be greater than 1 and at most 100"}
	}
	return multiple, nil
}

// canaryRollbackWatch validates the post-promotion watch window in minutes.
func canaryRollbackWatch(raw json.Number) (int, error) {
	if raw == "" {
		return canaryDefaultWatchMinutes, nil
	}
	minutes, e := raw.Int64()
	if e != nil || minutes < 1 {
		return 0, apiError{400, "rollback_watch_minutes must be a whole number of minutes of at least 1"}
	}
	if minutes > canaryMaxWatchMinutes {
		return 0, apiError{400, "rollback_watch_minutes exceeds the maximum of 1440"}
	}
	return int(minutes), nil
}

// ensureCanaryBaseline captures and stores a canary's baseline routes. A
// failed capture is recorded on the row so the canary state reports the
// trigger unavailable instead of silently watching nothing.
func (a *App) ensureCanaryBaseline(ctx context.Context, canaryID int64, sites []int64, started time.Time) {
	if e := a.captureCanaryBaseline(ctx, canaryID, sites, started); e != nil {
		slog.Warn("canary baseline capture failed", "canary_id", canaryID, "error", e)
		a.recordCanaryBaselineError(ctx, canaryID, e)
	}
}

// captureCanaryBaseline reads each assigned application's baseline routes
// from the hour before the canary started and stores them on the canary row.
func (a *App) captureCanaryBaseline(ctx context.Context, canaryID int64, sites []int64, started time.Time) error {
	captureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), canaryBaselineCaptureTimeout)
	defer cancel()
	routes := []canaryBaselineRoute{}
	from := started.Add(-canaryBaselineLookback)
	for _, site := range sites {
		found, e := a.canaryBaselineRoutes(captureCtx, site, from, started)
		if e != nil {
			return e
		}
		routes = append(routes, found...)
	}
	raw, e := json.Marshal(routes)
	if e != nil {
		return e
	}
	_, e = a.db.Exec(captureCtx, "UPDATE policy_canaries SET baseline=$2,baseline_error='' WHERE id=$1 AND baseline IS NULL", canaryID, raw)
	return e
}

// canaryBaselineRoutes reads one application's baseline routes: path classes
// with at least canaryBaselineMinRequests requests in the window, busiest
// first and bounded to canaryBaselineRoutesPerSite.
func (a *App) canaryBaselineRoutes(ctx context.Context, site int64, from, to time.Time) ([]canaryBaselineRoute, error) {
	rows, e := a.db.Query(ctx, `SELECT site_id,path_class,count(*),
		count(*) FILTER (WHERE status=403),
		count(*) FILTER (WHERE status>=500)
		FROM access_logs
		WHERE site_id=$1 AND at>=$2 AND at<$3 AND path_class<>''
		GROUP BY site_id,path_class
		HAVING count(*)>=$4
		ORDER BY count(*) DESC, path_class
		LIMIT $5`, site, from, to, canaryBaselineMinRequests, canaryBaselineRoutesPerSite)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	routes := []canaryBaselineRoute{}
	for rows.Next() {
		var route canaryBaselineRoute
		if e := rows.Scan(&route.SiteID, &route.Route, &route.Requests, &route.Status403, &route.Status5xx); e != nil {
			return nil, e
		}
		routes = append(routes, route)
	}
	return routes, rows.Err()
}

// recordCanaryBaselineError stores a failed baseline capture on the canary
// row. It runs on a fresh short context: the capture may have failed because
// its own context ended.
func (a *App) recordCanaryBaselineError(ctx context.Context, canaryID int64, cause error) {
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	message := truncateUTF8(cause.Error(), 300)
	if _, e := a.db.Exec(recordCtx, "UPDATE policy_canaries SET baseline_error=$2 WHERE id=$1 AND baseline IS NULL", canaryID, message); e != nil {
		slog.Warn("canary baseline failure not recorded", "canary_id", canaryID, "error", e)
	}
}

// canaryRollbackCheckDue reports whether the background loop may run the
// trigger evaluation now, recording the time when it may. It keeps the
// recent-traffic query off most refresh ticks.
func (a *App) canaryRollbackCheckDue(now time.Time) bool {
	last := a.canaryRollbackChecked.Load()
	if last != 0 && now.UnixNano()-last < int64(canaryRollbackCheckEvery) {
		return false
	}
	return a.canaryRollbackChecked.CompareAndSwap(last, now.UnixNano())
}

// rollbackTriggeredCanaries evaluates every watched canary once: an open
// canary, or a promoted one inside its post-promotion watch. One canary's
// failure is logged and does not stop the others.
func (a *App) rollbackTriggeredCanaries(ctx context.Context) {
	candidates, e := a.canaryWatchCandidates(ctx)
	if e != nil {
		slog.Warn("canary rollback check unavailable", "error", e)
		return
	}
	for _, candidate := range candidates {
		if e := a.checkCanaryRollback(ctx, candidate); e != nil {
			slog.Warn("canary rollback check failed", "policy_id", candidate.PolicyID, "error", e)
		}
	}
}

// canaryWatchCandidates lists the canaries the trigger watches and reads
// their stored baselines.
func (a *App) canaryWatchCandidates(ctx context.Context) ([]canaryWatchCandidate, error) {
	rows, e := a.db.Query(ctx, `SELECT id,policy_id,prior_revision,pending_revision,status,started_at,promoted_at,rollback_multiple,sites,baseline,baseline_error
		FROM policy_canaries
		WHERE status='canary' OR (status='promoted' AND watch_until IS NOT NULL AND watch_until>now())
		ORDER BY id`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	candidates := []canaryWatchCandidate{}
	for rows.Next() {
		var candidate canaryWatchCandidate
		if e := rows.Scan(&candidate.ID, &candidate.PolicyID, &candidate.PriorRevision, &candidate.PendingRevision, &candidate.Status, &candidate.StartedAt, &candidate.PromotedAt, &candidate.Multiple, &candidate.Sites, &candidate.Baseline, &candidate.BaselineError); e != nil {
			return nil, e
		}
		candidates = append(candidates, candidate)
	}
	return candidates, rows.Err()
}

// checkCanaryRollback evaluates one watched canary and rolls it back when a
// baseline route's 403 or 5xx rate rises past the multiple. A baseline that
// was never captured is captured here (the submit path normally captured it);
// a baseline whose capture failed is skipped, and the state endpoint reports
// the trigger unavailable.
func (a *App) checkCanaryRollback(ctx context.Context, candidate canaryWatchCandidate) error {
	if len(candidate.Baseline) == 0 {
		if candidate.BaselineError != "" {
			return nil
		}
		a.ensureCanaryBaseline(ctx, candidate.ID, candidate.Sites, candidate.StartedAt)
		return nil
	}
	if len(candidate.Sites) == 0 {
		return nil
	}
	windowStart, ok := canaryWatchStart(candidate)
	if !ok {
		return nil
	}
	current, e := a.canaryCurrentCounts(ctx, candidate.Sites, windowStart)
	if e != nil {
		return e
	}
	var baseline []canaryBaselineRoute
	if e := json.Unmarshal(candidate.Baseline, &baseline); e != nil {
		return errors.New("canary baseline is not readable")
	}
	trigger, routes, tripped := canaryRollbackTrigger(baseline, current, candidate.Multiple)
	if !tripped {
		return nil
	}
	detail := canaryRollbackDetail{Trigger: trigger, Multiple: candidate.Multiple, PriorRevision: candidate.PriorRevision, PendingRevision: candidate.PendingRevision, Routes: routes}
	return a.rollbackCanary(ctx, candidate, detail)
}

// canaryWatchStart names the moment the watched traffic starts: the canary
// start while it is open, the promotion once promoted.
func canaryWatchStart(candidate canaryWatchCandidate) (time.Time, bool) {
	if candidate.Status == "promoted" {
		if candidate.PromotedAt == nil {
			return time.Time{}, false
		}
		return *candidate.PromotedAt, true
	}
	return candidate.StartedAt, candidate.Status == "canary"
}

// canaryCurrentCounts reads the watched applications' request, 403 and 5xx
// counts per route since windowStart, bounded to the latest canaryCurrentWindow.
func (a *App) canaryCurrentCounts(ctx context.Context, sites []int64, windowStart time.Time) (map[canaryRouteKey]canaryRouteCounts, error) {
	rows, e := a.db.Query(ctx, `SELECT site_id,path_class,count(*),
		count(*) FILTER (WHERE status=403),
		count(*) FILTER (WHERE status>=500)
		FROM access_logs
		WHERE site_id=ANY($1) AND at>=$2 AND at>now()-make_interval(secs=>$3) AND at<=now() AND path_class<>''
		GROUP BY site_id,path_class`, sites, windowStart, canaryCurrentWindow.Seconds())
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	counts := map[canaryRouteKey]canaryRouteCounts{}
	for rows.Next() {
		var site int64
		var route string
		var entry canaryRouteCounts
		if e := rows.Scan(&site, &route, &entry.Requests, &entry.Status403, &entry.Status5xx); e != nil {
			return nil, e
		}
		counts[canaryRouteKey{SiteID: site, Route: route}] = entry
	}
	return counts, rows.Err()
}

// canaryTriggerHit is one baseline route whose rate rose past the multiple.
type canaryTriggerHit struct {
	route canaryRollbackRoute
	ratio float64
}

// canaryRollbackTrigger applies the trigger to every baseline route: a route
// whose current 403 rate or 5xx rate is past the multiple of its baseline
// rate, with at least canaryTriggerMinRequests current requests. It returns
// the trigger that fired and up to canaryRollbackRoutesInDetail offending
// routes, the largest excess first.
func canaryRollbackTrigger(baseline []canaryBaselineRoute, current map[canaryRouteKey]canaryRouteCounts, multiple float64) (string, []canaryRollbackRoute, bool) {
	hits403 := []canaryTriggerHit{}
	hits5xx := []canaryTriggerHit{}
	for _, base := range baseline {
		cur := current[canaryRouteKey{SiteID: base.SiteID, Route: base.Route}]
		if base.Requests < 1 || cur.Requests < canaryTriggerMinRequests {
			continue
		}
		if hit, ok := canaryRouteHit(base, cur, base.Status403, cur.Status403, multiple); ok {
			hits403 = append(hits403, hit)
		}
		if hit, ok := canaryRouteHit(base, cur, base.Status5xx, cur.Status5xx, multiple); ok {
			hits5xx = append(hits5xx, hit)
		}
	}
	trigger, hits := canaryChooseTrigger(hits403, hits5xx)
	if trigger == "" {
		return "", nil, false
	}
	return trigger, canaryTopHits(hits), true
}

// canaryRouteHit tests one error class on one route: zero current errors
// never trip the trigger.
func canaryRouteHit(base canaryBaselineRoute, cur canaryRouteCounts, baseErrors, errors int64, multiple float64) (canaryTriggerHit, bool) {
	if errors < 1 {
		return canaryTriggerHit{}, false
	}
	baseRate := float64(baseErrors) / float64(base.Requests)
	currentRate := float64(errors) / float64(cur.Requests)
	if baseRate > 0 && currentRate <= baseRate*multiple {
		return canaryTriggerHit{}, false
	}
	ratio := math.Inf(1)
	if baseRate > 0 {
		ratio = currentRate / baseRate
	}
	route := canaryRollbackRoute{SiteID: base.SiteID, Route: base.Route, BaselineRate: canaryRoundRate(baseRate), CurrentRate: canaryRoundRate(currentRate), BaselineRequests: base.Requests, CurrentRequests: cur.Requests, BaselineErrors: baseErrors, Errors: errors}
	return canaryTriggerHit{route: route, ratio: ratio}, true
}

// canaryChooseTrigger picks the trigger whose largest excess is bigger; when
// both fire, 403 wins a tie.
func canaryChooseTrigger(hits403, hits5xx []canaryTriggerHit) (string, []canaryTriggerHit) {
	best := func(hits []canaryTriggerHit) float64 {
		highest := 0.0
		for _, hit := range hits {
			if hit.ratio > highest {
				highest = hit.ratio
			}
		}
		return highest
	}
	switch {
	case len(hits403) == 0 && len(hits5xx) == 0:
		return "", nil
	case len(hits5xx) == 0 || (len(hits403) > 0 && best(hits403) >= best(hits5xx)):
		return canaryTrigger403, hits403
	default:
		return canaryTrigger5xx, hits5xx
	}
}

// canaryTopHits orders the offending routes by excess and bounds how many
// the rollback detail names.
func canaryTopHits(hits []canaryTriggerHit) []canaryRollbackRoute {
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].ratio != hits[j].ratio {
			return hits[i].ratio > hits[j].ratio
		}
		if hits[i].route.SiteID != hits[j].route.SiteID {
			return hits[i].route.SiteID < hits[j].route.SiteID
		}
		return hits[i].route.Route < hits[j].route.Route
	})
	if len(hits) > canaryRollbackRoutesInDetail {
		hits = hits[:canaryRollbackRoutesInDetail]
	}
	routes := make([]canaryRollbackRoute, 0, len(hits))
	for _, hit := range hits {
		routes = append(routes, hit.route)
	}
	return routes
}

// canaryRoundRate keeps a rate readable in stored JSON without losing the
// comparison.
func canaryRoundRate(rate float64) float64 {
	return math.Round(rate*1e6) / 1e6
}

// rollbackCanary closes one canary as rolled_back and restores the prior
// revision when a promoted edit is still the active one. The row is locked
// and its state re-read, so a concurrent promotion, cancellation or rollback
// is never overwritten.
func (a *App) rollbackCanary(ctx context.Context, candidate canaryWatchCandidate, detail canaryRollbackDetail) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer rollbackConfigExport(ctx, tx)
	status, priorRevision, pendingRevision, e := lockCanaryRow(ctx, tx, candidate.ID)
	if e != nil {
		return e
	}
	if status != "canary" && status != "promoted" {
		return nil
	}
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	detail.PriorRevision, detail.PendingRevision = priorRevision, pendingRevision
	candidate.PriorRevision, candidate.PendingRevision = priorRevision, pendingRevision
	restored, restoredRevision, e := restoreCanaryPolicy(ctx, tx, candidate, status)
	if e != nil {
		return e
	}
	detail.Restored, detail.RestoredRevision = restored, restoredRevision
	if e := recordCanaryRollback(ctx, tx, candidate, detail); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// recordCanaryRollback closes the canary row as rolled_back with its detail
// and writes the audit event carrying the same detail.
func recordCanaryRollback(ctx context.Context, tx pgx.Tx, candidate canaryWatchCandidate, detail canaryRollbackDetail) error {
	raw, e := json.Marshal(detail)
	if e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "UPDATE policy_canaries SET status='rolled_back',decided_at=now(),decided_by='auto',rollback_trigger=$2,rollback_detail=$3 WHERE id=$1", candidate.ID, detail.Trigger, raw); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "INSERT INTO audit_events(actor,action,resource,detail) VALUES('auto','policy.canary_rolled_back',$1,$2)", strconv.FormatInt(candidate.PolicyID, 10), raw)
	return e
}

// lockCanaryRow locks one canary row and returns its present state and
// revisions.
func lockCanaryRow(ctx context.Context, tx pgx.Tx, id int64) (string, int64, int64, error) {
	var status string
	var prior, pending int64
	e := tx.QueryRow(ctx, "SELECT status,prior_revision,pending_revision FROM policy_canaries WHERE id=$1 FOR UPDATE", id).Scan(&status, &prior, &pending)
	return status, prior, pending, e
}

// restoreCanaryPolicy returns the policy to its prior revision when the
// promoted edit is still the active one. During the canary the active spec
// was never changed, so there is nothing to restore; a newer save after
// promotion is never overwritten. The reverted pending revision leaves the
// history, so the active revision number returns to the prior number without
// leaving a gap above it. It reports whether the policy stands at the prior
// revision and the revision it stands at.
func restoreCanaryPolicy(ctx context.Context, tx pgx.Tx, candidate canaryWatchCandidate, status string) (bool, int64, error) {
	current, found, e := lockPolicyRevision(ctx, tx, candidate.PolicyID)
	if e != nil || !found {
		return false, 0, e
	}
	switch {
	case status == "promoted" && current == candidate.PendingRevision:
		restored, e := restorePriorSpec(ctx, tx, candidate, current)
		if e != nil || !restored {
			return false, current, e
		}
	case current == candidate.PriorRevision:
	default:
		return false, current, nil
	}
	if e := dropCanaryPendingRevision(ctx, tx, candidate.PolicyID, candidate.PendingRevision); e != nil {
		return false, current, e
	}
	return true, candidate.PriorRevision, nil
}

// lockPolicyRevision locks a policy row and returns its stored revision;
// found is false when the policy no longer exists.
func lockPolicyRevision(ctx context.Context, tx pgx.Tx, policyID int64) (revision int64, found bool, err error) {
	e := tx.QueryRow(ctx, "SELECT revision FROM policies WHERE id=$1 FOR UPDATE", policyID).Scan(&revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if e != nil {
		return 0, false, e
	}
	return revision, true, nil
}

// restorePriorSpec writes the prior revision's stored spec back as the
// policy's active spec and revision, byte for byte. A prior revision that is
// no longer in the history leaves the policy where it is.
func restorePriorSpec(ctx context.Context, tx pgx.Tx, candidate canaryWatchCandidate, current int64) (bool, error) {
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT spec FROM policy_revisions WHERE policy_id=$1 AND revision=$2", candidate.PolicyID, candidate.PriorRevision).Scan(&raw); errors.Is(e, pgx.ErrNoRows) {
		return false, nil
	} else if e != nil {
		return false, e
	}
	tag, e := tx.Exec(ctx, "UPDATE policies SET spec=$3,revision=$4 WHERE id=$1 AND revision=$2", candidate.PolicyID, current, raw, candidate.PriorRevision)
	if e != nil {
		return false, e
	}
	if tag.RowsAffected() != 1 {
		return false, errors.New("policy changed underneath the canary rollback")
	}
	return true, nil
}

// dropCanaryPendingRevision removes the reverted pending revision from the
// history: the active revision returns to the prior number, so a row above
// it would block the next save's history row. Canary submissions number past
// every recorded canary row (nextPolicyRevision), so a later canary does not
// reuse the number.
func dropCanaryPendingRevision(ctx context.Context, tx pgx.Tx, policyID, pending int64) error {
	_, e := tx.Exec(ctx, "DELETE FROM policy_revisions WHERE policy_id=$1 AND revision=$2", policyID, pending)
	return e
}

// nextPolicyRevision names the next revision number a canary submission may
// use: one above the policy's stored revision, every revision in its history
// and every pending revision any canary row of the policy recorded, so a
// rolled-back or cancelled canary's number is never handed out again.
func nextPolicyRevision(ctx context.Context, tx pgx.Tx, policyID, current int64) (int64, error) {
	var highest int64
	e := tx.QueryRow(ctx, `SELECT greatest(
		coalesce((SELECT max(revision) FROM policy_revisions WHERE policy_id=$1),0),
		coalesce((SELECT max(pending_revision) FROM policy_canaries WHERE policy_id=$1),0),
		$2)`, policyID, current).Scan(&highest)
	if e != nil {
		return 0, e
	}
	return highest + 1, nil
}
