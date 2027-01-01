package app

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The per-application posture summary: one bounded, read-only snapshot that
// answers what Aegis is doing to one application's traffic now against its
// recent normal. It carries the assigned policy, the current 15-minute
// counts and upstream health, the trailing 4-hour baseline and deltas, the
// busiest rule ids and the open alert count. The management API route and
// the MCP tool get_posture share this one handler.

const (
	postureCurrentMinutes  = 15
	postureBaselineMinutes = 240
	postureBaselineCount   = postureBaselineMinutes / postureCurrentMinutes
	postureTopRulesLimit   = 10
	postureSignalsLimit    = 8
	postureByteBudget      = 4096
	postureReadTimeout     = 8 * time.Second
	postureSignalTextMax   = 64
	postureRuleTextMax     = 24
)

// posturePolicy is the assignment the application's traffic first evaluates
// against.
type posturePolicy struct {
	ID       int64  `json:"id"`
	Revision int64  `json:"revision"`
	Mode     string `json:"mode"`
}

// postureCurrent is the current 15-minute window's counts and health.
type postureCurrent struct {
	Minutes        int              `json:"minutes"`
	Requests       int64            `json:"requests"`
	Blocked        int64            `json:"blocked"`
	Clients        int64            `json:"clients"`
	Upstream5xx    int64            `json:"upstream_5xx"`
	MeanDurationMS float64          `json:"mean_duration_ms"`
	Signals        map[string]int64 `json:"signals"`
}

// postureBaseline is the trailing four-hour rate per 15-minute window. When
// the application has no history in that window, Fallback is true and the
// rates equal the current window's counts.
type postureBaseline struct {
	Minutes        int     `json:"minutes"`
	RequestsPer15m float64 `json:"requests_per_15m"`
	BlockedPer15m  float64 `json:"blocked_per_15m"`
	Fallback       bool    `json:"fallback"`
}

// postureDeltas compares the current counts with the baseline rate: the
// current count divided by the baseline per-15-minute value, one decimal,
// or null when the baseline value is zero.
type postureDeltas struct {
	Requests *float64 `json:"requests"`
	Blocked  *float64 `json:"blocked"`
}

// postureResponse is the body GET /api/posture and the MCP tool get_posture
// return.
type postureResponse struct {
	SiteID     int64           `json:"site_id"`
	At         time.Time       `json:"at"`
	Policy     *posturePolicy  `json:"policy"`
	Current    postureCurrent  `json:"current"`
	Baseline   postureBaseline `json:"baseline"`
	Deltas     postureDeltas   `json:"deltas"`
	TopRules   [][2]any        `json:"top_rules"`
	OpenAlerts int64           `json:"open_alerts"`
}

// postureRead carries the one snapshot transaction and its bounded windows.
type postureRead struct {
	ctx                      context.Context
	tx                       pgx.Tx
	site                     int64
	now                      time.Time
	currentFrom, currentTo   time.Time
	baselineFrom, baselineTo time.Time
}

// postureAPI registers the per-application posture summary route.
func postureAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/posture", a.wrap(true, a.posture))
}

func init() { registerRoutes(postureAPI) }

// parsePostureQuery validates the required application id. Unknown
// parameters are refused so a mistyped filter cannot widen the read.
func parsePostureQuery(r *http.Request) (int64, error) {
	values := r.URL.Query()
	for name := range values {
		if name != "site_id" {
			return 0, refused("unknown parameter "+name, refusalProblem{Code: codeUnknownField, Field: name, Hint: "only site_id is accepted"})
		}
	}
	raw := strings.TrimSpace(values.Get("site_id"))
	if raw == "" {
		return 0, refused("site_id is required", refusalProblem{Code: codeMissingField, Field: "site_id", Hint: "set site_id to an application id from GET /api/sites"})
	}
	site, e := strconv.ParseInt(raw, 10, 64)
	if e != nil || site < 1 {
		return 0, refused("site_id must be a positive integer", refusalProblem{Code: codeOutOfRange, Field: "site_id", Received: raw, Limit: rangeLimit(1, 1<<31-1), Hint: "set site_id to an application id from GET /api/sites"})
	}
	return site, nil
}

// posture serves GET /api/posture and the MCP tool get_posture. The caller's
// application scope is enforced here as well as on the wrapped HTTP route,
// so the direct MCP tool call cannot read another application's posture.
func (a *App) posture(w http.ResponseWriter, r *http.Request, who identity) error {
	site, e := parsePostureQuery(r)
	if e != nil {
		return e
	}
	if who.ApplicationScope != nil && !scopeCovers(who.ApplicationScope, []int64{site}) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), postureReadTimeout)
	defer cancel()
	result, e := a.postureForSite(ctx, site)
	if e != nil {
		return e
	}
	respond(w, 200, result)
	return nil
}

// postureForSite reads every part of the summary in one read-only,
// repeatable-read database snapshot.
func (a *App) postureForSite(ctx context.Context, site int64) (postureResponse, error) {
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return postureResponse{}, e
	}
	defer rollbackTx(ctx, tx, "posture summary")
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT now()").Scan(&now); e != nil {
		return postureResponse{}, e
	}
	if e = postureRequireSite(ctx, tx, site); e != nil {
		return postureResponse{}, e
	}
	currentFrom := now.Add(-time.Duration(postureCurrentMinutes) * time.Minute)
	baselineTo := currentFrom
	read := postureRead{
		ctx: ctx, tx: tx, site: site, now: now,
		currentFrom: currentFrom, currentTo: now,
		baselineFrom: baselineTo.Add(-time.Duration(postureBaselineMinutes) * time.Minute), baselineTo: baselineTo,
	}
	result, e := read.build()
	if e != nil {
		return postureResponse{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return postureResponse{}, e
	}
	return result, nil
}

// postureRequireSite fails with 404 when the application does not exist.
func postureRequireSite(ctx context.Context, tx pgx.Tx, site int64) error {
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", site).Scan(&exists); e != nil {
		return e
	}
	if !exists {
		return refusedAt(404, "application not found", refusalProblem{Code: codeNotFound, Field: "site_id", Received: site, Hint: "list applications and use a current application id"})
	}
	return nil
}

// build assembles the summary from the snapshot's bounded queries.
func (r postureRead) build() (postureResponse, error) {
	policy, e := posturePolicyFor(r.ctx, r.tx, r.site)
	if e != nil {
		return postureResponse{}, e
	}
	current, e := r.current()
	if e != nil {
		return postureResponse{}, e
	}
	baselineRequests, baselineBlocked, e := r.baseline()
	if e != nil {
		return postureResponse{}, e
	}
	topRules, e := r.topRules()
	if e != nil {
		return postureResponse{}, e
	}
	openAlerts, e := r.openAlerts()
	if e != nil {
		return postureResponse{}, e
	}
	baseline, deltas := postureCompare(current, baselineRequests, baselineBlocked)
	return postureResponse{
		SiteID: r.site, At: r.now, Policy: policy, Current: current,
		Baseline: baseline, Deltas: deltas, TopRules: topRules, OpenAlerts: openAlerts,
	}, nil
}

// posturePolicyFor returns the first assigned policy in evaluation order,
// or nil when the application has no policy assigned.
func posturePolicyFor(ctx context.Context, tx pgx.Tx, site int64) (*posturePolicy, error) {
	var policy posturePolicy
	e := tx.QueryRow(ctx, `SELECT p.id,p.revision,coalesce(p.spec->>'mode','')
		FROM policy_assignments b JOIN policies p ON p.id=b.policy_id
		WHERE b.site_id=$1 ORDER BY b.priority,p.id LIMIT 1`, site).Scan(&policy.ID, &policy.Revision, &policy.Mode)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return &policy, nil
}

// current reads the current window's counts, upstream health and signals.
func (r postureRead) current() (postureCurrent, error) {
	out := postureCurrent{Minutes: postureCurrentMinutes}
	var mean float64
	e := r.tx.QueryRow(r.ctx, `SELECT count(*),
		count(*) FILTER (WHERE blocked),
		count(DISTINCT peer),
		count(*) FILTER (WHERE status>=500 AND response_source IN ('upstream','gateway_error')),
		coalesce(avg(duration_ms::float8),0)
		FROM access_logs WHERE site_id=$1 AND at>=$2 AND at<=$3`, r.site, r.currentFrom, r.currentTo).
		Scan(&out.Requests, &out.Blocked, &out.Clients, &out.Upstream5xx, &mean)
	if e != nil {
		return out, e
	}
	out.MeanDurationMS = roundPosture(mean)
	signals, e := r.signals()
	if e != nil {
		return out, e
	}
	out.Signals = signals
	return out, nil
}

// signals reads the most frequent recorded signals of the current window.
func (r postureRead) signals() (map[string]int64, error) {
	rows, e := r.tx.Query(r.ctx, `SELECT sig,count(*) FROM access_logs l
		CROSS JOIN LATERAL jsonb_array_elements_text(coalesce(l.signals,'[]'::jsonb)) AS s(sig)
		WHERE l.site_id=$1 AND l.at>=$2 AND l.at<=$3
		GROUP BY sig ORDER BY count(*) DESC, sig LIMIT $4`, r.site, r.currentFrom, r.currentTo, postureSignalsLimit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var name string
		var count int64
		if e = rows.Scan(&name, &count); e != nil {
			return nil, e
		}
		out[truncateChangeText(name, postureSignalTextMax)] += count
	}
	return out, rows.Err()
}

// baseline reads the request and blocked counts of the four hours before the
// current window.
func (r postureRead) baseline() (int64, int64, error) {
	var requests, blocked int64
	e := r.tx.QueryRow(r.ctx, `SELECT count(*),count(*) FILTER (WHERE blocked)
		FROM access_logs WHERE site_id=$1 AND at>=$2 AND at<$3`, r.site, r.baselineFrom, r.baselineTo).Scan(&requests, &blocked)
	return requests, blocked, e
}

// topRules reads the most frequent rule ids matched on blocked or observed
// requests of the current window.
func (r postureRead) topRules() ([][2]any, error) {
	rows, e := r.tx.Query(r.ctx, `SELECT rid::text,count(*) FROM (
		SELECT x::bigint AS rid
		FROM access_logs l CROSS JOIN LATERAL (
			SELECT jsonb_array_elements_text(coalesce(l.managed_signatures->'rule_ids','[]'::jsonb)) AS x
			UNION ALL
			SELECT e->>'rule_id' FROM jsonb_array_elements(coalesce(l.rule_results,'[]'::jsonb)) AS e
			WHERE e->>'result'='matched' AND e->>'action' IN ('block','observe')
		) m
		WHERE l.site_id=$1 AND l.at>=$2 AND l.at<=$3 AND (l.blocked OR `+liveObservedSQL("l")+`)
	) t GROUP BY rid ORDER BY count(*) DESC,rid LIMIT $4`, r.site, r.currentFrom, r.currentTo, postureTopRulesLimit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := make([][2]any, 0, postureTopRulesLimit)
	for rows.Next() {
		var id string
		var count int64
		if e = rows.Scan(&id, &count); e != nil {
			return nil, e
		}
		out = append(out, [2]any{truncateChangeText(id, postureRuleTextMax), count})
	}
	return out, rows.Err()
}

// openAlerts counts alerts attributed to the application that are neither
// acknowledged nor cleared.
func (r postureRead) openAlerts() (int64, error) {
	var count int64
	e := r.tx.QueryRow(r.ctx, `SELECT count(*) FROM alerts
		WHERE data->>'site_id'=$1 AND acknowledged_at IS NULL AND cleared_at IS NULL`, strconv.FormatInt(r.site, 10)).Scan(&count)
	return count, e
}

// postureCompare builds the baseline and deltas. A baseline window with no
// recorded request falls back to the current window's counts.
func postureCompare(current postureCurrent, baselineRequests, baselineBlocked int64) (postureBaseline, postureDeltas) {
	baseline := postureBaseline{
		Minutes:        postureBaselineMinutes,
		RequestsPer15m: roundPosture(float64(current.Requests)),
		BlockedPer15m:  roundPosture(float64(current.Blocked)),
		Fallback:       true,
	}
	if baselineRequests > 0 {
		baseline.RequestsPer15m = roundPosture(float64(baselineRequests) / postureBaselineCount)
		baseline.BlockedPer15m = roundPosture(float64(baselineBlocked) / postureBaselineCount)
		baseline.Fallback = false
	}
	return baseline, postureDeltas{
		Requests: postureRatio(float64(current.Requests), baseline.RequestsPer15m),
		Blocked:  postureRatio(float64(current.Blocked), baseline.BlockedPer15m),
	}
}

// postureRatio returns the current count divided by the baseline rate,
// rounded to one decimal, or nil when the baseline rate is zero.
func postureRatio(current, baseline float64) *float64 {
	if baseline <= 0 {
		return nil
	}
	ratio := roundPosture(current / baseline)
	return &ratio
}

// roundPosture rounds a summary figure to one decimal place.
func roundPosture(value float64) float64 {
	return math.Round(value*10) / 10
}
