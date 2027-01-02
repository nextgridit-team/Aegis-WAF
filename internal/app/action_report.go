package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The action report answers what one blocking action stopped, whom it hit and
// whether it is worth keeping. It covers temporary blocks, emergency rules and
// standalone activated rules from the retained access logs, in one bounded,
// read-only snapshot. The management API route and the MCP tool
// get_action_report share this one handler; nothing is changed by a report.

const (
	actionReportKindTemporaryBlock = "temporary_block"
	actionReportKindEmergencyRule  = "emergency_rule"
	actionReportKindActivatedRule  = "activated_rule"
	actionReportKindGroupAction    = "group_action"

	actionReportPathLimit    = 10
	actionReportAddressLimit = 200
	actionReportSampleLimit  = 10
	actionReportByteBudget   = 8192
	actionReportReadTimeout  = 8 * time.Second
	actionReportPathTextMax  = 120
	actionReportAddrTextMax  = 64
	actionReportLookback     = 24 * time.Hour
)

// actionReportQuery names one action: its kind and its id.
type actionReportQuery struct {
	Kind string
	ID   int64
}

// actionReportAction describes the action being reported on.
type actionReportAction struct {
	Kind           string     `json:"kind"`
	ID             int64      `json:"id"`
	SiteID         int64      `json:"site_id"`
	SiteName       string     `json:"site_name"`
	SiteIDs        []int64    `json:"site_ids,omitempty"`
	AttackerAction string     `json:"attacker_action,omitempty"`
	Addresses      []string   `json:"addresses,omitempty"`
	Status         string     `json:"status"`
	StartedAt      time.Time  `json:"started_at"`
	EndedAt        *time.Time `json:"ended_at"`
	Reason         string     `json:"reason,omitempty"`
	SourceCIDRs    []string   `json:"source_cidrs,omitempty"`
	PathPrefix     string     `json:"path_prefix,omitempty"`
	RuleID         int64      `json:"rule_id,omitempty"`
	RuleName       string     `json:"rule_name,omitempty"`
	RuleAction     string     `json:"rule_action,omitempty"`
}

// actionReportPath is one stored path class and how many refused requests it
// carried.
type actionReportPath struct {
	PathClass string `json:"path_class"`
	Requests  int64  `json:"requests"`
}

// actionReportApplication is one application the action belongs to.
type actionReportApplication struct {
	SiteID  int64  `json:"site_id"`
	Name    string `json:"name"`
	Refused int64  `json:"refused_requests"`
}

// actionReportRefused is the refused volume of the action.
type actionReportRefused struct {
	Requests       int64                     `json:"requests"`
	Addresses      int64                     `json:"addresses"`
	FirstAt        *time.Time                `json:"first_at"`
	LastAt         *time.Time                `json:"last_at"`
	Paths          []actionReportPath        `json:"paths"`
	PathsTruncated bool                      `json:"paths_truncated"`
	Applications   []actionReportApplication `json:"applications"`
}

// actionReportVisitorSample names one refused source that looks like a normal
// visitor and the reasons.
type actionReportVisitorSample struct {
	Address         string   `json:"address"`
	RefusedRequests int64    `json:"refused_requests"`
	Reasons         []string `json:"reasons"`
}

// actionReportVisitors reports which refused sources "look like" normal
// visitors, never that they are.
type actionReportVisitors struct {
	Addresses         int                         `json:"addresses"`
	RefusedRequests   int64                       `json:"refused_requests"`
	Reasons           map[string]int              `json:"reasons"`
	Samples           []actionReportVisitorSample `json:"samples"`
	AnalysedAddresses int                         `json:"analysed_addresses"`
	Truncated         bool                        `json:"truncated"`
}

// actionReportCameBackSample names one refused source that came back another
// way as far as the stored logs show.
type actionReportCameBackSample struct {
	Address         string `json:"address"`
	RefusedRequests int64  `json:"refused_requests"`
	WhileActive     bool   `json:"while_active"`
	AfterEnd        bool   `json:"after_end"`
}

// actionReportCameBack reports whether the same sources came back another way.
type actionReportCameBack struct {
	WhileActiveAddresses int                          `json:"while_active_addresses"`
	AfterEndAddresses    int                          `json:"after_end_addresses"`
	Samples              []actionReportCameBackSample `json:"samples"`
}

// actionReportCoverage says which part of the action period the retained
// access logs still cover.
type actionReportCoverage struct {
	PeriodFrom       time.Time  `json:"period_from"`
	PeriodTo         time.Time  `json:"period_to"`
	LogsFrom         *time.Time `json:"logs_from"`
	LogsTo           time.Time  `json:"logs_to"`
	Complete         bool       `json:"complete"`
	UncoveredFrom    *time.Time `json:"uncovered_from,omitempty"`
	UncoveredTo      *time.Time `json:"uncovered_to,omitempty"`
	UncoveredSeconds int64      `json:"uncovered_seconds,omitempty"`
	Note             string     `json:"note"`
}

// actionReportResult is the short keep, narrow or end answer.
type actionReportResult struct {
	Decision string `json:"decision"`
	Summary  string `json:"summary"`
}

// actionReportResponse is the body GET /api/action-report and the MCP tool
// get_action_report return.
type actionReportResponse struct {
	Action                 actionReportAction   `json:"action"`
	Refused                actionReportRefused  `json:"refused"`
	LooksLikeNormalVisitor actionReportVisitors `json:"looks_like_normal_visitors"`
	CameBack               actionReportCameBack `json:"came_back"`
	LogsCoverage           actionReportCoverage `json:"logs_coverage"`
	Result                 actionReportResult   `json:"result"`
}

// actionReportTarget is the loaded action row used to describe the period and
// build the refusal predicate.
type actionReportTarget struct {
	action      actionReportAction
	ruleID      int64
	sourceCIDRs []string
	pathPrefix  string
	windowStart time.Time
	windowEnd   time.Time
}

// actionReportSource is one refused address and its visitor evidence.
type actionReportSource struct {
	Address         string
	Refused         int64
	SignedIn        bool
	OrdinaryBefore  bool
	PassedChallenge bool
	CameBackActive  bool
	CameBackAfter   bool
}

// actionReportAPI registers the action report route.
func actionReportAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/action-report", a.wrap(true, a.actionReport))
}

func init() {
	registerRoutes(actionReportAPI)
	adminScopeHooks["GET /api/action-report"] = actionReportAdminScopeHook
}

// validActionReportKind reports whether kind names one supported action kind.
func validActionReportKind(kind string) bool {
	switch kind {
	case actionReportKindTemporaryBlock, actionReportKindEmergencyRule, actionReportKindActivatedRule, actionReportKindGroupAction:
		return true
	}
	return false
}

// parseActionReportQuery validates the required kind and id parameters.
func parseActionReportQuery(r *http.Request) (actionReportQuery, error) {
	values := r.URL.Query()
	for name := range values {
		if name != "kind" && name != "id" {
			return actionReportQuery{}, refused("unknown parameter "+name, refusalProblem{Code: codeUnknownField, Field: name, Hint: "only kind and id are accepted"})
		}
	}
	kind := strings.TrimSpace(values.Get("kind"))
	if kind == "" {
		return actionReportQuery{}, refused("kind is required", refusalProblem{Code: codeMissingField, Field: "kind", Hint: "set kind to temporary_block, emergency_rule, activated_rule or group_action"})
	}
	if !validActionReportKind(kind) {
		return actionReportQuery{}, refused("kind must be temporary_block, emergency_rule, activated_rule or group_action", refusalProblem{Code: codeInvalidValue, Field: "kind", Received: kind, Allowed: []string{actionReportKindTemporaryBlock, actionReportKindEmergencyRule, actionReportKindActivatedRule, actionReportKindGroupAction}, Hint: "use temporary_block, emergency_rule, activated_rule or group_action"})
	}
	raw := strings.TrimSpace(values.Get("id"))
	if raw == "" {
		return actionReportQuery{}, refused("id is required", refusalProblem{Code: codeMissingField, Field: "id", Hint: "set id to the action's id"})
	}
	id, e := strconv.ParseInt(raw, 10, 64)
	if e != nil || id < 1 {
		return actionReportQuery{}, refused("id must be a positive integer", refusalProblem{Code: codeOutOfRange, Field: "id", Received: raw, Limit: rangeLimit(1, 1<<31-1), Hint: "set id to the action's id"})
	}
	return actionReportQuery{Kind: kind, ID: id}, nil
}

// actionReportSiteLookup resolves the application an action belongs to.
func actionReportSiteLookup(ctx context.Context, q rowQuerier, kind string, id int64) (int64, bool, error) {
	query := ""
	switch kind {
	case actionReportKindTemporaryBlock:
		query = "SELECT site_id FROM temporary_blocks WHERE id=$1"
	case actionReportKindEmergencyRule:
		query = "SELECT site_id FROM emergency_rules WHERE id=$1"
	case actionReportKindActivatedRule:
		query = "SELECT site_id FROM rules WHERE id=$1"
	case actionReportKindGroupAction:
		query = "SELECT site_id FROM attacker_group_action_sites WHERE action_id=$1 ORDER BY site_id LIMIT 1"
	}
	var site int64
	e := q.QueryRow(ctx, query, id).Scan(&site)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if e != nil {
		return 0, false, e
	}
	return site, true, nil
}

// actionReportSites resolves every application an action report names. A
// group action spans its sites; every other kind has one site.
func actionReportSites(ctx context.Context, q rowQuerier, kind string, id int64) ([]int64, bool, error) {
	if kind != actionReportKindGroupAction {
		site, ok, e := actionReportSiteLookup(ctx, q, kind, id)
		if e != nil || !ok {
			return nil, ok, e
		}
		return []int64{site}, true, nil
	}
	var exists bool
	if e := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM attacker_group_actions WHERE id=$1)", id).Scan(&exists); e != nil {
		return nil, false, e
	}
	if !exists {
		return nil, false, nil
	}
	var sites []int64
	// The rowQuerier interface carries only QueryRow; the aggregate keeps the
	// lookup on that surface.
	var raw []byte
	if e := q.QueryRow(ctx, "SELECT to_json(coalesce(array_agg(site_id ORDER BY site_id), '{}'::bigint[])) FROM attacker_group_action_sites WHERE action_id=$1", id).Scan(&raw); e != nil {
		return nil, false, e
	}
	if e := json.Unmarshal(raw, &sites); e != nil {
		return nil, false, e
	}
	return sites, len(sites) > 0, nil
}

// actionReportScopeTargets resolves the application an action report names
// from its kind and id, for a scoped administrator and for an agent key.
// A malformed query targets no data: the handler re-parses it and refuses
// with the validation problem before anything is read, so it is left to the
// handler rather than refused as a scope violation. A missing action, or a
// lookup failure, fails closed.
func (a *App) actionReportScopeTargets(ctx context.Context, r *http.Request) ([]int64, bool) {
	q, e := parseActionReportQuery(r)
	if e != nil {
		return nil, true
	}
	sites, ok, e := actionReportSites(ctx, a.db, q.Kind, q.ID)
	if e != nil || !ok {
		return nil, false
	}
	return sites, true
}

// actionReportAdminScopeHook keeps a limited administrator inside its
// applications for the action report route.
func actionReportAdminScopeHook(ctx context.Context, a *App, r *http.Request, who identity) bool {
	targets, ok := a.actionReportScopeTargets(ctx, r)
	return ok && scopeCovers(who.ApplicationScope, targets)
}

// actionReport serves GET /api/action-report and the MCP tool
// get_action_report. The caller's application scope is enforced here as well
// as on the wrapped HTTP route.
func (a *App) actionReport(w http.ResponseWriter, r *http.Request, who identity) error {
	q, e := parseActionReportQuery(r)
	if e != nil {
		return e
	}
	sites, ok, e := actionReportSites(r.Context(), a.db, q.Kind, q.ID)
	if e != nil {
		return e
	}
	if !ok {
		return refusedAt(404, "action report target not found", refusalProblem{Code: codeNotFound, Field: "id", Received: q.ID, Hint: "list actions of the named kind to find a current id"})
	}
	if who.ApplicationScope != nil && !scopeCovers(who.ApplicationScope, sites) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), actionReportReadTimeout)
	defer cancel()
	result, e := a.actionReportFor(ctx, q)
	if e != nil {
		return e
	}
	respond(w, 200, result)
	return nil
}

// actionReportFor builds the report from one read-only, repeatable-read
// database snapshot.
func (a *App) actionReportFor(ctx context.Context, q actionReportQuery) (actionReportResponse, error) {
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return actionReportResponse{}, e
	}
	defer rollbackTx(ctx, tx, "action report")
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT now()").Scan(&now); e != nil {
		return actionReportResponse{}, e
	}
	target, e := loadActionReportTarget(ctx, tx, q, now)
	if e != nil {
		return actionReportResponse{}, e
	}
	coverage, e := loadActionReportCoverage(ctx, tx, target, now)
	if e != nil {
		return actionReportResponse{}, e
	}
	read := actionReportRead{ctx: ctx, tx: tx, target: target, now: now, coverage: coverage}
	result, e := read.build()
	if e != nil {
		return actionReportResponse{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return actionReportResponse{}, e
	}
	return result, nil
}

// actionReportNotFound is the 404 for a missing or never-activated action.
func actionReportNotFound(kind string, id int64, message string) error {
	hint := "list actions of this kind to find a current id"
	switch kind {
	case actionReportKindTemporaryBlock:
		hint = "list temporary blocks to find a current block id"
	case actionReportKindEmergencyRule:
		hint = "list emergency rules to find a current id"
	case actionReportKindActivatedRule:
		hint = "list rules to find a current rule id"
	case actionReportKindGroupAction:
		hint = "list group actions to find a current group action id"
	}
	return refusedAt(404, message, refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: hint})
}
