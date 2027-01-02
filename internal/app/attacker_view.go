package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// The attacker view: one bounded, read-only query groups recorded requests of
// a period by addresses that behave alike and answers what got through. It is
// available at GET /api/attackers, as the MCP tool get_attacker_view and on
// the Live page. It never runs on the forwarding path and stores nothing.

const (
	attackerDefaultMinutes = 30
	attackerReadTimeout    = 5 * time.Second
	attackerRowLimit       = 50000
	attackerAddressLimit   = 5000
)

// attackerLimits reports the bounds of one answer and how much they covered.
type attackerLimits struct {
	RowsScanned      int `json:"rows_scanned"`
	RowLimit         int `json:"row_limit"`
	AddressLimit     int `json:"address_limit"`
	GroupLimit       int `json:"group_limit"`
	AddressListLimit int `json:"address_list_limit"`
	TimeLimitMS      int `json:"time_limit_ms"`
}

// attackerView is the one response body of the API route and the MCP tool.
type attackerView struct {
	Minutes             int                `json:"minutes"`
	Filters             liveSummaryFilters `json:"filters"`
	At                  time.Time          `json:"at"`
	From                time.Time          `json:"from"`
	Complete            bool               `json:"complete"`
	IncompleteReasons   []string           `json:"incomplete_reasons"`
	Limits              attackerLimits     `json:"limits"`
	Groups              []attackerGroup    `json:"groups"`
	GroupsOmitted       int64              `json:"groups_omitted"`
	AddressesConsidered int                `json:"addresses_considered"`
}

// attackerQuery is one validated attacker-view read.
type attackerQuery struct {
	filter  liveTrafficFilter
	minutes int
}

// attackerParamNames are the query parameters the attacker view accepts.
var attackerParamNames = map[string]bool{
	"minutes": true, "site_id": true, "country": true, "source": true, "client_ip": true,
	"kind": true, "rule_id": true, "result": true, "q": true, "exclude_local": true,
}

// attackerViewAPI registers the attacker-view route.
func attackerViewAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/attackers", a.wrap(true, a.attackerView))
}

func init() { registerRoutes(attackerViewAPI) }

// parseAttackerViewQuery validates the attacker-view query parameters. Unknown
// parameters are refused so a mistyped filter cannot widen the read.
func parseAttackerViewQuery(r *http.Request) (attackerQuery, error) {
	values, e := strictQueryValues(r)
	if e != nil {
		return attackerQuery{}, e
	}
	for name := range values {
		if !attackerParamNames[name] {
			return attackerQuery{}, invalid("unknown parameter " + name)
		}
	}
	filter, e := parseLiveFilter(values)
	if e != nil {
		return attackerQuery{}, e
	}
	minutes, e := parseAttackerMinutes(values.Get("minutes"))
	if e != nil {
		return attackerQuery{}, e
	}
	return attackerQuery{filter: filter, minutes: minutes}, nil
}

// parseAttackerMinutes reads the window in minutes; the default is 30.
func parseAttackerMinutes(value string) (int, error) {
	if value == "" {
		return attackerDefaultMinutes, nil
	}
	minutes, e := strconv.Atoi(value)
	if e != nil || !attackerMinutesAllowed(minutes) {
		return 0, invalid("minutes must be 1, 5, 15, 30 or 60")
	}
	return minutes, nil
}

// attackerMinutesAllowed reports whether one window size is accepted.
func attackerMinutesAllowed(minutes int) bool {
	for _, allowed := range liveSummaryMinutesAllowed {
		if minutes == allowed {
			return true
		}
	}
	return false
}

// attackerView serves GET /api/attackers and the MCP tool get_attacker_view.
// The caller's application scope is enforced here as well as on the wrapped
// route, so the direct MCP tool call cannot read another application's traffic.
func (a *App) attackerView(w http.ResponseWriter, r *http.Request, who identity) error {
	query, e := parseAttackerViewQuery(r)
	if e != nil {
		return e
	}
	filter := query.filter.withScope(who.ApplicationScope)
	if filter.siteSet && ((filter.site == 0 && filter.hasScope) || (filter.site != 0 && !filter.scopeCoversSite(filter.site))) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), attackerReadTimeout)
	defer cancel()
	result, e := a.attackerViewFor(ctx, query.minutes, filter)
	if e != nil {
		return e
	}
	respond(w, 200, result)
	return nil
}

// defaultAttackerBounds is the shipped bound set of one read.
func defaultAttackerBounds() attackerBounds {
	return attackerBounds{
		RowLimit: attackerRowLimit, AddressLimit: attackerAddressLimit,
		GroupLimit: attackerGroupLimit, AddressListLimit: attackerAddressListLimit,
	}
}

// attackerFilterEcho names the filters that shaped the answer.
func attackerFilterEcho(filter liveTrafficFilter) liveSummaryFilters {
	return liveSummaryFilters{
		SiteID: filter.site, Country: filter.country, Source: filter.source,
		ClientIP: clientIPText(filter.client), Kind: filter.kind, RuleID: filter.ruleID,
		Result: filter.result, Q: filter.q,
	}
}

// attackerViewFor loads one window and builds the bounded answer. A database
// read that runs past the time limit answers an explicit incomplete result
// instead of keeping the caller waiting.
func (a *App) attackerViewFor(ctx context.Context, minutes int, filter liveTrafficFilter) (attackerView, error) {
	bounds := defaultAttackerBounds()
	at := time.Now().UTC()
	rows, rowLimited, readAt, e := a.loadAttackerRows(ctx, filter, minutes, bounds.RowLimit)
	if e != nil {
		if errors.Is(e, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return attackerIncompleteView(minutes, filter, at, bounds, "time_limit"), nil
		}
		return attackerView{}, e
	}
	if !readAt.IsZero() {
		at = readAt
	}
	bounds.RowLimited = rowLimited
	aggregate := aggregateAttackerRows(rows, bounds)
	return attackerView{
		Minutes: minutes, Filters: attackerFilterEcho(filter), At: at,
		From:                at.Add(-time.Duration(minutes) * time.Minute),
		Complete:            len(aggregate.reasons) == 0,
		IncompleteReasons:   aggregate.reasons,
		Limits:              attackerLimitsFor(bounds, len(rows)),
		Groups:              aggregate.groups,
		GroupsOmitted:       aggregate.groupOmitted,
		AddressesConsidered: aggregate.addressesConsidered,
	}, nil
}

// attackerLimitsFor reports the bounds and the rows covered by one answer.
func attackerLimitsFor(bounds attackerBounds, rowsScanned int) attackerLimits {
	return attackerLimits{
		RowsScanned: rowsScanned, RowLimit: bounds.RowLimit, AddressLimit: bounds.AddressLimit,
		GroupLimit: bounds.GroupLimit, AddressListLimit: bounds.AddressListLimit,
		TimeLimitMS: int(attackerReadTimeout / time.Millisecond),
	}
}

// attackerIncompleteView is the explicit incomplete answer for a read that hit
// its time limit.
func attackerIncompleteView(minutes int, filter liveTrafficFilter, at time.Time, bounds attackerBounds, reason string) attackerView {
	return attackerView{
		Minutes: minutes, Filters: attackerFilterEcho(filter), At: at,
		From:              at.Add(-time.Duration(minutes) * time.Minute),
		Complete:          false,
		IncompleteReasons: []string{reason},
		Limits:            attackerLimitsFor(bounds, 0),
		Groups:            []attackerGroup{},
	}
}

// loadAttackerRows reads the window's stored metadata in one ordered query,
// bounded to one row past the limit so hitting the limit is detectable. Only
// existing access_logs columns are read; no request content or evidence.
func (a *App) loadAttackerRows(ctx context.Context, filter liveTrafficFilter, minutes, rowLimit int) ([]attackerRow, bool, time.Time, error) {
	where, args := filter.where("l", []any{minutes})
	limitArg := strconv.Itoa(len(args) + 1)
	query := `SELECT now(), l.at, l.peer, l.site_id, coalesce(s.name, ''), l.method, l.path_class,
		l.blocked, l.response_source, (` + liveObservedSQL("l") + `) AS observed,
		coalesce(l.signals, '[]'::jsonb), coalesce(l.managed_signatures->'rule_ids', '[]'::jsonb),
		coalesce(l.rule_results, '[]'::jsonb), l.client_fingerprint
		FROM access_logs l LEFT JOIN sites s ON s.id=l.site_id
		WHERE l.at >= now() - make_interval(mins => $1) AND l.at <= now() AND ` + where + `
		ORDER BY l.at ASC, l.id ASC LIMIT $` + limitArg
	args = append(args, rowLimit+1)
	rows, e := a.db.Query(ctx, query, args...)
	if e != nil {
		return nil, false, time.Time{}, fmt.Errorf("read attacker-view rows: %w", e)
	}
	defer rows.Close()
	out := make([]attackerRow, 0, 256)
	var readAt time.Time
	for rows.Next() {
		row, scanErr := scanAttackerRow(rows, &readAt)
		if scanErr != nil {
			return nil, false, readAt, scanErr
		}
		if len(out) >= rowLimit {
			return out, true, readAt, nil
		}
		out = append(out, row)
	}
	if e = rows.Err(); e != nil {
		return nil, false, readAt, fmt.Errorf("read attacker-view rows: %w", e)
	}
	return out, false, readAt, nil
}

// attackerRowScanner is the subset of pgx.Rows used to scan one row.
type attackerRowScanner interface {
	Scan(dest ...any) error
}

// scanAttackerRow reads one stored access row and decodes its metadata.
func scanAttackerRow(scanner attackerRowScanner, readAt *time.Time) (attackerRow, error) {
	var row attackerRow
	var signalsRaw, managedRaw, resultsRaw []byte
	e := scanner.Scan(readAt, &row.at, &row.peer, &row.siteID, &row.siteName, &row.method,
		&row.pathClass, &row.blocked, &row.responseSource, &row.observed,
		&signalsRaw, &managedRaw, &resultsRaw, &row.fingerprint)
	if e != nil {
		return row, fmt.Errorf("scan attacker-view row: %w", e)
	}
	if e := decodeAttackerRow(&row, signalsRaw, managedRaw, resultsRaw); e != nil {
		return row, e
	}
	return row, nil
}

// decodeAttackerRow decodes the signals, managed rule ids and rule results.
func decodeAttackerRow(row *attackerRow, signalsRaw, managedRaw, resultsRaw []byte) error {
	if len(signalsRaw) > 0 {
		if e := json.Unmarshal(signalsRaw, &row.signals); e != nil {
			return fmt.Errorf("decode attacker-view signals: %w", e)
		}
	}
	if len(managedRaw) > 0 {
		if e := decodeAttackerManagedRules(row, managedRaw); e != nil {
			return e
		}
	}
	if len(resultsRaw) > 0 {
		if e := decodeAttackerRuleResults(row, resultsRaw); e != nil {
			return e
		}
	}
	return nil
}

// decodeAttackerManagedRules adds the stored managed rule ids to the row.
func decodeAttackerManagedRules(row *attackerRow, raw []byte) error {
	var ids []int
	if e := json.Unmarshal(raw, &ids); e != nil {
		return fmt.Errorf("decode attacker-view managed rules: %w", e)
	}
	for _, id := range ids {
		if id > 0 {
			row.addRule(int64(id))
		}
	}
	return nil
}

// decodeAttackerRuleResults adds matched custom and emergency rule ids.
func decodeAttackerRuleResults(row *attackerRow, raw []byte) error {
	var results []RuleResult
	if e := json.Unmarshal(raw, &results); e != nil {
		return fmt.Errorf("decode attacker-view rule results: %w", e)
	}
	for _, result := range results {
		if result.Result == "matched" {
			row.addRule(result.RuleID)
		}
	}
	return nil
}
