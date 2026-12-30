package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// API contract agent reads (#593 stage 3): compact per-application reads for
// the endpoint inventory summary, the top contract violations by endpoint and
// the observed undeclared endpoints. Each read is bounded by the application,
// a time window or row limit, and the application-scope rules of the normal
// management reads. The complete endpoint inventory with parameters and
// content types stays at GET /api/sites/{id}/api-contract/endpoints.

const (
	contractViolationsMinutesDefault = 60
	contractViolationsMinutesMax     = 1440
	contractViolationsLimitDefault   = 10
	contractViolationsLimitMax       = 50
	contractViolationsRulesShown     = 8
	contractUndeclaredReadDefault    = 50
	contractUndeclaredReadMax        = contractUndeclaredTrafficLimit
	contractViolationsReadTimeout    = 8 * time.Second
)

// contractSummaryResponse is the compact inventory read for one application.
type contractSummaryResponse struct {
	SiteID         int64                      `json:"site_id"`
	Contract       contractSummaryInfo        `json:"contract"`
	Enforcement    contractSummaryEnforcement `json:"enforcement"`
	Declared       int64                      `json:"declared"`
	DeclaredSeen   int64                      `json:"declared_seen"`
	DeclaredUnseen int64                      `json:"declared_unseen"`
	Undeclared     int64                      `json:"undeclared"`
	Requests       int64                      `json:"requests"`
	LastSeen       *time.Time                 `json:"last_seen,omitempty"`
}

type contractSummaryInfo struct {
	ID        int64     `json:"id"`
	Endpoints int       `json:"endpoints"`
	Actor     string    `json:"actor"`
	CreatedAt time.Time `json:"created_at"`
}

type contractSummaryEnforcement struct {
	Revision            int64  `json:"revision"`
	SchemaViolations    string `json:"schema_violations"`
	UndeclaredEndpoints string `json:"undeclared_endpoints"`
	Exceptions          int    `json:"exceptions"`
}

// contractTopViolationRule is one rule/field mismatch count at an endpoint.
type contractTopViolationRule struct {
	Rule  string `json:"rule"`
	Field string `json:"field"`
	Count int64  `json:"count"`
}

// contractTopViolationEndpoint is one endpoint's violation aggregate.
type contractTopViolationEndpoint struct {
	Endpoint   string                     `json:"endpoint"`
	Requests   int64                      `json:"requests"`
	Violations int64                      `json:"violations"`
	Rules      []contractTopViolationRule `json:"rules"`
}

type contractViolationsResponse struct {
	SiteID    int64                          `json:"site_id"`
	Minutes   int                            `json:"minutes"`
	Limit     int                            `json:"limit"`
	Endpoints []contractTopViolationEndpoint `json:"endpoints"`
}

type contractUndeclaredEndpoint struct {
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	RequestCount int64     `json:"request_count"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

type contractUndeclaredResponse struct {
	SiteID    int64                        `json:"site_id"`
	Limit     int                          `json:"limit"`
	Total     int64                        `json:"total"`
	Endpoints []contractUndeclaredEndpoint `json:"endpoints"`
}

// apiContractSummary serves the compact inventory summary for one application.
func (a *App) apiContractSummary(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := resourceID(r)
	if e != nil {
		return e
	}
	summary, e := a.contractInventorySummary(r.Context(), site)
	if e != nil {
		return e
	}
	respond(w, 200, summary)
	return nil
}

// contractInventorySummary merges the current contract, enforcement state and
// observed traffic totals without reading the full endpoint inventory.
func (a *App) contractInventorySummary(ctx context.Context, site int64) (contractSummaryResponse, error) {
	out := contractSummaryResponse{SiteID: site}
	e := a.db.QueryRow(ctx,
		"SELECT id,endpoints,actor,created_at FROM api_contracts WHERE site_id=$1 ORDER BY id DESC LIMIT 1", site).
		Scan(&out.Contract.ID, &out.Contract.Endpoints, &out.Contract.Actor, &out.Contract.CreatedAt)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, apiError{404, "no API contract imported"}
	}
	if e != nil {
		return out, e
	}
	enforcement, e := readContractEnforcement(ctx, a.db, site)
	if e != nil {
		return out, e
	}
	out.Enforcement = contractSummaryEnforcement{
		Revision:            enforcement.Revision,
		SchemaViolations:    enforcement.SchemaViolations,
		UndeclaredEndpoints: enforcement.UndeclaredEndpoints,
		Exceptions:          len(enforcement.Exceptions),
	}
	var seen, undeclared int64
	var requests int64
	var lastSeen *time.Time
	e = a.db.QueryRow(ctx,
		"SELECT count(*) FILTER (WHERE declared), count(*) FILTER (WHERE NOT declared), coalesce(sum(request_count),0), max(last_seen) FROM api_endpoint_traffic WHERE site_id=$1", site).
		Scan(&seen, &undeclared, &requests, &lastSeen)
	if e != nil {
		return out, e
	}
	out.Declared = int64(out.Contract.Endpoints)
	out.DeclaredSeen = seen
	if out.DeclaredUnseen = out.Declared - seen; out.DeclaredUnseen < 0 {
		out.DeclaredUnseen = 0
	}
	out.Undeclared, out.Requests, out.LastSeen = undeclared, requests, lastSeen
	return out, nil
}

// apiContractViolations serves the top violations by endpoint for one
// application over a bounded time window.
func (a *App) apiContractViolations(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := resourceID(r)
	if e != nil {
		return e
	}
	query, e := parseContractViolationsQuery(r)
	if e != nil {
		return e
	}
	endpoints, e := a.contractTopViolations(r.Context(), site, query)
	if e != nil {
		return e
	}
	respond(w, 200, contractViolationsResponse{SiteID: site, Minutes: query.minutes, Limit: query.limit, Endpoints: endpoints})
	return nil
}

type contractViolationsQuery struct {
	minutes, limit int
}

// parseContractViolationsQuery validates the optional window and endpoint
// limit; unknown parameters are refused by name.
func parseContractViolationsQuery(r *http.Request) (contractViolationsQuery, error) {
	values := r.URL.Query()
	for name := range values {
		if name != "minutes" && name != "limit" {
			return contractViolationsQuery{}, invalid("unknown parameter " + name)
		}
	}
	q := contractViolationsQuery{minutes: contractViolationsMinutesDefault, limit: contractViolationsLimitDefault}
	if e := parseContractBoundedInt(values.Get("minutes"), "minutes", 1, contractViolationsMinutesMax, &q.minutes); e != nil {
		return q, e
	}
	if e := parseContractBoundedInt(values.Get("limit"), "limit", 1, contractViolationsLimitMax, &q.limit); e != nil {
		return q, e
	}
	return q, nil
}

// parseContractBoundedInt parses one optional bounded integer parameter into
// its destination, leaving the default when the value is absent.
func parseContractBoundedInt(value, field string, minimum, maximum int, dst *int) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	parsed, e := strconv.Atoi(value)
	if e != nil || parsed < minimum || parsed > maximum {
		return refused(fmt.Sprintf("%s must be between %d and %d", field, minimum, maximum),
			refusalProblem{Code: codeOutOfRange, Field: field, Received: value, Limit: rangeLimit(minimum, maximum), Hint: fmt.Sprintf("set %s between %d and %d", field, minimum, maximum)})
	}
	*dst = parsed
	return nil
}

// contractTopViolations aggregates recorded contract violations for one
// application in the requested window, ordered by violation count then
// endpoint. Requests are distinct access rows; rules are the top mismatches
// at each endpoint.
func (a *App) contractTopViolations(ctx context.Context, site int64, query contractViolationsQuery) ([]contractTopViolationEndpoint, error) {
	if e := a.requireContract(ctx, site); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, contractViolationsReadTimeout)
	defer cancel()
	rows, e := a.db.Query(ctx, contractViolationsReadSQL, site, query.minutes, query.limit, contractViolationsRulesShown)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []contractTopViolationEndpoint{}
	for rows.Next() {
		var endpoint string
		var requests, violations int64
		var rule, field *string
		var count *int64
		if e = rows.Scan(&endpoint, &requests, &violations, &rule, &field, &count); e != nil {
			return nil, e
		}
		if len(out) == 0 || out[len(out)-1].Endpoint != endpoint {
			out = append(out, contractTopViolationEndpoint{Endpoint: endpoint, Requests: requests, Violations: violations, Rules: []contractTopViolationRule{}})
		}
		if rule != nil && count != nil {
			entry := contractTopViolationRule{Rule: *rule, Count: *count}
			if field != nil {
				entry.Field = *field
			}
			out[len(out)-1].Rules = append(out[len(out)-1].Rules, entry)
		}
	}
	return out, rows.Err()
}

// contractViolationsReadSQL bounds one application's window by the site/time
// index, ranks endpoints by total violations and keeps the top rules per
// endpoint. The jsonb type guard keeps a malformed stored value from failing
// the lateral expansion.
const contractViolationsReadSQL = `WITH recent AS (
  SELECT a.id,
         elem->>'endpoint' AS endpoint,
         elem->>'rule' AS rule,
         elem->>'field' AS field
  FROM access_logs a
  CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(a.api_contract_violations)='array' THEN a.api_contract_violations ELSE '[]'::jsonb END) elem
  WHERE a.site_id=$1 AND a.at >= now() - ($2::int * interval '1 minute')
),
totals AS (
  SELECT endpoint, count(*) AS violations, count(DISTINCT id) AS requests
  FROM recent
  GROUP BY endpoint
  ORDER BY violations DESC, endpoint
  LIMIT $3
),
rules AS (
  SELECT endpoint, rule, field, count(*) AS count,
         row_number() OVER (PARTITION BY endpoint ORDER BY count(*) DESC, rule, field) AS position
  FROM recent
  WHERE endpoint IN (SELECT endpoint FROM totals)
  GROUP BY endpoint, rule, field
)
SELECT t.endpoint, t.requests, t.violations, r.rule, r.field, r.count
FROM totals t
LEFT JOIN rules r ON r.endpoint=t.endpoint AND r.position <= $4
ORDER BY t.violations DESC, t.endpoint, r.position`

// apiContractUndeclared serves the observed undeclared endpoints for one
// application.
func (a *App) apiContractUndeclared(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := resourceID(r)
	if e != nil {
		return e
	}
	values := r.URL.Query()
	limit := contractUndeclaredReadDefault
	if e = parseContractQueryParams(values, map[string]bool{"limit": true}); e != nil {
		return e
	}
	if e = parseContractBoundedInt(values.Get("limit"), "limit", 1, contractUndeclaredReadMax, &limit); e != nil {
		return e
	}
	out, e := a.contractUndeclaredEndpoints(r.Context(), site, limit)
	if e != nil {
		return e
	}
	respond(w, 200, out)
	return nil
}

// parseContractQueryParams refuses every query parameter outside the set.
func parseContractQueryParams(values map[string][]string, allowed map[string]bool) error {
	for name := range values {
		if !allowed[name] {
			return invalid("unknown parameter " + name)
		}
	}
	return nil
}

// contractUndeclaredEndpoints reads the retained undeclared traffic rows,
// ordered by request count then most recently seen.
func (a *App) contractUndeclaredEndpoints(ctx context.Context, site int64, limit int) (contractUndeclaredResponse, error) {
	out := contractUndeclaredResponse{SiteID: site, Limit: limit, Endpoints: []contractUndeclaredEndpoint{}}
	if e := a.requireContract(ctx, site); e != nil {
		return out, e
	}
	rows, e := a.db.Query(ctx, `SELECT method,path,request_count,first_seen,last_seen,count(*) OVER ()
		FROM api_endpoint_traffic WHERE site_id=$1 AND NOT declared
		ORDER BY request_count DESC, last_seen DESC, path, method LIMIT $2`, site, limit)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var endpoint contractUndeclaredEndpoint
		if e = rows.Scan(&endpoint.Method, &endpoint.Path, &endpoint.RequestCount, &endpoint.FirstSeen, &endpoint.LastSeen, &out.Total); e != nil {
			return out, e
		}
		out.Endpoints = append(out.Endpoints, endpoint)
	}
	return out, rows.Err()
}

// requireContract answers the same 404 as the other contract reads when the
// application has no imported contract.
func (a *App) requireContract(ctx context.Context, site int64) error {
	var exists bool
	if e := a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM api_contracts WHERE site_id=$1)", site).Scan(&exists); e != nil {
		return e
	}
	if !exists {
		return apiError{404, "no API contract imported"}
	}
	return nil
}
