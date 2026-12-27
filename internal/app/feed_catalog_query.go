package app

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Rule-catalogue lookup (#552): agents need to answer "is there a rule for
// this CVE or technology?" without downloading the whole catalogue. Filters
// are exact and validated, the summary form omits the rule spec, and the
// unfiltered default read stays the complete list for existing clients.

const ruleCatalogueLimitMax = 200

var ruleCatalogueParams = map[string]bool{
	"cve": true, "technology": true, "pack": true, "updated_since": true,
	"summary": true, "limit": true, "offset": true,
}

type ruleCatalogueQuery struct {
	cve          string
	technology   string
	pack         string
	updatedSince *time.Time
	summary      bool
	limit        int
	offset       int
}

// listRuleCatalogue serves GET /api/rule-catalog.
func (a *App) listRuleCatalogue(w http.ResponseWriter, r *http.Request, _ identity) error {
	query, e := parseRuleCatalogueQuery(r)
	if e != nil {
		return e
	}
	sql, args := ruleCatalogueSelect(query)
	return a.listArgs(w, r, sql, args...)
}

func parseRuleCatalogueQuery(r *http.Request) (ruleCatalogueQuery, error) {
	values := r.URL.Query()
	for name := range values {
		if !ruleCatalogueParams[name] {
			return ruleCatalogueQuery{}, invalid("unknown filter " + name)
		}
	}
	var q ruleCatalogueQuery
	if e := q.parseCVE(values.Get("cve")); e != nil {
		return q, e
	}
	if e := q.parseTechnology(values.Get("technology")); e != nil {
		return q, e
	}
	if e := q.parsePack(values.Get("pack")); e != nil {
		return q, e
	}
	if e := q.parseUpdatedSince(values.Get("updated_since")); e != nil {
		return q, e
	}
	if e := q.parseSummary(values.Get("summary")); e != nil {
		return q, e
	}
	if e := q.parseLimit(values.Get("limit")); e != nil {
		return q, e
	}
	if e := q.parseOffset(values.Get("offset")); e != nil {
		return q, e
	}
	return q, nil
}

func (q *ruleCatalogueQuery) parseCVE(value string) error {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return nil
	}
	if !cveName.MatchString(value) {
		return invalid("cve must be a CVE identifier such as CVE-2024-1234")
	}
	q.cve = value
	return nil
}

func (q *ruleCatalogueQuery) parseTechnology(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if len(value) > 64 || strings.ContainsAny(value, "\r\n\x00") {
		return invalid("technology must be a label of 1–64 bytes")
	}
	q.technology = value
	return nil
}

func (q *ruleCatalogueQuery) parsePack(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if len(value) > 120 || strings.ContainsAny(value, "\r\n\x00") {
		return invalid("pack must be a name of 1–120 bytes")
	}
	q.pack = value
	return nil
}

func (q *ruleCatalogueQuery) parseUpdatedSince(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	stamp, e := time.Parse(time.RFC3339Nano, value)
	if e != nil {
		return invalid("updated_since must be an RFC3339 timestamp")
	}
	q.updatedSince = &stamp
	return nil
}

func (q *ruleCatalogueQuery) parseSummary(value string) error {
	switch strings.TrimSpace(value) {
	case "", "false":
		return nil
	case "true":
		q.summary = true
		return nil
	}
	return invalid("summary must be true or false")
}

func (q *ruleCatalogueQuery) parseLimit(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	limit, e := strconv.Atoi(value)
	if e != nil || limit < 1 || limit > ruleCatalogueLimitMax {
		return invalid(fmt.Sprintf("limit must be between 1 and %d", ruleCatalogueLimitMax))
	}
	q.limit = limit
	return nil
}

func (q *ruleCatalogueQuery) parseOffset(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	offset, e := strconv.Atoi(value)
	if e != nil || offset < 0 {
		return invalid("offset must be a non-negative integer")
	}
	q.offset = offset
	return nil
}

const ruleCatalogueOfficialExpression = `(f.url='` + communityFeedURL + `' AND EXISTS(SELECT 1 FROM built_in_rule_feeds b WHERE b.key='aegis-community' AND b.feed_id=f.id))`

// ruleCatalogueRecommendedExpression marks the official feed's curated default
// selection; a legacy release without one marks every active official rule.
const ruleCatalogueRecommendedExpression = `(` + ruleCatalogueOfficialExpression + ` AND (coalesce(jsonb_exists(f.selection->'recommended',c.entry_id),false) OR (NOT coalesce(f.selection ? 'recommended',false) AND coalesce(c.metadata->>'deprecated_by','')='')))`

// ruleCatalogueRetirementColumns reports rule retirement and the curated
// recommended default alongside the shared catalogue columns.
const ruleCatalogueRetirementColumns = `(coalesce(c.metadata->>'deprecated_by','') <> '') AS retired,coalesce(c.metadata->>'deprecated_by','') AS replaced_by,` + ruleCatalogueRecommendedExpression + ` AS recommended`

const ruleCatalogueFullColumns = `c.id,c.feed_id,c.entry_id,c.revision,c.digest,c.spec,c.metadata,c.metadata->>'pack' AS pack,c.metadata->'cves' AS cves,c.metadata->'technology' AS technology,coalesce((c.metadata->>'technology_scoped')::boolean,false) AS technology_scoped,c.updated_at,f.name AS feed_name,c.available,` + ruleCatalogueOfficialExpression + ` AS official,` + ruleCatalogueRetirementColumns

const ruleCatalogueSummaryColumns = `c.id,c.feed_id,c.entry_id,c.revision,c.digest,c.spec->>'name' AS name,c.metadata->>'pack' AS pack,c.metadata->'cves' AS cves,c.metadata->'technology' AS technology,coalesce((c.metadata->>'technology_scoped')::boolean,false) AS technology_scoped,c.updated_at,f.name AS feed_name,c.available,` + ruleCatalogueOfficialExpression + ` AS official,` + ruleCatalogueRetirementColumns

// ruleCatalogueSelect builds the filtered, ordered catalogue read. Every
// filter value is a bind parameter; an unfiltered call returns the complete
// available catalogue in the original order.
func ruleCatalogueSelect(q ruleCatalogueQuery) (string, []any) {
	where := []string{"c.available"}
	args := []any{}
	add := func(condition string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(condition, len(args)))
	}
	if q.cve != "" {
		add("c.metadata->'cves' ? $%d", q.cve)
	}
	if q.technology != "" {
		add("EXISTS(SELECT 1 FROM jsonb_array_elements_text(c.metadata->'technology') AS t(label) WHERE lower(t.label)=lower($%d))", q.technology)
	}
	if q.pack != "" {
		add("c.metadata->>'pack' = $%d", q.pack)
	}
	if q.updatedSince != nil {
		add("c.updated_at > $%d", *q.updatedSince)
	}
	columns := ruleCatalogueFullColumns
	if q.summary {
		columns = ruleCatalogueSummaryColumns
	}
	sql := "SELECT " + columns + " FROM rule_catalog c JOIN rule_feeds f ON f.id=c.feed_id WHERE " + strings.Join(where, " AND ") + " ORDER BY c.id"
	if q.limit > 0 {
		args = append(args, q.limit)
		sql += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if q.offset > 0 {
		args = append(args, q.offset)
		sql += fmt.Sprintf(" OFFSET $%d", len(args))
	}
	return sql, args
}
