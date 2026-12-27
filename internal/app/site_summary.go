package app

import (
	"encoding/json"
	"net/http"
)

// siteSummaryQuery returns one compact row per application: identity, enabled
// state and the policy assignments (id, name, mode, revision, CIDRs,
// priority), without settings, header or certificate objects.
const siteSummaryQuery = `SELECT coalesce(jsonb_agg(x),'[]'::jsonb) FROM (SELECT s.id,s.name,s.hostnames,s.technologies,s.enabled,coalesce((SELECT jsonb_agg(jsonb_build_object('id',pol.id,'name',pol.spec->>'name','mode',pol.spec->>'mode','revision',pol.revision,'source_cidrs',b.source_cidrs,'priority',b.priority) ORDER BY b.priority,pol.id) FROM policy_assignments b JOIN policies pol ON pol.id=b.policy_id WHERE b.site_id=s.id),'[]'::jsonb) AS policies FROM sites s WHERE ($1::bigint[] IS NULL OR s.id=ANY($1)) AND ($2::text='' OR $2::text=ANY(s.technologies)) ORDER BY s.id) x`

// serveSiteSummary answers GET /api/sites?summary=true and the MCP
// list_applications default: the compact application rows plus the same
// server-computed protection_status, technology filter and include_totals
// behavior as the full list.
func (a *App) serveSiteSummary(w http.ResponseWriter, r *http.Request, scope []int64, technology string) error {
	var data []byte
	if e := a.db.QueryRow(r.Context(), siteSummaryQuery, scope, technology).Scan(&data); e != nil {
		return e
	}
	return a.respondSiteRows(w, r, scope, technology, data)
}

// decodeSiteRows unmarshals a site list payload into rows for status
// annotation.
func decodeSiteRows(data []byte) ([]map[string]any, error) {
	var rows []map[string]any
	if e := json.Unmarshal(data, &rows); e != nil {
		return nil, e
	}
	return rows, nil
}
