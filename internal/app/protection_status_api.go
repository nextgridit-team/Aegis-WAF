package app

import (
	"net/http"
)

// siteListQuery returns every application with the existing fields. When
// scope is non-nil the read is limited to those application ids for a scoped
// caller.
const siteListQuery = `SELECT coalesce(jsonb_agg(x),'[]'::jsonb) FROM (SELECT ` + siteListColumns + `,coalesce((SELECT (aa.settings->>'enabled')::bool FROM application_access aa WHERE aa.site_id=s.id),false) AS access_required,p.settings AS protection,h.settings AS headers,coalesce((SELECT jsonb_agg(jsonb_build_object('id',pol.id,'name',pol.spec->>'name','mode',pol.spec->>'mode','revision',pol.revision,'source_cidrs',b.source_cidrs,'priority',b.priority) ORDER BY b.priority,pol.id) FROM policy_assignments b JOIN policies pol ON pol.id=b.policy_id WHERE b.site_id=s.id),'[]'::jsonb) AS policies FROM sites s LEFT JOIN protection_settings p ON p.site_id=s.id LEFT JOIN proxy_headers h ON h.site_id=s.id WHERE ($1::bigint[] IS NULL OR s.id=ANY($1)) AND ($2::text='' OR $2::text=ANY(s.technologies)) ORDER BY s.id) x`

// serveSiteList answers GET /api/sites and the MCP list_applications tool.
// The default keeps the existing complete fields; ?summary=true returns the
// compact summaries. ?technology=<label> selects applications carrying that
// label. Each application carries the server-computed protection_status.
// With include_totals=1 the response is {applications, protection_totals};
// otherwise it stays the existing array so older clients keep working.
func (a *App) serveSiteList(w http.ResponseWriter, r *http.Request, scope []int64) error {
	technology, e := siteTechnologyFilter(r)
	if e != nil {
		return e
	}
	if r.URL.Query().Get("summary") == "true" {
		return a.serveSiteSummary(w, r, scope, technology)
	}
	var data []byte
	if e := a.db.QueryRow(r.Context(), siteListQuery, scope, technology).Scan(&data); e != nil {
		return e
	}
	return a.respondSiteRows(w, r, scope, technology, data)
}

// respondSiteRows annotates the decoded application rows with their
// server-computed protection status and answers the include_totals form. The
// statuses and totals cover the same technology-filtered set as the rows.
func (a *App) respondSiteRows(w http.ResponseWriter, r *http.Request, scope []int64, technology string, data []byte) error {
	rows, e := decodeSiteRows(data)
	if e != nil {
		return e
	}
	statuses, totals, e := a.scopeProtectionStatuses(r.Context(), scope, technology)
	if e != nil {
		return e
	}
	bySite := make(map[int64]protectionStatus, len(statuses))
	for _, status := range statuses {
		bySite[status.SiteID] = status.ProtectionStatus
	}
	for _, row := range rows {
		if id, ok := row["id"].(float64); ok {
			row["protection_status"] = bySite[int64(id)]
		}
	}
	if r.URL.Query().Get("include_totals") == "1" || r.URL.Query().Get("include_totals") == "true" {
		respond(w, 200, map[string]any{"applications": rows, "protection_totals": totals})
		return nil
	}
	respond(w, 200, rows)
	return nil
}
