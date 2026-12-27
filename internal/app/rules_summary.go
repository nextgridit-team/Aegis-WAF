package app

import "net/http"

// Rule list reads (#610): list_rules and GET /api/rules keep the complete rule
// records by default (?summary=true returns the compact rows). The summary
// carries id, site_id, name, action, status, enabled, expires_at, revision,
// created_by and updated_by (the actor of that revision) without the rule spec;
// a workspace holds at most 1000 stored rules (100 per application), so the
// summary stays bounded while the complete form can grow with rule size.

const ruleListColumns = `id,site_id,spec,enabled,expires_at,revision,created_at,updated_at,created_by,updated_by,CASE WHEN NOT enabled THEN CASE WHEN expires_at IS NULL THEN 'draft' ELSE 'disabled' END WHEN expires_at<=now() THEN 'expired' ELSE spec->>'action' END AS status`

const ruleSummaryColumns = `id,site_id,spec->>'name' AS name,spec->>'action' AS action,enabled,expires_at,revision,created_by,updated_by,CASE WHEN NOT enabled THEN CASE WHEN expires_at IS NULL THEN 'draft' ELSE 'disabled' END WHEN expires_at<=now() THEN 'expired' ELSE spec->>'action' END AS status`

// listRules serves GET /api/rules and the MCP list_rules tool.
func (a *App) listRules(w http.ResponseWriter, r *http.Request, i identity) error {
	return a.listRulesForScope(w, r, i.ApplicationScope)
}

func (a *App) listRulesForScope(w http.ResponseWriter, r *http.Request, scope []int64) error {
	where, args := "", []any{}
	if scope != nil {
		where, args = " WHERE site_id=ANY($1)", []any{scope}
	}
	if r.URL.Query().Get("summary") == "true" {
		return a.listArgs(w, r, "SELECT "+ruleSummaryColumns+" FROM rules"+where+" ORDER BY id", args...)
	}
	return a.listArgs(w, r, "SELECT "+ruleListColumns+" FROM rules"+where+" ORDER BY id", args...)
}
