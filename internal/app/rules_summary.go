package app

import (
	"encoding/json"
	"net/http"
	"time"
)

// Rule list reads (#610): list_rules and GET /api/rules keep the complete rule
// records by default (?summary=true returns the compact rows). The summary
// carries id, site_id, name, action, status, enabled, expires_at, revision,
// created_by and updated_by (the actor of that revision) without the rule spec;
// a workspace holds at most 1000 stored rules (100 per application), so the
// summary stays bounded while the complete form can grow with rule size. Every
// row also carries the rule's effectiveness verdict: effective,
// effective_scope, effective_source, effective_reason and effective_policies.

const ruleStatusColumn = `CASE WHEN NOT enabled THEN CASE WHEN expires_at IS NULL THEN 'draft' ELSE 'disabled' END WHEN expires_at<=now() THEN 'expired' ELSE spec->>'action' END AS status`

const ruleListSelect = `SELECT id,site_id,spec,''::text AS name,''::text AS action,enabled,expires_at,revision,created_by,updated_by,created_at,updated_at,` + ruleStatusColumn + ` FROM rules`

const ruleSummarySelect = `SELECT id,site_id,NULL::jsonb AS spec,spec->>'name' AS name,spec->>'action' AS action,enabled,expires_at,revision,created_by,updated_by,NULL::timestamptz AS created_at,NULL::timestamptz AS updated_at,` + ruleStatusColumn + ` FROM rules`

// ruleListRow is one rule list record. Name and action are present on summary
// rows only, spec and the timestamps on complete rows only.
type ruleListRow struct {
	ID                int64              `json:"id"`
	SiteID            int64              `json:"site_id"`
	Spec              json.RawMessage    `json:"spec,omitempty"`
	Name              string             `json:"name,omitempty"`
	Action            string             `json:"action,omitempty"`
	Enabled           bool               `json:"enabled"`
	ExpiresAt         *time.Time         `json:"expires_at"`
	Revision          int64              `json:"revision"`
	CreatedBy         string             `json:"created_by"`
	UpdatedBy         string             `json:"updated_by"`
	CreatedAt         *time.Time         `json:"created_at,omitempty"`
	UpdatedAt         *time.Time         `json:"updated_at,omitempty"`
	Status            string             `json:"status"`
	Effective         bool               `json:"effective"`
	EffectiveScope    string             `json:"effective_scope"`
	EffectiveSource   string             `json:"effective_source"`
	EffectiveReason   string             `json:"effective_reason"`
	EffectivePolicies []ruleEffectPolicy `json:"effective_policies"`
}

// listRules serves GET /api/rules and the MCP list_rules tool.
func (a *App) listRules(w http.ResponseWriter, r *http.Request, i identity) error {
	return a.listRulesForScope(w, r, i.ApplicationScope)
}

func (a *App) listRulesForScope(w http.ResponseWriter, r *http.Request, scope []int64) error {
	where, args := "", []any{}
	if scope != nil {
		where, args = " WHERE site_id=ANY($1)", []any{scope}
	}
	query := ruleListSelect
	if r.URL.Query().Get("summary") == "true" {
		query = ruleSummarySelect
	}
	entries, e := a.readRuleList(r, query+where+" ORDER BY id", args)
	if e != nil {
		return e
	}
	effects, e := loadRuleEffectiveness(r.Context(), a.db, scope)
	if e != nil {
		return e
	}
	for n := range entries {
		setRuleEffectiveness(&entries[n], effects[entries[n].SiteID])
	}
	respond(w, 200, entries)
	return nil
}

func (a *App) readRuleList(r *http.Request, query string, args []any) ([]ruleListRow, error) {
	rows, e := a.db.Query(r.Context(), query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	entries := []ruleListRow{}
	for rows.Next() {
		var row ruleListRow
		var spec []byte
		if e = rows.Scan(&row.ID, &row.SiteID, &spec, &row.Name, &row.Action, &row.Enabled, &row.ExpiresAt, &row.Revision, &row.CreatedBy, &row.UpdatedBy, &row.CreatedAt, &row.UpdatedAt, &row.Status); e != nil {
			return nil, e
		}
		if spec != nil {
			row.Spec = json.RawMessage(spec)
		}
		entries = append(entries, row)
	}
	return entries, rows.Err()
}

// setRuleEffectiveness fills a row's verdict. An expired activation no longer
// applies; every other status (observe, block and deception actions) is live.
func setRuleEffectiveness(row *ruleListRow, site *ruleEffectSite) {
	verdict := site.verdict(row.ID, row.Status)
	row.Effective = verdict.Effective
	row.EffectiveScope = verdict.Scope
	row.EffectiveSource = verdict.Source
	row.EffectiveReason = verdict.Reason
	row.EffectivePolicies = verdict.Policies
}
