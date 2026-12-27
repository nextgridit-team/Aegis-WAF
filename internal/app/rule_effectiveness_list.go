package app

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

const ruleListSelect = `SELECT id,site_id,spec,enabled,expires_at,revision,created_at,updated_at,CASE WHEN NOT enabled THEN CASE WHEN expires_at IS NULL THEN 'draft' ELSE 'disabled' END WHEN expires_at<=now() THEN 'expired' ELSE spec->>'action' END AS status FROM rules WHERE ($1::bigint[] IS NULL OR site_id=ANY($1)) ORDER BY id`

// ruleListRow is one rule list record with the rule's effectiveness verdict.
type ruleListRow struct {
	ID                int64              `json:"id"`
	SiteID            int64              `json:"site_id"`
	Spec              json.RawMessage    `json:"spec"`
	Enabled           bool               `json:"enabled"`
	ExpiresAt         *time.Time         `json:"expires_at"`
	Revision          int64              `json:"revision"`
	CreatedAt         time.Time          `json:"created_at"`
	UpdatedAt         time.Time          `json:"updated_at"`
	Status            string             `json:"status"`
	Effective         bool               `json:"effective"`
	EffectiveScope    string             `json:"effective_scope"`
	EffectiveSource   string             `json:"effective_source"`
	EffectiveReason   string             `json:"effective_reason"`
	EffectivePolicies []ruleEffectPolicy `json:"effective_policies"`
}

// serveRuleList answers with the rules of the selected applications and
// whether each one takes effect; a nil scope selects every application.
func (a *App) serveRuleList(w http.ResponseWriter, r *http.Request, scope []int64) error {
	entries, e := a.readRuleList(r.Context(), scope)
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

func (a *App) readRuleList(ctx context.Context, scope []int64) ([]ruleListRow, error) {
	rows, e := a.db.Query(ctx, ruleListSelect, scope)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	entries := []ruleListRow{}
	for rows.Next() {
		var row ruleListRow
		if e = rows.Scan(&row.ID, &row.SiteID, &row.Spec, &row.Enabled, &row.ExpiresAt, &row.Revision, &row.CreatedAt, &row.UpdatedAt, &row.Status); e != nil {
			return nil, e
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
