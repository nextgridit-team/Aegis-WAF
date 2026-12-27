package app

import (
	"context"
	"encoding/json"
	"time"
)

const ruleListSelect = `SELECT id,site_id,spec,enabled,expires_at,revision,created_at,updated_at,CASE WHEN NOT enabled THEN CASE WHEN expires_at IS NULL THEN 'draft' ELSE 'disabled' END WHEN expires_at<=now() THEN 'expired' ELSE spec->>'action' END AS status FROM rules ORDER BY id`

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

func (a *App) readRuleList(ctx context.Context) ([]ruleListRow, error) {
	rows, e := a.db.Query(ctx, ruleListSelect)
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
