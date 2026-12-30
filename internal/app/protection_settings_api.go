package app

import (
	"encoding/json"
	"net/http"
)

// protectionSettingsRow is one application's protection settings in the
// GET /api/protection-settings answer. Default is true when the application
// has no saved row and Settings carries the built-in defaults instead.
type protectionSettingsRow struct {
	SiteID   int64           `json:"site_id"`
	Name     string          `json:"name"`
	Settings json.RawMessage `json:"settings"`
	Default  bool            `json:"default"`
}

// listProtectionSettings answers GET /api/protection-settings for every
// application in the caller's scope, marking applications that never saved
// settings so an agent can tell defaults from a saved configuration.
func (a *App) listProtectionSettings(w http.ResponseWriter, r *http.Request, i identity) error {
	defaults, e := json.Marshal(defaultProtection())
	if e != nil {
		return e
	}
	rows, e := a.db.Query(r.Context(), "SELECT s.id,s.name,p.settings FROM sites s LEFT JOIN protection_settings p ON p.site_id=s.id WHERE ($1::bigint[] IS NULL OR s.id=ANY($1)) ORDER BY s.id", i.ApplicationScope)
	if e != nil {
		return e
	}
	defer rows.Close()
	out := []protectionSettingsRow{}
	for rows.Next() {
		var row protectionSettingsRow
		var saved []byte
		if e := rows.Scan(&row.SiteID, &row.Name, &saved); e != nil {
			return e
		}
		if len(saved) == 0 {
			row.Settings = json.RawMessage(defaults)
			row.Default = true
		} else {
			row.Settings = json.RawMessage(saved)
		}
		out = append(out, row)
	}
	if e := rows.Err(); e != nil {
		return e
	}
	respond(w, 200, out)
	return nil
}
