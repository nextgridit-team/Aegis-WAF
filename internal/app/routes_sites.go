package app

import "net/http"

// siteRoutes registers the application and protection-fix routes whose
// handlers live in api.go and protection_fix.go.
func siteRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/sites", a.wrap(true, a.listSites))
	m.HandleFunc("POST /api/sites", a.wrap(true, a.saveSite))
	m.HandleFunc("PUT /api/sites/{id}", a.wrap(true, a.saveSite))
	m.HandleFunc("POST /api/sites/{id}/protection/fix", a.wrap(true, a.fixProtection))
	m.HandleFunc("DELETE /api/sites/{id}", a.wrap(true, a.deleteSite))
	m.HandleFunc("POST /api/sites/{id}/recovery/waive", a.wrap(true, a.waiveSiteRecovery))
}

func init() { registerRoutes(siteRoutes) }
