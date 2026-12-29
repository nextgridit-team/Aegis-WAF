package app

import "net/http"

// configBackupRoutes registers the configuration export and import routes.
func configBackupRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/config-export", a.wrap(true, a.exportConfig))
	m.HandleFunc("POST /api/config-import", a.wrap(true, a.importConfig))
}

func init() { registerRoutes(configBackupRoutes) }
