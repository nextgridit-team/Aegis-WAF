package app

import "net/http"

// investigationRoutes registers the audit history, access-log and request
// detail read routes.
func investigationRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/audit", a.wrap(true, a.listAudit))
	m.HandleFunc("GET /api/access-logs", a.wrap(true, a.listAccess))
	m.HandleFunc("GET /api/access-logs/export", a.wrap(true, a.exportAccessLogs))
	m.HandleFunc("GET /api/access-logs/{id}", a.wrap(true, a.requestDetails))
}

func init() { registerRoutes(investigationRoutes) }
