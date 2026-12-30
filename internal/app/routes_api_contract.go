package app

import "net/http"

// apiContractRoutes registers the per-application API contract read, import
// and endpoint inventory routes.
func apiContractRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/sites/{id}/api-contract", a.wrap(true, a.apiContractCurrent))
	m.HandleFunc("POST /api/sites/{id}/api-contract", a.wrap(true, a.apiContractImport))
	m.HandleFunc("GET /api/sites/{id}/api-contract/endpoints", a.wrap(true, a.apiContractEndpoints))
	m.HandleFunc("GET /api/sites/{id}/api-contract/summary", a.wrap(true, a.apiContractSummary))
	m.HandleFunc("GET /api/sites/{id}/api-contract/violations", a.wrap(true, a.apiContractViolations))
	m.HandleFunc("GET /api/sites/{id}/api-contract/undeclared", a.wrap(true, a.apiContractUndeclared))
}

func init() { registerRoutes(apiContractRoutes) }
