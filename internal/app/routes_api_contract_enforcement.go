package app

import "net/http"

// apiContractEnforcementRoutes registers the per-application API contract
// enforcement settings read and update routes.
func apiContractEnforcementRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/sites/{id}/api-contract/enforcement", a.wrap(true, a.apiContractEnforcementRead))
	m.HandleFunc("PUT /api/sites/{id}/api-contract/enforcement", a.wrap(true, a.saveAPIContractEnforcement))
}

func init() { registerRoutes(apiContractEnforcementRoutes) }
