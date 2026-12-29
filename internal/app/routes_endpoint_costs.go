package app

import "net/http"

// endpointCostsRoutes registers the endpoint cost summary route.
func endpointCostsRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/endpoint-costs", a.wrap(true, a.endpointCosts))
}

func init() { registerRoutes(endpointCostsRoutes) }
