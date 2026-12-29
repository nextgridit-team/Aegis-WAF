package app

import "net/http"

// metricsRoutes registers the Prometheus scrape route and its session-gated
// JSON twin.
func metricsRoutes(a *App, m *http.ServeMux) {
	m.Handle("GET /metrics", a.metricsHandler())
	m.HandleFunc("GET /api/metrics", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error { a.serveMetrics(w, r); return nil }))
}

func init() { registerRoutes(metricsRoutes) }
