package app

import "net/http"

// upstreamRoutes registers the upstream connection test route.
func upstreamRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("POST /api/upstreams/test", a.wrap(true, a.testUpstream))
}

func init() { registerRoutes(upstreamRoutes) }
