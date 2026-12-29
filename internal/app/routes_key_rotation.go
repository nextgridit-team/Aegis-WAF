package app

import "net/http"

// keyRotationRoutes registers the encryption-key rotation state route.
func keyRotationRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/key-rotation", a.wrap(true, a.serveKeyRotation))
}

func init() { registerRoutes(keyRotationRoutes) }
