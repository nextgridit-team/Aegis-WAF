package app

import "net/http"

// sessionRoutes registers the one-time setup, sign-in, sign-out and identity
// routes of the management API.
func sessionRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/setup", a.wrap(false, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		var count int
		e := a.db.QueryRow(r.Context(), "SELECT count(*) FROM administrators").Scan(&count)
		if e != nil {
			return e
		}
		respond(w, 200, map[string]bool{"setup_required": count == 0})
		return nil
	}))
	m.HandleFunc("POST /api/setup", a.wrap(false, a.setup))
	m.HandleFunc("POST /api/login", a.wrap(false, a.login))
	m.HandleFunc("POST /api/logout", a.wrap(true, a.logout))
	m.HandleFunc("GET /api/me", a.wrap(true, func(w http.ResponseWriter, _ *http.Request, i identity) error {
		respond(w, 200, map[string]any{"username": i.Username, "csrf": i.CSRF, "role": i.Role, "mfa_enabled": i.MFAEnabled})
		return nil
	}))
}

func init() { registerRoutes(sessionRoutes) }
