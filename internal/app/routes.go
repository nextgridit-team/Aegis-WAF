package app

import "net/http"

// routeRegistrars holds one route registrar per management-API area (#407).
// Each area's routes live together in that area's own file, which adds its
// registrar here from init, so adding a route touches only its area's file
// and adding an area touches no shared list or mux builder.
var routeRegistrars []func(*App, *http.ServeMux)

// registerRoutes adds one area's route registrar; each area calls it from an
// init, so registration order is the file order and never a central list.
func registerRoutes(register func(*App, *http.ServeMux)) {
	routeRegistrars = append(routeRegistrars, register)
}

// consoleRoutes serves the embedded dashboard for every remaining GET path;
// the API patterns are more specific and win over this catch-all.
func consoleRoutes(_ *App, m *http.ServeMux) {
	m.Handle("GET /", embeddedConsole())
}

func init() { registerRoutes(consoleRoutes) }
