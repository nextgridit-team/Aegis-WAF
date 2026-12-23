package app

import (
	"net/http"
)

// serveKeyRotation reports sealed-material key-rotation progress: which key
// identifiers the deployment can resolve, how many rows the worker still has
// to move, and any stored rows referencing identifiers no configured key can
// open (the refused old-key removal made visible).
func (a *App) serveKeyRotation(w http.ResponseWriter, _ *http.Request, _ identity) error {
	respond(w, 200, a.keyRotationStatus())
	return nil
}
