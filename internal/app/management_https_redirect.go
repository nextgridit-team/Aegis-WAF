package app

import (
	"net/http"
	"strings"
)

// redirectManagementPlaintext answers plaintext HTTP on a management listener
// running MANAGEMENT_TLS=auto with a redirect to HTTPS on the same host and
// port. It never forwards the request to the dashboard or API, so a password
// sent over plaintext is never accepted.
func redirectManagementPlaintext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			next.ServeHTTP(w, r)
			return
		}
		if !validRedirectHost(r.Host) {
			http.Error(w, "Use HTTPS with a valid Host header on this port.", http.StatusBadRequest)
			return
		}
		path := r.URL.EscapedPath()
		if path == "" {
			path = "/"
		}
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		location := "https://" + r.Host + path
		w.Header().Set("Location", location)
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "This port serves HTTPS. Open "+location, http.StatusPermanentRedirect)
	})
}

// validRedirectHost accepts the Host forms a browser or HTTP client sends for
// a host, port, IPv4 or bracketed IPv6 address without CR/LF or path syntax.
func validRedirectHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	return strings.IndexFunc(host, invalidRedirectHostRune) < 0
}

func invalidRedirectHostRune(r rune) bool {
	if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
		return false
	}
	return !strings.ContainsRune(".-:[]_", r)
}
