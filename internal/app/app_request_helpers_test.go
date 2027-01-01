package app

import (
	"net/http/httputil"
	"net/url"
)

// newProxy is the plain reverse proxy test helper: no header settings.
func newProxy(target *url.URL, preserve bool) *httputil.ReverseProxy {
	return newProxyWithHeaders(target, preserveHost(preserve), HeaderSettings{})
}
