package app

import (
	"net/http/httputil"
	"net/url"
)

// preserveRawQuery keeps the client's query bytes on the forwarded request.
// Go's reverse proxy runs cleanQueryParams before Rewrite and re-encodes a
// query through url.ParseQuery when it carries a semicolon separator, an
// invalid percent escape or more parameters than ParseQuery accepts; that
// drops the affected segments (the whole query when every segment is
// affected) and reorders the rest. The gateway inspects the query the client
// sent, so it forwards the same bytes unchanged (issues #510, #1463) instead
// of refusing the request or forwarding a different query. The engine's
// argument limit (rule 200004) still bounds the parameter count and the
// argument rules inspect the raw values.
func preserveRawQuery(pr *httputil.ProxyRequest, target *url.URL) {
	raw := pr.In.URL.RawQuery
	switch {
	case target.RawQuery == "":
		pr.Out.URL.RawQuery = raw
	case raw == "":
		pr.Out.URL.RawQuery = target.RawQuery
	default:
		pr.Out.URL.RawQuery = target.RawQuery + "&" + raw
	}
}
