package app

import (
	"net/http/httputil"
	"net/url"
	"strings"
)

// odataQueryMaxBytes bounds the query string the OData exception considers; a
// longer query keeps the unparseable-query refusal and its normal limits.
const odataQueryMaxBytes = 16 << 10

// odataQueryAcceptable reports whether raw is made only of OData query
// options whose values the strict option parser accepts. Go's
// url.ParseQuery rejects a raw semicolon anywhere in the query, including the
// semicolon that separates nested $expand options, so the gateway used to
// answer a valid OData query with 400 although inspection parses and confirms
// it (issue #1110). The semicolons are percent-encoded for Go's parser only,
// so the parameter limit and percent-escape check still apply; every option
// is then parsed by the OData grammar.
func odataQueryAcceptable(raw string) bool {
	if raw == "" || len(raw) > odataQueryMaxBytes {
		return false
	}
	values, e := url.ParseQuery(strings.ReplaceAll(raw, ";", "%3B"))
	if e != nil || len(values) == 0 {
		return false
	}
	for name, list := range values {
		if !odataOptions[name] {
			return false
		}
		for _, value := range list {
			if _, valid := parseODataOption(name, value); !valid {
				return false
			}
		}
	}
	return true
}

// restoreODataQuery keeps the reversible proxy from dropping an OData query
// whose nested option semicolons Go's url.ParseQuery rejects. The standard
// proxy cleans the outbound query before Rewrite by re-encoding it with
// url.ParseQuery, which turns that query into an empty string; the guard has
// already admitted it as valid OData, so it is put back verbatim (issue
// #1110). Any other query keeps the proxy's cleaned form.
func restoreODataQuery(pr *httputil.ProxyRequest, target *url.URL) {
	if pr.Out.URL.RawQuery == pr.In.URL.RawQuery || !odataQueryAcceptable(pr.In.URL.RawQuery) {
		return
	}
	if target.RawQuery == "" {
		pr.Out.URL.RawQuery = pr.In.URL.RawQuery
		return
	}
	pr.Out.URL.RawQuery = target.RawQuery + "&" + pr.In.URL.RawQuery
}
