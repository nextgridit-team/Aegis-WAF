package app

import (
	"net/http"
	"net/url"
)

// rejectUnparseableQuery refuses a request whose query string Go cannot
// parse with 400 before it is forwarded. The reverse proxy re-encodes a
// query that carries a semicolon separator, an invalid percent escape or
// more parameters than url.ParseQuery accepts; because ParseQuery rejects
// those shapes with an empty map, the outbound request would lose the whole
// query. Refusing it keeps the inspected and forwarded request consistent.
// A query made only of valid OData options is the exception: the semicolons
// inside its nested options are part of the option syntax and the query is
// forwarded verbatim (issue #1110). It reports whether the request was
// answered.
func (f *requestFlow) rejectUnparseableQuery() bool {
	if f.r.URL.RawQuery == "" {
		return false
	}
	if _, e := url.ParseQuery(f.r.URL.RawQuery); e == nil || odataQueryAcceptable(f.r.URL.RawQuery) {
		return false
	}
	f.queryBlocked = true
	f.signals = append(f.signals, "unparseable_query")
	f.rec.Header().Set("Cache-Control", "no-store")
	f.rt.site.rejectRequest(f.rec, f.r, http.StatusBadRequest, "unparseable_query")
	return true
}
