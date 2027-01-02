package app

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
)

// fedRequestHeader is one request header name and value the pass added to the
// transaction. The value is trimmed the way the engine trims it, so the cache
// keys the value the rules see.
type fedRequestHeader struct {
	name  string
	value string
}

// inspectRequest runs the request-side phases in order: tuning, argument
// collection, the parameter-scoped exclusions, the header phase and the
// bounded body read. It returns the forwarded prefix and the inspected slice
// on success.
func (d *managedInspection) inspectRequest(profile string) (prefix, inspected []byte, blocked bool, status int) {
	if reject, code := d.tune(d.transaction, profile); reject {
		return nil, nil, true, code
	}
	d.transaction.ProcessURI(d.request.URL.RequestURI(), d.request.Method, d.request.Proto)
	if reject, code := d.collectRequestArguments(d.transaction); reject {
		return nil, nil, true, code
	}
	if e := d.applyParameterExclusions(); e != nil {
		d.result.Inspection = "error"
		return nil, nil, true, http.StatusServiceUnavailable
	}
	d.feedRequestHeaders(d.transaction)
	// A repeated header value skips the header target of the rules that did
	// not match it the last time this engine evaluated it
	// (header_result_cache.go).
	d.applyHeaderResultCache(d.transaction)
	// Cookie values the engine parsed join the walk once the header feed
	// has read them (nested_json_inspection.go); over a bound fails closed.
	if reject, code := d.feedCookieJSONDocuments(d.transaction); reject {
		return nil, nil, true, code
	}
	if reject, code := d.inspectHeaders(d.transaction); reject {
		return nil, nil, true, code
	}
	return d.inspectBody(d.transaction)
}

// exceptionScope returns the request-side inputs the scoped-exclusion scope
// predicates read for this inspection.
func (d *managedInspection) exceptionScope() exceptionRequest {
	return exceptionRequest{r: d.request, ip: d.ip, reliable: d.reliable}
}

// runCollectors runs the argument-field collectors in reverse registration
// order, mirroring the defers the collection phases replaced.
func (d *managedInspection) runCollectors() {
	for i := len(d.collectors) - 1; i >= 0; i-- {
		d.collectors[i]()
	}
}

// tune applies the per-transaction tuning and the policy method and
// content-type guards to the transaction before any rule runs. A setup
// failure fails closed for Block and records the error for Observe.
func (d *managedInspection) tune(tx types.Transaction, profile string) (bool, int) {
	if e := applyManagedTuning(tx, d.options); e != nil {
		d.result.Inspection = "error"
		return true, http.StatusServiceUnavailable
	}
	if e := applySignatureExceptions(tx, d.options.ScopedExclusions, d.exceptionScope()); e != nil {
		d.result.Inspection = "error"
		return true, http.StatusServiceUnavailable
	}
	if e := applyManagedMethods(tx, d.runtime, profile, d.options.AllowedMethods, d.request.Method); e != nil {
		d.result.Inspection = "error"
		return true, http.StatusServiceUnavailable
	}
	raw, e := applyManagedContentTypes(tx, profile, d.options.AllowedContentTypes)
	if e != nil {
		d.result.Inspection = "error"
		return true, http.StatusServiceUnavailable
	}
	d.rawContentTypes = raw
	return false, 0
}

// collectRequestArguments adds the application-defined header values and
// path segments as engine arguments when those inspections are on; both
// fail closed when over their bound. The field collectors they register
// run at return, alongside the other defers.
func (d *managedInspection) collectRequestArguments(tx types.Transaction) (bool, int) {
	if d.options.HeaderInspection == "on" {
		// Application-defined header values are inspected as arguments
		// (header_inspection.go); over a bound fails closed.
		arguments, limit := headerArguments(d.request.Header)
		if limit {
			d.result.Inspection = "header_limit"
			if d.options.Mode == "block" {
				return true, http.StatusForbidden
			}
		}
		if len(arguments) > 0 {
			added := make(map[string]bool, len(arguments))
			for _, argument := range arguments {
				tx.AddGetRequestArgument(argument.name, argument.value)
				added[argument.name] = true
			}
			d.collectors = append(d.collectors, func() { collectHeaderFields(tx, added, d.result) })
		}
	}
	if d.options.PathInspection == "on" {
		// Path segments that carry syntax are inspected as arguments
		// path.<n> (path_inspection.go); over a bound fails closed.
		added, limit := addPathArguments(tx, d.request.URL.EscapedPath())
		if len(added) > 0 {
			d.pathArguments = added
			d.collectors = append(d.collectors, func() { collectPathFields(tx, added, d.result); clear(added) })
		}
		if limit {
			d.result.Inspection = "path_limit"
			if d.options.Mode == "block" {
				return true, http.StatusForbidden
			}
		}
	}
	// JSON documents carried inside the request's text values are unwrapped
	// and their members inspected as arguments (nested_json_inspection.go);
	// over a bound fails closed.
	return d.feedRequestJSONDocuments(tx)
}

// feedRequestHeaders copies the request headers and framing into the
// transaction ahead of the header phase. Each added name and value is recorded
// for the repeated-header-value cache.
func (d *managedInspection) feedRequestHeaders(tx types.Transaction) {
	if d.fedHeaders == nil {
		d.fedHeaders = make([]fedRequestHeader, 0, len(d.request.Header)+3)
	}
	tx.SetServerName(requestHost(d.request.Host))
	for key, values := range d.request.Header {
		for _, value := range values {
			d.addFedHeader(tx, key, value)
		}
	}
	d.addFedHeader(tx, "Host", d.request.Host)
	for _, encoding := range d.request.TransferEncoding {
		d.addFedHeader(tx, "Transfer-Encoding", encoding)
	}
	if d.request.Body != nil && d.request.Body != http.NoBody && d.request.ContentLength >= 0 && d.request.Header.Get("Content-Length") == "" {
		d.addFedHeader(tx, "Content-Length", strconv.FormatInt(d.request.ContentLength, 10))
	}
}

// addFedHeader adds one request header to the transaction and records the
// name and value the engine stores. An empty name is ignored by the engine
// and is not recorded.
func (d *managedInspection) addFedHeader(tx types.Transaction, name, value string) {
	if name == "" {
		return
	}
	trimmed := strings.Trim(value, " 	")
	tx.AddRequestHeader(name, trimmed)
	d.fedHeaders = append(d.fedHeaders, fedRequestHeader{name: name, value: trimmed})
}

// inspectHeaders runs the header phase and applies the engine deny rules
// that interrupt there (the phase-1 deny rules, all deny,status:400) so a
// shared DetectionOnly engine rejects exactly where the compiled engine
// did, and the body-limit rejection a policy can pin. Observe keeps the
// completed inspection the non-disrupting match produced.
func (d *managedInspection) inspectHeaders(tx types.Transaction) (bool, int) {
	if reject, code := managedInterruption(tx.ProcessRequestHeaders()); reject {
		d.result.Inspection = "headers"
		return true, code
	}
	if engineHeaderDenyRules[matchedEngineDeny(tx)] {
		if d.options.Mode == "block" {
			d.result.Inspection = "headers"
			return true, http.StatusBadRequest
		}
	}
	if d.options.Mode == "block" && d.options.BodyLimitAction == "reject" && d.request.ContentLength > int64(d.options.BodyLimit) {
		d.result.Inspection = "body_limit"
		return true, http.StatusRequestEntityTooLarge
	}
	return false, 0
}
