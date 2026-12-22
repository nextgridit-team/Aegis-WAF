package app

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
)

// bufferedSignatureBody releases the bounded inspection reservation as soon as
// its inspected prefix is forwarded, or when the request is closed. WebSocket
// lifetime and response streaming never hold an inspection slot.
type bufferedSignatureBody struct {
	mu         sync.Mutex
	prefix     *bytes.Reader
	original   io.ReadCloser
	release    func()
	closeOnce  sync.Once
	closeError error
}

func (b *bufferedSignatureBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.prefix != nil {
		n, e := b.prefix.Read(p)
		empty := b.prefix.Len() == 0
		if empty {
			b.prefix = nil
		}
		b.mu.Unlock()
		if empty {
			b.release()
		}
		if n > 0 {
			return n, nil
		}
		if e != io.EOF {
			return n, e
		}
	} else {
		b.mu.Unlock()
	}
	return b.original.Read(p)
}
func (b *bufferedSignatureBody) Close() error {
	b.closeOnce.Do(func() { b.mu.Lock(); b.prefix = nil; b.mu.Unlock(); b.release(); b.closeError = b.original.Close() })
	return b.closeError
}

func managedInterruption(interruption *types.Interruption) (bool, int) {
	if interruption == nil || interruption.Action == "allow" || interruption.Action == "pass" {
		return false, 0
	}
	status := interruption.Status
	if status < 400 || status > 599 {
		status = http.StatusForbidden
	}
	return true, status
}

// managedInspection is the per-request context the inspection phases share:
// the shared engine runtime, the policy's per-transaction tuning, the
// request, the client identity, and the result the phases record into.
type managedInspection struct {
	runtime         *managedSignatureRuntime
	options         managedSignatureOptions
	request         *http.Request
	ip              netip.Addr
	reliable        bool
	result          *managedSignatureResult
	rawContentTypes map[string]bool
	collectors      []func()
}

// inspectManaged runs one request through the shared managed-signature
// engine. options carries the policy's per-transaction tuning (mode,
// thresholds, exclusions, methods, content types); runtime is the shared
// DetectionOnly engine the binding resolved. Denials the engine used to take
// itself -- the @coraza.conf-recommended deny rules and CRS's blocking
// evaluations -- are applied here from the matched rules, preserving the phase
// at which each interrupted.
func (a *App) inspectManaged(runtime *managedSignatureRuntime, options managedSignatureOptions, r *http.Request, ip netip.Addr, resolved ...bool) (result managedSignatureResult, blocked bool, status int) {
	result = managedSignatureResult{SetID: runtime.Set.ID, Version: runtime.Set.Version, Mode: options.Mode, Inspection: "complete", RuleIDs: []int{}}
	select {
	case a.managedSlots <- struct{}{}:
	default:
		result.Inspection = "busy"
		if options.Mode == "observe" {
			return result, false, 0
		}
		return result, true, http.StatusServiceUnavailable
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { <-a.managedSlots }) }
	retained := false
	originalBody := r.Body
	defer func() {
		if recover() != nil {
			result.Inspection = "error"
			blocked = true
			status = http.StatusServiceUnavailable
		}
		if blocked && retained {
			r.Body = originalBody
			retained = false
		}
		if !retained {
			release()
		}
	}()
	var transaction types.Transaction
	if withOptions, ok := runtime.WAF.(experimental.WAFWithOptions); ok {
		transaction = withOptions.NewTransactionWithOptions(experimental.Options{Context: r.Context()})
	} else {
		transaction = runtime.WAF.NewTransaction()
	}
	responseState, _ := r.Context().Value(managedResponseKey{}).(*managedResponseState)
	defer func() {
		if responseState == nil || responseState.tx != transaction {
			transaction.Close()
		}
	}()
	defer func() { collectManagedMatches(transaction, options, runtime, &result) }()
	d := &managedInspection{runtime: runtime, options: options, request: r, ip: ip, reliable: len(resolved) > 0 && resolved[0], result: &result}
	defer d.runCollectors()
	_, port, _ := net.SplitHostPort(r.RemoteAddr)
	clientPort, _ := strconv.Atoi(port)
	transaction.ProcessConnection(ip.String(), clientPort, "", 0)
	profile, _ := r.Context().Value(endpointProfileKey{}).(string)
	if reject, code := d.tune(transaction, profile); reject {
		return result, true, code
	}
	transaction.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	if reject, code := d.collectRequestArguments(transaction); reject {
		return result, true, code
	}
	d.feedRequestHeaders(transaction)
	if reject, code := d.inspectHeaders(transaction); reject {
		return result, true, code
	}
	prefix, inspected, reject, code := d.inspectBody(transaction)
	if reject {
		return result, true, code
	}
	if reject, code := d.finishBody(transaction); reject {
		return result, true, code
	}
	outcome, reject, code := d.decideThreshold(transaction)
	if reject {
		return result, true, code
	}
	if reject, code := d.inspectLiterals(outcome); reject {
		return result, true, code
	}
	if reject, code := d.inspectXMLBody(transaction, inspected); reject {
		return result, true, code
	}
	if runtime.DecodeWAF != nil {
		if reject, code := d.inspectDecodedValues(transaction); reject {
			return result, true, code
		}
	}
	if len(prefix) > 0 {
		bodyRelease := release
		if responseState != nil {
			bodyRelease = func() {}
		}
		r.Body = &bufferedSignatureBody{prefix: bytes.NewReader(prefix), original: originalBody, release: bodyRelease}
		retained = true
	}
	if responseState != nil {
		responseState.tx = transaction
		responseState.release = release
		result.ResponseInspection = "not_reached"
		result.ResponseMode = options.ResponseMode
		retained = true
	}
	return result, false, 0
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
	if e := applySignatureExceptions(tx, d.options.ScopedExclusions, d.request, d.ip, d.reliable); e != nil {
		d.result.Inspection = "error"
		return true, http.StatusServiceUnavailable
	}
	if e := applyManagedMethods(tx, profile, d.options.AllowedMethods, d.request.Method); e != nil {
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
		added := make(map[string]bool, len(arguments))
		for _, argument := range arguments {
			tx.AddGetRequestArgument(argument.name, argument.value)
			added[argument.name] = true
		}
		d.collectors = append(d.collectors, func() { collectHeaderFields(tx, added, d.result) })
	}
	if d.options.PathInspection == "on" {
		// Path segments that carry syntax are inspected as arguments
		// path.<n> (path_inspection.go); over a bound fails closed.
		added, limit := addPathArguments(tx, d.request.URL.EscapedPath())
		d.collectors = append(d.collectors, func() { collectPathFields(tx, added, d.result); clear(added) })
		if limit {
			d.result.Inspection = "path_limit"
			if d.options.Mode == "block" {
				return true, http.StatusForbidden
			}
		}
	}
	return false, 0
}

// feedRequestHeaders copies the request headers and framing into the
// transaction ahead of the header phase.
func (d *managedInspection) feedRequestHeaders(tx types.Transaction) {
	tx.SetServerName(requestHost(d.request.Host))
	for key, values := range d.request.Header {
		for _, value := range values {
			tx.AddRequestHeader(key, value)
		}
	}
	tx.AddRequestHeader("Host", d.request.Host)
	for _, encoding := range d.request.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", encoding)
	}
	if d.request.Body != nil && d.request.Body != http.NoBody && d.request.ContentLength >= 0 && d.request.Header.Get("Content-Length") == "" {
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(d.request.ContentLength, 10))
	}
}

// inspectHeaders runs the header phase and applies the engine deny rules
// that interrupt there (200004/200009, both deny,status:400) so a shared
// DetectionOnly engine rejects exactly where the compiled engine did, and
// the body-limit rejection a policy can pin. Observe keeps the completed
// inspection the non-disrupting match produced.
func (d *managedInspection) inspectHeaders(tx types.Transaction) (bool, int) {
	if reject, code := managedInterruption(tx.ProcessRequestHeaders()); reject {
		d.result.Inspection = "headers"
		return true, code
	}
	if id := matchedEngineDeny(tx); id == 200004 || id == 200009 {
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

// inspectBody reads the bounded body prefix into the transaction: raw
// allowed types are forwarded as bytes, everything else is decoded into
// arguments by the engine. It returns the forwarded prefix and the
// inspected slice (truncated to the body limit when the request ran long).
func (d *managedInspection) inspectBody(tx types.Transaction) (prefix, inspected []byte, blocked bool, status int) {
	if !tx.IsRequestBodyAccessible() || d.request.Body == nil || d.request.Body == http.NoBody {
		return nil, nil, false, 0
	}
	var e error
	prefix, e = io.ReadAll(io.LimitReader(d.request.Body, int64(d.options.BodyLimit)+1))
	if e != nil {
		d.result.Inspection = "invalid_request"
		return prefix, nil, true, http.StatusBadRequest
	}
	inspected = prefix
	if len(prefix) > d.options.BodyLimit {
		d.result.Inspection = "partial"
		if d.options.Mode == "block" && d.options.BodyLimitAction == "reject" {
			d.result.Inspection = "body_limit"
			return prefix, nil, true, http.StatusRequestEntityTooLarge
		}
		inspected = prefix[:d.options.BodyLimit]
	}
	if d.rawContentTypes[requestContentType(d.request)] {
		// Allowed types outside the parsed families are forwarded as raw
		// bytes: the engine never decodes them into arguments, so the
		// UTF-8, byte-range and header-injection rules cannot fire on
		// non-text bodies. Phase 2 still runs for every other collection.
		return prefix, inspected, false, 0
	}
	interruption, _, e := tx.WriteRequestBody(inspected)
	if e != nil {
		d.result.Inspection = "invalid_request"
		return prefix, nil, true, http.StatusBadRequest
	}
	if reject, code := managedInterruption(interruption); reject {
		return prefix, nil, true, code
	}
	return prefix, inspected, false, 0
}

// finishBody processes the request body through phase 2 and applies the
// body-phase engine deny rules (200002/200003/200005) in the order the
// compiled engine interrupted with them.
func (d *managedInspection) finishBody(tx types.Transaction) (bool, int) {
	interruption, e := tx.ProcessRequestBody()
	if e != nil {
		if d.result.Inspection != "partial" {
			d.result.Inspection = "invalid_request"
		}
		if d.options.Mode == "block" {
			return true, http.StatusBadRequest
		}
	}
	if reject, code := managedInterruption(interruption); reject {
		return true, code
	}
	if d.options.Mode == "block" && matchedEngineDeny(tx) != 0 {
		return true, http.StatusBadRequest
	}
	return false, 0
}

// decideThreshold applies the per-transaction threshold decision that
// replaces the engine's own 949110 block for every policy now that engines
// are shared: CRS computes and logs the anomaly score, and the threshold
// set above (before any phase-1 rule ran) makes 949110's match carry this
// policy's limit. With no confirmation switch enabled no weight is waived,
// so the decision is exactly the engine's own deny. It returns the outcome
// so the literal pass can examine the waived GraphQL documents.
func (d *managedInspection) decideThreshold(tx types.Transaction) (waiverOutcome, bool, int) {
	proseConfirm := d.options.ProseConfirmation == "on" && d.runtime.HasBlockingRule
	graphqlConfirm := d.options.GraphQLConfirmation == "on" && d.runtime.HasBlockingRule
	evaluated, block, outcome := proseDecision(tx, d.options.Threshold, waiverModes{
		prose:    proseConfirm,
		graphql:  graphqlConfirm,
		richText: richTextWaivedNames(d.options.RichTextFields, d.request.URL.Path),
	})
	d.result.ProseWaived = outcome.waived
	d.result.GraphQLWaived = outcome.graphqlWaived
	d.result.RichTextWaived = outcome.richTextWaived
	d.result.belowThreshold = evaluated && !block
	if block && d.options.Mode == "block" {
		return outcome, true, http.StatusForbidden
	}
	return outcome, false, 0
}

// inspectLiterals inspects the string literals of waived GraphQL documents
// on their own: the grammar weight was not counted, so the data those
// documents carry must still be examined.
func (d *managedInspection) inspectLiterals(outcome waiverOutcome) (bool, int) {
	if len(outcome.graphqlWaived) == 0 {
		return false, 0
	}
	var literals []decodeCandidate
	for key, document := range outcome.documents {
		d.result.GraphQLFields = append(d.result.GraphQLFields, "ARGS:"+key)
		for _, literal := range document.literals {
			if strings.TrimSpace(literal) != "" {
				literals = append(literals, decodeCandidate{name: key, field: "ARGS:" + key, chain: []string{"graphql_string"}, value: literal})
			}
		}
	}
	sort.Strings(d.result.GraphQLFields)
	return d.inspectCandidates(d.runtime.LiteralWAF, literals)
}

// inspectXMLBody runs the XML/SOAP inspection on the inspected prefix.
func (d *managedInspection) inspectXMLBody(tx types.Transaction, inspected []byte) (bool, int) {
	if d.options.XMLInspection != "on" {
		return false, 0
	}
	finding, limit := inspectXML(tx, requestContentType(d.request), inspected, d.options.XMLInspectionStrict == "on")
	d.result.XML = finding
	if limit {
		d.result.Inspection = "xml_limit"
	}
	if (limit || (finding != nil && finding.blocks())) && d.options.Mode == "block" {
		return true, http.StatusForbidden
	}
	return false, 0
}
