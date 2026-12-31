package app

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// bufferedSignatureBody releases the bounded inspection reservation as soon as
// its inspected prefix is forwarded, or when the request is closed. WebSocket
// lifetime and response streaming never hold an inspection slot.
type bufferedSignatureBody struct {
	mu     sync.Mutex
	prefix *bytes.Reader
	// raw is the same backing array the prefix reader serves; the canary
	// dual evaluation replays it without consuming the reader.
	raw        []byte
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
// request, the client identity, and the result the phases record into. The
// transaction, the response handoff and the reservation state live here too,
// so the late phases and the defers read one context.
type managedInspection struct {
	app             *App
	runtime         *managedSignatureRuntime
	options         managedSignatureOptions
	request         *http.Request
	ip              netip.Addr
	reliable        bool
	result          *managedSignatureResult
	transaction     types.Transaction
	responseState   *managedResponseState
	originalBody    io.ReadCloser
	release         func()
	waitRelease     func()
	retained        bool
	rawContentTypes map[string]bool
	collectors      []func()
	// declinedParameters names the parameter-scoped exclusions an earlier
	// pass of this request declined (issue #530); appliedParameters lists the
	// ones this pass removed as rule targets.
	declinedParameters map[string]bool
	appliedParameters  []string
	// conflictParameters lists the applied parameters the parsed body showed
	// a folded alias for: the caller inspects the request again without them.
	conflictParameters []string
	// body carries the bounded body prefix an earlier pass read, so a
	// re-inspection inspects the same bytes without reading the body again.
	body *managedInspectionBody
	// jsonDocuments feeds the members of JSON documents carried inside the
	// request's text values as arguments (nested_json_inspection.go); one
	// feeder serves the whole pass, so its bound covers every carrier.
	jsonDocuments    jsonDocumentFeeder
	hasJSONDocuments bool
	// fedHeaders lists the header name and value pairs this pass added to
	// the transaction, in order, for the repeated-header-value cache
	// (header_result_cache.go).
	fedHeaders []fedRequestHeader
}

// fedRequestHeader is one request header name and value the pass added to the
// transaction. The value is trimmed the way the engine trims it, so the cache
// keys the value the rules see.
type fedRequestHeader struct {
	name  string
	value string
}

// managedInspectionBody is the bounded request body prefix one inspection pass
// read. A pass that re-inspects the request after declining an exclusion
// reuses it instead of consuming the request body a second time.
type managedInspectionBody struct {
	read      bool
	partial   bool
	prefix    []byte
	inspected []byte
}

// inspectManaged runs one request through the shared managed-signature
// engine. options carries the policy's per-transaction tuning (mode,
// thresholds, exclusions, methods, content types); runtime is the shared
// DetectionOnly engine the binding resolved. Denials the engine used to take
// itself -- the @coraza.conf-recommended deny rules and CRS's blocking
// evaluations -- are applied here from the matched rules, preserving the phase
// at which each interrupted.
//
// A parameter-scoped exclusion whose literal name the parsed request body
// files a folded alias under is declined, and the request is inspected again
// without it (issue #530): the exclusion stops applying to this transaction
// instead of exempting the folded spelling too.
func (a *App) inspectManaged(runtime *managedSignatureRuntime, options managedSignatureOptions, r *http.Request, ip netip.Addr, resolved ...bool) (result managedSignatureResult, blocked bool, status int) {
	result = managedSignatureResult{SetID: runtime.Set.ID, Version: runtime.Set.Version, Mode: options.Mode, Inspection: "complete", RuleIDs: []int{}}
	reserved, blocked, status := a.reserveManagedSlot(options, &result)
	if blocked || !reserved {
		return result, blocked, status
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { <-a.managedSlots }) }
	var body *managedInspectionBody
	if r.Body != nil && r.Body != http.NoBody {
		body = &managedInspectionBody{}
	}
	pass := managedInspectionPass{reliable: len(resolved) > 0 && resolved[0], release: release, body: body}
	var conflict []string
	for attempt := 0; ; attempt++ {
		result, blocked, status, conflict = a.inspectManagedPass(runtime, options, r, ip, pass)
		if len(conflict) == 0 {
			return result, blocked, status
		}
		if attempt > 0 {
			// A second pass declines every parameter the first one reported,
			// so a conflict here means the inspection cannot be made exact:
			// fail closed rather than let the wider exclusion stand.
			release()
			result.Inspection = "error"
			return result, true, http.StatusServiceUnavailable
		}
		if pass.declined == nil {
			pass.declined = map[string]bool{}
		}
		for _, name := range conflict {
			pass.declined[name] = true
		}
	}
}

// managedInspectionPass is the state an inspection pass shares with the
// caller: the inspection slot's release, the parameters already declined and
// the body bytes an earlier pass read.
type managedInspectionPass struct {
	reliable bool
	release  func()
	declined map[string]bool
	body     *managedInspectionBody
}

// inspectManagedPass runs one inspection pass on its own transaction. It
// reports the applied parameter-scoped exclusions the parsed body showed a
// folded alias for; a pass that reports a conflict leaves the inspection slot
// reserved and the request body untouched for the next pass.
func (a *App) inspectManagedPass(runtime *managedSignatureRuntime, options managedSignatureOptions, r *http.Request, ip netip.Addr, pass managedInspectionPass) (result managedSignatureResult, blocked bool, status int, conflict []string) {
	result = managedSignatureResult{SetID: runtime.Set.ID, Version: runtime.Set.Version, Mode: options.Mode, Inspection: "complete", RuleIDs: []int{}}
	d := &managedInspection{app: a, runtime: runtime, options: options, request: r, ip: ip, reliable: pass.reliable, result: &result, originalBody: r.Body, release: pass.release, declinedParameters: pass.declined, body: pass.body}
	defer func() {
		if p := recover(); p != nil {
			result.Inspection = "error"
			blocked = true
			status = http.StatusServiceUnavailable
		}
		if len(conflict) == 0 {
			d.unwind(&blocked)
		}
	}()
	d.responseState = contextValue[*managedResponseState](r.Context(), managedResponseKey{})
	d.transaction = newManagedTransaction(runtime, r)
	defer closeManagedTransaction(d.transaction, d.responseState)
	defer func() { collectManagedMatches(d.transaction, options, runtime, &result) }()
	defer d.runCollectors()
	defer func() {
		// Field learning (#326, stage 1): the capture is bounded and only
		// armed when the application's learning mode asked for it.
		if r.Context().Value(fieldLearningKey{}) != nil {
			captureLearningFields(d.transaction, &result)
		}
	}()
	d.transaction.ProcessConnection(ip.String(), remotePort(r.RemoteAddr), "", 0)
	profile := contextValue[string](r.Context(), endpointProfileKey{})
	prefix, inspected, reject, code := d.inspectRequest(profile)
	if reject {
		return result, true, code, nil
	}
	if result.Inspection == "busy" {
		// Observe past the body-wait bound records the busy inspection and
		// forwards the request uninspected, as it does for a full pool.
		return result, false, 0, nil
	}
	if _, reject, code := d.inspectFindings(inspected); reject {
		if len(d.conflictParameters) > 0 {
			return result, false, 0, d.conflictParameters
		}
		return result, true, code, nil
	}
	d.recordHeaderResults()
	d.retain(prefix)
	return result, false, 0, nil
}

// reserveManagedSlot takes an inspection slot. On exhaustion Observe
// records the busy inspection and skips it; Block fails closed. The
// reserved flag distinguishes a taken slot from a skipped observe so the
// release path never drains a slot it did not take.
func (a *App) reserveManagedSlot(options managedSignatureOptions, result *managedSignatureResult) (reserved bool, blocked bool, status int) {
	select {
	case a.managedSlots <- struct{}{}:
		return true, false, 0
	default:
		blocked, status = managedSlotBusy(options, result)
		return false, blocked, status
	}
}

// managedSlotBusy applies the saturated-inspection outcome every reservation
// refusal shares: Observe records the busy inspection and continues, Block
// fails closed with 503.
func managedSlotBusy(options managedSignatureOptions, result *managedSignatureResult) (bool, int) {
	result.Inspection = "busy"
	if options.Mode == "observe" {
		return false, 0
	}
	return true, http.StatusServiceUnavailable
}

// newManagedTransaction opens the inspection transaction on the shared
// engine, carrying the request context when the engine supports it.
func newManagedTransaction(runtime *managedSignatureRuntime, r *http.Request) types.Transaction {
	if withOptions, ok := runtime.WAF.(experimental.WAFWithOptions); ok {
		return withOptions.NewTransactionWithOptions(experimental.Options{Context: r.Context()})
	}
	return runtime.WAF.NewTransaction()
}

// closeManagedTransaction closes the transaction unless the response path
// took it over for buffered response inspection.
func closeManagedTransaction(transaction types.Transaction, responseState *managedResponseState) {
	if responseState == nil || responseState.tx != transaction {
		if e := transaction.Close(); e != nil {
			slog.Debug("managed transaction close", "error", e)
		}
	}
}

// contextValue returns the typed value a request context carries under key,
// or the zero value when the key is absent or holds another type.
func contextValue[T any](ctx context.Context, key any) T {
	var zero T
	if value, ok := ctx.Value(key).(T); ok {
		return value
	}
	return zero
}

// remotePort extracts the client's TCP port for the transaction's
// connection metadata; an unparseable remote address records no port.
func remotePort(remote string) int {
	if strings.IndexByte(remote, ':') < 0 {
		return 0
	}
	_, port, e := net.SplitHostPort(remote)
	if e != nil {
		return 0
	}
	clientPort, e := strconv.Atoi(port)
	if e != nil {
		return 0
	}
	return clientPort
}

// unwind restores the original request body when a blocked inspection had
// retained one, and releases the reservation unless the request lifetime
// still holds it.
func (d *managedInspection) unwind(blocked *bool) {
	if *blocked && d.retained {
		d.request.Body = d.originalBody
		d.retained = false
	}
	if !d.retained {
		d.release()
	}
	d.releaseBodyWait()
}

// retain keeps the inspected prefix replayable and, for buffered response
// inspection, hands the transaction to the response path. It reports
// whether the request lifetime still holds the reservation.
func (d *managedInspection) retain(prefix []byte) bool {
	if len(prefix) > 0 {
		bodyRelease := d.release
		if d.responseState != nil {
			bodyRelease = func() {}
		}
		d.request.Body = &bufferedSignatureBody{prefix: bytes.NewReader(prefix), raw: prefix, original: d.originalBody, release: bodyRelease}
		d.retained = true
	}
	if d.responseState != nil {
		d.responseState.tx = d.transaction
		d.responseState.release = d.release
		d.result.ResponseInspection = "not_reached"
		d.result.ResponseMode = d.options.ResponseMode
		d.retained = true
	}
	return d.retained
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

// applyParameterExclusions applies the parameter-scoped scoped exclusions now
// that the query, header and path argument collections are populated, before
// phase 1 runs; the body arguments arrive later and are checked after the
// body processor ran (foldedParameterConflict).
func (d *managedInspection) applyParameterExclusions() error {
	applied, e := applySignatureParameterExceptions(d.transaction, d.runtime.ParameterRuleHelpers, d.options.ScopedExclusions, d.exceptionScope(), d.declinedParameters)
	if e != nil {
		return e
	}
	d.appliedParameters = applied
	return nil
}

// foldedParameterConflict returns the parameters this pass removed that the
// transaction now files a folded alias under: a removal for the literal name
// would exempt that alias too (issue #530), so the parameter has to be
// declined and the request inspected again without it. The argument
// collections are complete only after the body processor ran.
func (d *managedInspection) foldedParameterConflict() []string {
	if len(d.appliedParameters) == 0 {
		return nil
	}
	state, ok := d.transaction.(plugintypes.TransactionState)
	if !ok {
		// The collections cannot be read: decline them all (fail closed).
		return d.appliedParameters
	}
	arguments := state.Variables()
	var conflict []string
	for _, name := range d.appliedParameters {
		if foldedAliasFiled(arguments.ArgsGet(), name) || foldedAliasFiled(arguments.ArgsPost(), name) {
			conflict = append(conflict, name)
		}
	}
	return conflict
}

// inspectFindings runs the post-body phases in order: the body phase, the
// threshold decision, and the literal, XML and decode passes. It returns the
// waiver outcome alongside the rejection.
func (d *managedInspection) inspectFindings(inspected []byte) (waiverOutcome, bool, int) {
	if reject, code := d.finishBody(d.transaction); reject {
		return waiverOutcome{}, true, code
	}
	// The body processor populated the post arguments: a folded alias under
	// an excluded parameter now means the removal widened, so the parameter
	// is declined and the caller inspects the request again (issue #530).
	if conflict := d.foldedParameterConflict(); len(conflict) > 0 {
		d.conflictParameters = conflict
		return waiverOutcome{}, true, 0
	}
	outcome, reject, code := d.decideThreshold(d.transaction, inspected)
	if reject {
		return outcome, true, code
	}
	if reject, code := d.inspectLiterals(outcome); reject {
		return outcome, true, code
	}
	if reject, code := d.inspectXMLBody(d.transaction, inspected); reject {
		return outcome, true, code
	}
	if reject, code := d.inspectCarriedTexts(d.transaction); reject {
		return outcome, true, code
	}
	if d.runtime.DecodeWAF != nil {
		if reject, code := d.inspectDecodedValues(d.transaction, inspected); reject {
			return outcome, true, code
		}
	}
	return outcome, false, 0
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

// inspectBody reads the bounded body prefix into the transaction: raw
// allowed types are forwarded as bytes, everything else is decoded into
// arguments by the engine. It returns the forwarded prefix and the
// inspected slice (truncated to the body limit when the request ran long).
func (d *managedInspection) inspectBody(tx types.Transaction) (prefix, inspected []byte, blocked bool, status int) {
	if !tx.IsRequestBodyAccessible() || d.request.Body == nil || d.request.Body == http.NoBody {
		d.releaseBodyWait()
		selectPlainTextProcessor(tx, d.request, nil, d.options.BodyLimit)
		selectGrpcWebTextProcessor(tx, nil)
		return nil, nil, false, 0
	}
	// The body-wait share is taken right before the read that can block and
	// returned as soon as the body ends, so a request whose body is already
	// over holds it only for the instant of the read. A re-inspection pass
	// replays the saved prefix without reading the body again, so it needs no
	// share.
	if d.body == nil || !d.body.read {
		release, allowed := d.app.acquireManagedBodyWait(d.request, managedResolvedClient{ip: d.ip, reliable: d.reliable})
		if !allowed {
			blocked, status = managedSlotBusy(d.options, d.result)
			return nil, nil, blocked, status
		}
		d.waitRelease = release
	}
	prefix, inspected, status, failed := d.inspectedBody()
	d.releaseBodyWait()
	if failed {
		return prefix, nil, true, status
	}
	if len(inspected) < len(prefix) {
		markTruncatedRequestBody(tx)
	}
	// text/plain bodies the browser media types accept are read as JSON or
	// plain fields (issue #296): the processor selection reads the body, so it
	// runs per transaction before the body is written.
	inspected = selectPlainTextProcessor(tx, d.request, inspected, d.options.BodyLimit)
	selectGrpcWebTextProcessor(tx, inspected)
	if d.rawContentTypes[requestContentType(d.request)] {
		// Allowed types outside the parsed families are forwarded as raw
		// bytes: the engine never decodes them into arguments, so the
		// UTF-8, byte-range and header-injection rules cannot fire on
		// non-text bodies. Phase 2 still runs for every other collection.
		return prefix, inspected, false, 0
	}
	if isURLEncodedForm(d.request) && d.unparseableInspectedForm(prefix, inspected) {
		if reject, code := d.noteUnparseableForm(); reject {
			return prefix, nil, true, code
		}
	}
	if exceeded, known := multipartPartLimitExceeded(d.request, inspected, d.options.ArgumentLimit); known && exceeded {
		return d.rejectMultipartLimit(prefix)
	}
	// JSON object keys (json_key_inspection.go) join the arguments before the
	// body is written, so the phase-2 rules read them with the body's own
	// values; over a bound fails closed.
	if reject, code := d.feedJSONKeyArguments(tx, inspected); reject {
		return prefix, nil, true, code
	}
	// JSON documents carried inside the body's text values are unwrapped and
	// their members inspected the same way (nested_json_inspection.go); over
	// a bound fails closed.
	if reject, code := d.feedBodyJSONDocuments(tx, inspected); reject {
		return prefix, nil, true, code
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

// rejectMultipartLimit handles a multipart body with more parts than the
// policy's argument limit: the engine never parses it. Block rejects with the
// argument-limit setup denial; Observe records the denial and forwards the
// unparsed body without the collections the engine parser would allocate.
// The inspection marker is recorded even when the body was cut at the body
// limit, matching header_limit, path_limit and xml_limit.
func (d *managedInspection) rejectMultipartLimit(prefix []byte) ([]byte, []byte, bool, int) {
	d.result.Inspection = "multipart_limit"
	d.result.RequestBodyError = engineRuleReason(multipartLimitRule, d.options.ArgumentLimit)
	d.result.RuleIDs = append(d.result.RuleIDs, multipartLimitRule)
	if d.options.Mode == "block" {
		return prefix, nil, true, http.StatusBadRequest
	}
	return prefix, nil, false, 0
}

// inspectedBody returns the bounded body prefix to inspect. An inspection pass
// that re-inspects the request after declining an exclusion reuses the bytes
// the earlier pass read, so the request body is consumed exactly once; the
// partial marker the read recorded is restored for the second pass.
func (d *managedInspection) inspectedBody() (prefix, inspected []byte, status int, failed bool) {
	if d.body == nil || !d.body.read {
		prefix, inspected, status, failed = d.readInspectedBody()
		if failed {
			return prefix, nil, status, true
		}
		if d.body != nil {
			d.body.read, d.body.prefix, d.body.inspected = true, prefix, inspected
			d.body.partial = len(prefix) > d.options.BodyLimit
		}
		return prefix, inspected, 0, false
	}
	if d.body.partial {
		d.result.Inspection = "partial"
	}
	return d.body.prefix, d.body.inspected, 0, false
}

// readInspectedBody reads up to the policy's body limit plus one byte: the
// extra byte detects oversize bodies without treating an exactly-at-limit
// body as partial. A read failure rejects with 400; an oversize body
// rejects with 413 when the policy pins reject, otherwise the inspection
// continues on the truncated prefix.
func (d *managedInspection) readInspectedBody() (prefix, inspected []byte, status int, failed bool) {
	prefix, e := io.ReadAll(io.LimitReader(d.request.Body, int64(d.options.BodyLimit)+1))
	if e != nil {
		d.result.Inspection = "invalid_request"
		return prefix, nil, http.StatusBadRequest, true
	}
	inspected = prefix
	if len(prefix) > d.options.BodyLimit {
		d.result.Inspection = "partial"
		if d.options.Mode == "block" && d.options.BodyLimitAction == "reject" {
			d.result.Inspection = "body_limit"
			return prefix, nil, http.StatusRequestEntityTooLarge, true
		}
		inspected = prefix[:d.options.BodyLimit]
	}
	return prefix, inspected, 0, false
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
	if d.options.Mode == "block" {
		if id := matchedEngineDeny(tx); id != 0 {
			// The plain-text and gRPC-Web text refusals are security denials
			// the rules themselves answer with 403; the setup denials
			// (unparseable bodies, multipart strictness, argument limits)
			// stay 400.
			if id == plainRefusedRule || id == grpcWebTextRefusedRule {
				return true, http.StatusForbidden
			}
			return true, http.StatusBadRequest
		}
	}
	return false, 0
}

// waiverModes builds the confirmation families and options for one request:
// prose confirmation with the set-derived command and mail patterns, and the
// other confirmation switches the managed inspection options enable.
func (d *managedInspection) waiverModes(inspected []byte) waiverModes {
	proseConfirm := d.options.ProseConfirmation == "on" && d.runtime.HasBlockingRule
	// The set-derived command and mail patterns ride the shared runtime
	// ungated (every policy with this engine key sees the same set), so the
	// prose gate main's compile-time runtime fields carried applies here,
	// per transaction: with prose confirmation off, the sentence and mail
	// confirmations that lean on those patterns stay off too.
	var unixCommands map[int]*regexp.Regexp
	var mailHeaders *regexp.Regexp
	var windowsCommands map[int]*regexp.Regexp
	if proseConfirm {
		unixCommands, mailHeaders, windowsCommands = d.runtime.UnixCommands, d.runtime.MailHeaders, d.runtime.WindowsCommands
	}
	return waiverModes{
		prose:               proseConfirm,
		decoded:             proseConfirm && d.options.ProseDecoded == "on",
		unixCommands:        unixCommands,
		mailHeaders:         mailHeaders,
		structured:          d.options.structuredText(),
		graphql:             d.options.GraphQLConfirmation == "on" && d.runtime.HasBlockingRule,
		graphqlLiterals:     d.runtime.HasBlockingRule,
		body:                inspected,
		files:               d.runtime.Set.Files,
		declarations:        requestDeclarationWaivers(d.request),
		markup:              d.options.MarkupConfirmation == "on",
		xmlDocuments:        d.options.XMLDocumentConfirmation == "on",
		xmlDocumentLiterals: d.runtime.HasBlockingRule,
		uploads:             d.options.UploadNames == "on",
		images:              d.options.ImageConfirmation == "on",
		templates:           d.options.TemplateConfirmation == "on",
		odata:               d.options.odataLiteralLimit(),
		domains:             d.options.DomainConfirmation == "on",
		windowsCommands:     windowsCommands,
		jsonSQL:             d.runtime.JSONSQL,
	}
}

// decideThreshold applies the per-transaction threshold decision that
// replaces the engine's own 949110 block for every policy now that engines
// are shared: the engine compiles 949110 as pass unconditionally (the
// engine is shared across tuning, so the denial cannot live in it), CRS
// computes and logs the anomaly score, and the threshold set above (before
// any phase-1 rule ran) makes 949110's match carry this policy's limit.
// With no confirmation switch enabled no weight is waived, so the decision
// is exactly the engine's own deny. It returns the outcome so the literal
// pass can examine the confirmed values.
func (d *managedInspection) decideThreshold(tx types.Transaction, inspected []byte) (waiverOutcome, bool, int) {
	if !d.runtime.HasBlockingRule {
		return waiverOutcome{}, false, 0
	}
	score, scoreKnown := inboundAnomalyScore(tx)
	if scoreKnown {
		d.result.AnomalyScore = score
		d.result.AnomalyScoreKnown = true
	}
	modes := d.waiverModes(inspected)
	evaluated, block, outcome := proseDecision(tx, d.options.Threshold, modes)
	d.result.ProseWaived = outcome.waived
	d.result.SearchWaived = outcome.searchWaived
	d.result.PlaceholderWaived = outcome.quotedWaived
	d.result.GraphQLWaived = outcome.graphqlWaived
	d.result.RichTextWaived = outcome.richTextWaived
	d.result.FieldDeclarationWaivers = outcome.declarationWaivers
	d.result.MarkupWaived = outcome.markupWaived
	d.result.XMLDocumentWaived = outcome.xmlDocumentWaived
	d.result.ImageWaived = outcome.imageWaived
	d.result.ODataWaived = outcome.odataWaived
	d.result.DomainWaived = outcome.domainWaived
	d.result.TemplateWaived = outcome.templateWaived
	d.result.belowThreshold = evaluated && !block
	if block && d.options.Mode == "block" {
		return outcome, true, http.StatusForbidden
	}
	return outcome, false, 0
}

// inspectLiterals inspects what the confirmations removed from the
// threshold on its own: the names of confirmed uploads (issue #252), the
// literals of OData query options (issue #297), the element text, comment
// text and attribute values of every confirmed XML document the reader read
// (issue #952: inspected whatever the threshold decided, with or without a
// waiver, and whatever the xml_document_confirmation setting decided about
// that waiver — the documents are read in both settings, because their
// element text is decoded by no other pass), and the string literals of
// every GraphQL document the reader read (issue #863: inspected whatever
// the threshold decided, with or without a waiver, and whatever the
// graphql_confirmation setting decided about that waiver — the documents
// are read in both settings, because their escapes are decoded by no
// other pass). The weight was not counted, so the data those values carry
// must still be examined.
func (d *managedInspection) inspectLiterals(outcome waiverOutcome) (bool, int) {
	if len(outcome.uploadNames) > 0 {
		d.result.UploadNameWaived = []int{uploadNameRule}
		if reject, code := d.inspectCandidates(d.runtime.LiteralWAF, uploadInspection(outcome.uploadNames)); reject {
			return true, code
		}
	}
	if reject, code := d.inspectCandidates(d.runtime.LiteralWAF, outcome.odataStrings); reject {
		return true, code
	}
	if reject, code := d.inspectCandidates(d.runtime.LiteralWAF, outcome.xmlDocumentValues); reject {
		return true, code
	}
	if len(outcome.documents) == 0 && !d.runtime.HasBlockingRule {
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
	// The operations field of a multipart GraphQL upload carries the
	// document inside JSON text (graphql_multipart_operations.go): its
	// unwrapped literals join the same pass, without confirming anything.
	// Like every other channel of this pass, it runs only when the set
	// carries the inbound blocking evaluation the literal engine hangs
	// from (compileLiteralEngines, decideThreshold), whatever the
	// graphql_confirmation setting decided about the waiver.
	if d.runtime.HasBlockingRule {
		operations, fields := graphqlOperationsCandidates(d.transaction)
		literals = append(literals, operations...)
		d.result.GraphQLFields = append(d.result.GraphQLFields, fields...)
	}
	// The documents loop above and the operations-field reader can both
	// name the same argument: the list is operator-facing, so it keeps one
	// entry per argument it read.
	sort.Strings(d.result.GraphQLFields)
	d.result.GraphQLFields = slices.Compact(d.result.GraphQLFields)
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
