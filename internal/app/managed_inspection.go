package app

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
)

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
	// pathArguments names the path.<n> arguments path inspection added for
	// this request, which path duplicate scoring identifies by exact name
	// (path_duplicate_confirmation.go).
	pathArguments map[string]bool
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
	if d.runtime.DecodeWAF != nil {
		if reject, code := d.inspectDecodedValues(d.transaction, inspected); reject {
			return outcome, true, code
		}
	}
	return outcome, false, 0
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
