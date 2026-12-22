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

// inspectManaged runs one request through the shared managed-signature
// engine. options carries the policy's per-transaction tuning (mode,
// thresholds, exclusions, methods, content types); runtime is the shared
// DetectionOnly engine the binding resolved. Denials the engine used to take
// itself — the @coraza.conf-recommended deny rules and CRS's blocking
// evaluations — are applied here from the matched rules, preserving the phase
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
	_, port, _ := net.SplitHostPort(r.RemoteAddr)
	clientPort, _ := strconv.Atoi(port)
	transaction.ProcessConnection(ip.String(), clientPort, "", 0)
	reliable := len(resolved) > 0 && resolved[0]
	if e := applyManagedTuning(transaction, options); e != nil {
		result.Inspection = "error"
		return result, true, http.StatusServiceUnavailable
	}
	if e := applySignatureExceptions(transaction, options.ScopedExclusions, r, ip, reliable); e != nil {
		result.Inspection = "error"
		return result, true, http.StatusServiceUnavailable
	}
	profile, _ := r.Context().Value(endpointProfileKey{}).(string)
	if err := applyManagedMethods(transaction, profile, options.AllowedMethods, r.Method); err != nil {
		result.Inspection = "error"
		return result, true, http.StatusServiceUnavailable
	}
	rawContentTypes, err := applyManagedContentTypes(transaction, profile, options.AllowedContentTypes)
	if err != nil {
		result.Inspection = "error"
		return result, true, http.StatusServiceUnavailable
	}
	transaction.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	if options.HeaderInspection == "on" {
		// Application-defined header values are inspected as arguments
		// (header_inspection.go); over a bound fails closed.
		arguments, limit := headerArguments(r.Header)
		if limit {
			result.Inspection = "header_limit"
			if options.Mode == "block" {
				return result, true, http.StatusForbidden
			}
		}
		added := make(map[string]bool, len(arguments))
		for _, argument := range arguments {
			transaction.AddGetRequestArgument(argument.name, argument.value)
			added[argument.name] = true
		}
		defer func() { collectHeaderFields(transaction, added, &result) }()
	}
	if options.PathInspection == "on" {
		// Path segments that carry syntax are inspected as arguments
		// path.<n> (path_inspection.go); over a bound fails closed.
		added, limit := addPathArguments(transaction, r.URL.EscapedPath())
		defer func() { collectPathFields(transaction, added, &result); clear(added) }()
		if limit {
			result.Inspection = "path_limit"
			if options.Mode == "block" {
				return result, true, http.StatusForbidden
			}
		}
	}
	transaction.SetServerName(requestHost(r.Host))
	for key, values := range r.Header {
		for _, value := range values {
			transaction.AddRequestHeader(key, value)
		}
	}
	transaction.AddRequestHeader("Host", r.Host)
	for _, encoding := range r.TransferEncoding {
		transaction.AddRequestHeader("Transfer-Encoding", encoding)
	}
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength >= 0 && r.Header.Get("Content-Length") == "" {
		transaction.AddRequestHeader("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	interruption := transaction.ProcessRequestHeaders()
	if reject, code := managedInterruption(interruption); reject {
		result.Inspection = "headers"
		return result, true, code
	}
	// The engine deny rules that interrupted at header phase (200004/200009,
	// both deny,status:400) are applied here so a shared DetectionOnly engine
	// rejects exactly where the compiled engine did. Observe keeps the
	// completed inspection the non-disrupting match produced.
	if id := matchedEngineDeny(transaction); id == 200004 || id == 200009 {
		if options.Mode == "block" {
			result.Inspection = "headers"
			return result, true, http.StatusBadRequest
		}
	}
	if options.Mode == "block" && options.BodyLimitAction == "reject" && r.ContentLength > int64(options.BodyLimit) {
		result.Inspection = "body_limit"
		return result, true, http.StatusRequestEntityTooLarge
	}
	var prefix, inspected []byte
	if transaction.IsRequestBodyAccessible() && r.Body != nil && r.Body != http.NoBody {
		var e error
		prefix, e = io.ReadAll(io.LimitReader(r.Body, int64(options.BodyLimit)+1))
		if e != nil {
			result.Inspection = "invalid_request"
			return result, true, http.StatusBadRequest
		}
		inspected = prefix
		if len(prefix) > options.BodyLimit {
			result.Inspection = "partial"
			if options.Mode == "block" && options.BodyLimitAction == "reject" {
				result.Inspection = "body_limit"
				return result, true, http.StatusRequestEntityTooLarge
			}
			inspected = prefix[:options.BodyLimit]
		}
		if rawContentTypes[requestContentType(r)] {
			// Allowed types outside the parsed families are forwarded as raw
			// bytes: the engine never decodes them into arguments, so the
			// UTF-8, byte-range and header-injection rules cannot fire on
			// non-text bodies. Phase 2 still runs for every other collection.
		} else {
			interruption, _, e = transaction.WriteRequestBody(inspected)
			if e != nil {
				result.Inspection = "invalid_request"
				return result, true, http.StatusBadRequest
			}
			if reject, code := managedInterruption(interruption); reject {
				return result, true, code
			}
		}
	}
	interruption, e := transaction.ProcessRequestBody()
	if e != nil {
		if result.Inspection != "partial" {
			result.Inspection = "invalid_request"
		}
		if options.Mode == "block" {
			return result, true, http.StatusBadRequest
		}
	}
	if reject, code := managedInterruption(interruption); reject {
		return result, true, code
	}
	// The body-phase engine deny rules (200002/200003/200005) interrupt
	// before CRS's blocking evaluation would; apply them in the same order.
	if options.Mode == "block" && matchedEngineDeny(transaction) != 0 {
		return result, true, http.StatusBadRequest
	}
	// The threshold decision replaces the engine's own 949110 block for every
	// policy now that engines are shared: CRS computes and logs the anomaly
	// score, and the per-transaction threshold (set above, before any
	// phase-1 rule ran) makes 949110's match carry the policy's threshold.
	// With no confirmation switch enabled no weight is waived, so the
	// decision is exactly the engine's own deny.
	proseConfirm := options.ProseConfirmation == "on" && runtime.HasBlockingRule
	graphqlConfirm := options.GraphQLConfirmation == "on" && runtime.HasBlockingRule
	evaluated, block, outcome := proseDecision(transaction, options.Threshold, waiverModes{
		prose:    proseConfirm,
		graphql:  graphqlConfirm,
		richText: richTextWaivedNames(options.RichTextFields, r.URL.Path),
	})
	result.ProseWaived = outcome.waived
	result.GraphQLWaived = outcome.graphqlWaived
	result.RichTextWaived = outcome.richTextWaived
	result.belowThreshold = evaluated && !block
	if block && options.Mode == "block" {
		return result, true, http.StatusForbidden
	}
	if len(outcome.graphqlWaived) > 0 {
		// The grammar weight was not counted, so the data the documents
		// carry — their string literals — is inspected on its own.
		var literals []decodeCandidate
		for key, document := range outcome.documents {
			result.GraphQLFields = append(result.GraphQLFields, "ARGS:"+key)
			for _, literal := range document.literals {
				if strings.TrimSpace(literal) != "" {
					literals = append(literals, decodeCandidate{name: key, field: "ARGS:" + key, chain: []string{"graphql_string"}, value: literal})
				}
			}
		}
		sort.Strings(result.GraphQLFields)
		if reject, code := a.inspectCandidates(runtime, options, runtime.LiteralWAF, literals, r, ip, reliable, &result); reject {
			return result, true, code
		}
	}
	if options.XMLInspection == "on" {
		finding, limit := inspectXML(transaction, requestContentType(r), inspected, options.XMLInspectionStrict == "on")
		result.XML = finding
		if limit {
			result.Inspection = "xml_limit"
		}
		if (limit || finding != nil && finding.blocks()) && options.Mode == "block" {
			return result, true, http.StatusForbidden
		}
	}
	if runtime.DecodeWAF != nil {
		if reject, code := a.inspectDecoded(runtime, options, transaction, r, ip, reliable, &result); reject {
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
