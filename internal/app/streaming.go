package app

import (
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
)

func normalizeSiteTraffic(site *Site) error {
	if _, err := upstreamTLSConfig(site.UpstreamTLS); err != nil {
		return prefixedRefusal(err, "upstream_tls")
	}
	if site.TrafficProfile == "" {
		site.TrafficProfile = "web"
	}
	if site.TrafficProfile != "web" && site.TrafficProfile != "api" && site.TrafficProfile != "streaming" {
		return refused("traffic_profile must be web, api or streaming", refusalProblem{Code: codeInvalidValue, Field: "traffic_profile", Received: site.TrafficProfile, Allowed: []string{"web", "api", "streaming"}, Hint: "set traffic_profile to web, api or streaming"})
	}
	if site.StreamWindowBytes == 0 {
		site.StreamWindowBytes = 8192
	}
	if site.StreamWindowBytes < 4096 || site.StreamWindowBytes > 65536 {
		return refused("stream_window_bytes must be 4096–65536", refusalProblem{Code: codeOutOfRange, Field: "stream_window_bytes", Received: site.StreamWindowBytes, Limit: rangeLimit(4096, 65536), Hint: "set stream_window_bytes between 4096 and 65536"})
	}
	return normalizeBlockPage(site)
}
func newSiteProxy(target *url.URL, site Site, headers HeaderSettings, a *App) *httputil.ReverseProxy {
	proxy := newProxyWithHeaders(target, preserveHost(site.PreserveHost), headers)
	transport, ok := proxy.Transport.(*http.Transport)
	if !ok {
		// newProxyWithHeaders always builds an HTTP transport; fail closed
		// instead of panicking if that contract ever changes.
		proxy.Transport = rejectedUpstreamTransport{errors.New("proxy transport is not an HTTP transport")}
		return proxy
	}
	if a != nil {
		// Refused forwarding destinations are audited with their class, like
		// the upstream probe, deduplicated per site, host and class.
		transport.DialContext = auditForwardingRefusals(transport.DialContext, a, site.ID)
	}
	config, err := upstreamTLSConfig(site.UpstreamTLS)
	transport.TLSClientConfig = config
	if err != nil {
		proxy.Transport = rejectedUpstreamTransport{err}
	}
	if site.TrafficProfile == "streaming" {
		proxy.FlushInterval = -1
		transport.ResponseHeaderTimeout = 2 * time.Minute
	}
	if site.machineEndpoint() {
		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			if code, limited := connectionFailure(r.Context()); limited {
				if status, ok := w.(*statusWriter); ok {
					status.responseSource = "gateway_error"
				}
				site.rejectRequest(w, r, http.StatusGatewayTimeout, code)
				return
			}
			source, code := "gateway_error", "upstream_unavailable"
			var forwardingRefused errForwardingAddressRefused
			if errors.As(err, &forwardingRefused) {
				code = "upstream_refused"
			}
			var rejected managedResponseError
			if errors.As(err, &rejected) {
				source, code = "waf", "response_rejected"
			}
			if status, ok := w.(*statusWriter); ok {
				status.responseSource = source
			}
			site.rejectRequest(w, r, http.StatusBadGateway, code)
		}
	}
	previous := proxy.ErrorHandler
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		if code, limited := connectionFailure(r.Context()); limited {
			if state, ok := r.Context().Value(connectionRequestKey{}).(*connectionRequestState); ok {
				state.allowGatewayTimeoutResponse()
			}
			if status, ok := w.(*statusWriter); ok {
				status.responseSource = "gateway_error"
			}
			site.rejectRequest(w, r, http.StatusGatewayTimeout, code)
			return
		}
		if !site.machineEndpoint() {
			// Visitor-facing upstream failures render the block page with the
			// correlation ID instead of a bare status line.
			source, code := "gateway_error", "upstream_unavailable"
			var forwardingRefused errForwardingAddressRefused
			if errors.As(err, &forwardingRefused) {
				code = "upstream_refused"
			}
			var rejected managedResponseError
			if errors.As(err, &rejected) {
				source, code = "waf", "response_rejected"
			}
			if status, ok := w.(*statusWriter); ok {
				status.responseSource = source
			}
			site.rejectRequest(w, r, http.StatusBadGateway, code)
			return
		}
		previous(w, r, err)
	}
	return proxy
}

func (s Site) machineEndpoint() bool {
	return s.TrafficProfile == "api" || s.TrafficProfile == "streaming"
}

// The profile changes gateway-owned errors only; upstream responses are preserved.
// Machine endpoints and clients that asked for JSON keep the JSON error shape;
// every other visitor gets the HTML block page carrying the correlation ID.
func (s Site) rejectRequest(w http.ResponseWriter, r *http.Request, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	if s.machineEndpoint() || wantsJSONResponse(r) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		respond(w, status, map[string]string{"error": code})
		return
	}
	s.writeBlockPage(w, status)
}

func (s *managedResponseState) stream(response *http.Response, mediaType string) error {
	eligible := false
	switch mediaType {
	case "text/event-stream", "application/x-ndjson", "text/plain", "text/html", "text/xml", "application/json", "application/xml", "application/xhtml+xml":
		eligible = true
	}
	if !eligible {
		s.result.ResponseInspection = "skipped_content_type"
		return nil
	}
	if encoding := response.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		s.result.ResponseInspection = "unsupported_encoding"
		if s.options.ResponseMode == "block" {
			return s.reject("unsupported_encoding")
		}
		return nil
	}
	if s.app == nil || s.runtime.StreamWAF == nil {
		s.result.ResponseInspection = "stream_unavailable"
		if s.options.ResponseMode == "block" {
			return s.reject("stream_unavailable")
		}
		return nil
	}
	window := s.options.StreamWindowBytes
	if window == 0 {
		window = s.site.StreamWindowBytes
	}
	if window == 0 {
		window = 8192
	}
	window = min(window, s.options.ResponseBodyLimit)
	s.result.ResponseInspection = "stream_windows"
	response.Body = &streamSignatureBody{original: response.Body, state: s, response: response, window: make([]byte, 0, window), limit: window}
	// The request transaction is closed by inspect's defer. The stream retains
	// only bounded metadata/window bytes and reserves a slot per inspection.
	return nil
}

type streamSignatureBody struct {
	original   io.ReadCloser
	state      *managedResponseState
	response   *http.Response
	window     []byte
	limit      int
	dirty      bool
	readErr    error
	stopped    bool
	closeOnce  sync.Once
	closeError error
}

func (b *streamSignatureBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.stopped {
		return 0, managedResponseError{}
	}
	// ReverseProxy has written/flushed the previous read before asking for more.
	// Thus inspection never delays the first chunk or buffers to EOF.
	if b.dirty {
		b.dirty = false
		if e := b.inspectWindow(); e != nil {
			b.stopped = true
			return 0, e
		}
	}
	if b.readErr != nil {
		return 0, b.readErr
	}
	n, e := b.original.Read(p[:min(len(p), b.limit/2)])
	if n > 0 {
		if excess := len(b.window) + n - b.limit; excess > 0 {
			copy(b.window, b.window[excess:])
			b.window = b.window[:len(b.window)-excess]
		}
		b.window = append(b.window, p[:n]...)
		b.dirty = true
		b.state.result.StreamBytes += int64(n)
		// Defer EOF until the next read so the final delivered bytes are inspected.
		b.readErr = e
		return n, nil
	}
	return n, e
}
func (b *streamSignatureBody) Close() error {
	b.closeOnce.Do(func() { b.closeError = b.original.Close() })
	return b.closeError
}
func (b *streamSignatureBody) failure(reason string) error {
	b.state.result.ResponseInspection = reason
	if b.state.options.ResponseMode == "block" {
		*b.state.blocked = true
		return managedResponseError{}
	}
	return nil
}
func (b *streamSignatureBody) inspectWindow() (err error) {
	s := b.state
	started := time.Now()
	defer func() { s.app.prom.observeInspection("stream_window", time.Since(started)) }()
	defer func() {
		if recover() != nil {
			err = b.failure("stream_error")
		}
	}()
	select {
	case s.app.managedSlots <- struct{}{}:
		defer func() { <-s.app.managedSlots }()
	default:
		return b.failure("stream_busy")
	}
	waf := s.runtime.StreamWAF
	var tx types.Transaction
	if options, ok := waf.(experimental.WAFWithOptions); ok {
		tx = options.NewTransactionWithOptions(experimental.Options{Context: b.response.Request.Context()})
	} else {
		tx = waf.NewTransaction()
	}
	// Best-effort cleanup: the matches are collected above and the
	// transaction is discarded, so its close error has no handler.
	defer func() { _ = tx.Close() }()
	defer collectManagedMatches(tx, s.options, s.runtime, s.result)
	request := b.response.Request
	tx.ProcessConnection(s.clientIP.String(), 0, "", 0)
	tx.ProcessURI(request.URL.RequestURI(), request.Method, request.Proto)
	tx.SetServerName(requestHost(request.Host))
	// Per-window tuning: the shared stream engine is DetectionOnly, so the
	// thresholds and rule removals this policy used to compile into its own
	// engine are applied to the window's transaction before any rule runs.
	if e := applyManagedTuning(tx, s.options); e != nil {
		return b.failure("stream_error")
	}
	if e := applySignatureExceptions(tx, s.options.ScopedExclusions, exceptionRequest{r: request, ip: s.clientIP, reliable: s.reliable}); e != nil {
		return b.failure("stream_error")
	}
	// The window's query arguments are in place; a parameter-scoped exclusion
	// whose literal name has a folded alias filed under it is declined here.
	if _, e := applySignatureParameterExceptions(tx, s.runtime.ParameterRuleHelpers, s.options.ScopedExclusions, exceptionRequest{r: request, ip: s.clientIP, reliable: s.reliable}, nil); e != nil {
		return b.failure("stream_error")
	}
	// This engine contains CRS initialization and response rules only. Windows
	// have independent anomaly scores; request-body state is not reconstructed.
	tx.AddRequestHeader("Host", request.Host)
	for name, values := range request.Header {
		if name == "Content-Type" || name == "Content-Length" || name == "Transfer-Encoding" {
			continue
		}
		for _, value := range values {
			tx.AddRequestHeader(name, value)
		}
	}
	if reject, _ := managedInterruption(tx.ProcessRequestHeaders()); reject {
		return b.failure("stream_error")
	}
	if interruption, e := tx.ProcessRequestBody(); e != nil || interruption != nil {
		return b.failure("stream_error")
	}
	for name, values := range b.response.Header {
		for _, value := range values {
			tx.AddResponseHeader(name, value)
		}
	}
	interruption := tx.ProcessResponseHeaders(b.response.StatusCode, b.response.Proto)
	if !tx.IsResponseBodyAccessible() || !tx.IsResponseBodyProcessable() {
		return b.failure("stream_unavailable")
	}
	if reject, _ := managedInterruption(interruption); reject {
		return b.failure("stream_error")
	}
	_, _, err = tx.WriteResponseBody(b.window)
	if err != nil {
		return b.failure("stream_error")
	}
	_, err = tx.ProcessResponseBody()
	if err != nil {
		return b.failure("stream_error")
	}
	// The response-side argument limit (200012, phase 4) is applied before
	// the outbound evaluation, in the order the rules are compiled.
	if matchedResponseArgumentLimit(tx) {
		return b.failure("argument_limit")
	}
	// The shared stream engine is DetectionOnly: CRS's outbound blocking
	// evaluation (959100, phase 4) matched against the per-transaction
	// threshold above, so the window is blocked exactly when the compiled
	// engine's own deny interrupted.
	blocked := matchedOutboundThreshold(tx)
	s.result.StreamWindows++
	if blocked && s.options.ResponseMode == "block" {
		return b.failure("stream_match")
	}
	// Observe engines do not interrupt; record actual response detection matches.
	if s.options.ResponseMode == "observe" {
		for _, match := range tx.MatchedRules() {
			if match.Rule().ID() >= 950000 && match.Rule().ID() < 959000 && s.runtime.Reportable[match.Rule().ID()] {
				if s.result.ResponseInspection == "stream_windows" {
					s.result.ResponseInspection = "stream_observed_match"
				}
				break
			}
		}
	}
	return nil
}
