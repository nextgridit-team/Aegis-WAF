package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// preserveHost selects which Host header a proxy forwards upstream: true
// keeps the inbound request's Host header, false rewrites it to the target's.
type preserveHost bool

// newProxyWithHeaders builds the reverse proxy every forwarded request uses:
// the site's header settings, bot cookie and application credential
// stripping, managed response inspection, and the upstream transport with
// its failure classification.
func newProxyWithHeaders(target *url.URL, preserve preserveHost, settings HeaderSettings) *httputil.ReverseProxy {
	p := &httputil.ReverseProxy{BufferPool: &forwardingBuffers, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		restoreODataQuery(pr, target)
		rewriteProxyHeaders(pr, settings)
		stripBotCookies(pr.Out)
		identityState := applicationIdentityHeaderStateFrom(pr.In)
		stripApplicationCredentials(pr.Out, identityState.Configured)
		applyUpstreamIdentityHeaders(pr.Out.Header, identityState)
		if state, ok := pr.In.Context().Value(managedResponseKey{}).(*managedResponseState); ok && state != nil {
			pr.Out.Header.Set("Accept-Encoding", "identity")
		}
		if preserve {
			pr.Out.Host = pr.In.Host
		}
	}, ModifyResponse: func(response *http.Response) error {
		prepareLimitedResponse(response)
		// The gateway owns the correlation ID: an upstream echoing or
		// spoofing X-Request-ID must not override the value the WAF already
		// stamped on the writer for this request.
		response.Header.Del("X-Request-ID")
		if err := inspectManagedResponse(response); err != nil {
			return err
		}
		if response.StatusCode == http.StatusSwitchingProtocols {
			if session, ok := response.Request.Context().Value(websocketSessionKey{}).(*websocketSession); ok && session != nil {
				session.configureCompression(response.Header.Get("Sec-WebSocket-Extensions"))
			}
		}
		settings.applyResponseSecurity(response.Header, forwardingIdentity(response.Request).Proto == "https")
		if plan, ok := response.Request.Context().Value(hiddenLinkContextKey{}).(*hiddenLinkPlan); ok && plan != nil {
			plan.apply(response)
		}
		if plan, ok := response.Request.Context().Value(honeypotContextKey{}).(*honeypotPlan); ok && plan != nil {
			plan.apply(response)
		}
		return nil
	}, Transport: &http.Transport{Proxy: forwardingProxySetting(), DialContext: forwardingGuardedDialContext(), ForceAttemptHTTP2: true, MaxIdleConns: 200, MaxIdleConnsPerHost: 20, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, e error) {
		var rejected managedResponseError
		if errors.As(e, &rejected) {
			if status, ok := w.(*statusWriter); ok {
				status.responseSource = "waf"
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "upstream response rejected by managed signature protection", http.StatusBadGateway)
			return
		}
		if status, ok := w.(*statusWriter); ok {
			status.responseSource = "gateway_error"
		}
		var refused errForwardingAddressRefused
		if errors.As(e, &refused) {
			http.Error(w, "upstream destination refused", http.StatusBadGateway)
			return
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}}
	return p
}

func requestHost(raw string) string {
	h := raw
	if strings.IndexByte(raw, ':') >= 0 {
		if v, _, e := net.SplitHostPort(raw); e == nil {
			h = v
		}
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// requestPort returns the port a request reached the gateway on: the port in
// its Host header when present, otherwise the scheme default for the
// request's protocol.
func requestPort(r *http.Request, proto string) string {
	if _, port, e := net.SplitHostPort(r.Host); e == nil && port != "" {
		return port
	}
	if proto == "https" {
		return "443"
	}
	return "80"
}

// TLSConfig serves the gateway's TLS listeners: certificates resolve per SNI
// from the active snapshot and must be currently valid.
func (a *App) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		s := a.active.Load()
		if s == nil {
			return nil, errors.New("configuration unavailable")
		}
		r := s.routes[requestHost(hello.ServerName)]
		if r == nil || r.cert == nil {
			return nil, errors.New("no certificate for SNI")
		}
		now := time.Now()
		if now.Before(r.cert.Leaf.NotBefore) || !now.Before(r.cert.Leaf.NotAfter) {
			return nil, errors.New("certificate is not currently valid")
		}
		return r.cert, nil
	}}
}

// Public serves every proxied request: it stamps the correlation ID, then
// runs the request-path stages in order — route resolution, request
// context, protection and inspection, the access event — and answers with
// either an enforcement response or the upstream hand-off.
func (a *App) Public(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	// The correlation ID is assigned before any enforcement decision so every
	// response — allowed, denied or gateway error — carries the same ID that
	// lands on the access row for the request.
	requestID := token()
	w.Header().Set("X-Request-ID", requestID)
	stripIdentityHeaders(r, nil)
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		a.serveACMEChallenge(w, r, started, requestID)
		return
	}
	if r.URL.Path == applicationJWKSPath {
		a.serveApplicationJWKS(w, r, started, requestID)
		return
	}
	f := &requestFlow{app: a, w: w, r: r, started: started, requestID: requestID}
	if f.resolveRoute() {
		return
	}
	if f.applyRequestContext(f.r) {
		return
	}
	f.newResponseRecorder()
	f.resolvePolicyContext(f.r)
	f.evaluateTemporaryBlock()
	f.evaluateGroupActions()
	f.runProtection()
	f.applyGroupSlow(f.r)
	f.appendCloudflareBypassSignal()
	f.appendClientHeaderUntrustedSignal()
	f.checkCanaryCredentials()
	f.evaluateBotPolicy(f.r)
	done := a.metrics.begin(f.r, f.rt.site.ID)
	defer done()
	f.evaluateRequestRules()
	f.evaluateMethodPolicy()
	f.evaluateTrapPolicy()
	f.evaluateHoneypotField()
	f.validateAPIContract()
	cleanup, proceed := f.beginManagedInspection(f.r)
	if cleanup != nil {
		defer cleanup()
	}
	defer f.recordAccessEvent()
	if !proceed {
		return
	}
	a.prom.observeInspection("request", time.Since(f.start))
	f.evaluateClientRisk()
	if f.rejectEnforced() {
		return
	}
	if f.answerBotEndpoint() {
		return
	}
	f.applyGroupChallenge(f.r)
	if f.requireBotChallenge() {
		return
	}
	if f.answerTrap() {
		return
	}
	if f.redirectToHTTPS() {
		return
	}
	if f.evaluateWebsocketPolicy(f.r) {
		return
	}
	if f.websocket != nil {
		defer f.finishWebsocket()
	}
	f.forward(f.r)
}

// requestFlow carries one request's state across the request-path stages:
// the resolved route and policy, the inspection results, and the values the
// access event reads once the response completes. Its methods are the stages
// Public runs in order.
type requestFlow struct {
	app     *App
	w       http.ResponseWriter
	r       *http.Request
	started time.Time // request arrival; early-request logs use it
	start   time.Time // inspection start; the access row's duration base
	// crawlerClaimed/crawlerVerified carry the verified-crawler identity
	// (#240) between the bot gate and the bot decision.
	crawlerClaimed  bool
	crawlerVerified bool
	requestID       string

	s   *snapshot
	rt  *route
	rec *statusWriter

	secureResponse   bool
	botOwnedResponse bool

	policy           *protectionPolicy
	selected         *compiledPolicyBinding
	activeRules      []compiledRule
	emergencyRules   []compiledEmergencyRule
	clientIP         netip.Addr
	reliableIdentity bool
	exemptions       []string
	network          networkAccessResult
	fingerprint      string

	policyID       int64
	policyRevision int64
	policyName     string

	botEndpoint bool
	botDecision botResult
	botBlocked  bool
	botRequired bool
	botReq      botRequest

	// riskEnforced carries the risk ladder's block verdict (the tier's
	// remaining duration) to the response stage that answers it.
	riskEnforced riskEnforcement
	// riskEvaluated records that the request-time risk ladder applied this
	// request's request-time contributions, so the deferred update carries
	// only the response-time contributions (never both).
	riskEvaluated bool

	signals                    []string
	applicationAccessException bool
	protectionBlocked          bool
	protectionStatus           int
	// temporaryBlocked is set when the application's temporary block overlay
	// matched this request; it is answered before any policy protection.
	temporaryBlocked bool
	temporaryBlock   *compiledTemporaryBlock
	// groupSlow and groupChallenge carry the matching active attacker-view
	// group actions for the request's address.
	groupSlow      *compiledAttackerGroupAction
	groupChallenge *compiledAttackerGroupAction

	path    string
	results []RuleResult
	// violations carries the API contract mismatches observed in stage 2;
	// they join the access row without changing the response.
	violations []contractViolation
	// contractMethod/contractPath/contractDeclared carry the endpoint identity
	// the contract validator matched, so the access logger can count observed
	// traffic for the inventory. Empty when no contract validation ran.
	contractMethod, contractPath string
	contractDeclared             bool
	blocked                      bool
	// deception is the deception action the matched rules call for (divert,
	// tarpit or decoy), empty when none did.
	deception string
	evidence  *deferredEvidence

	managedResult  managedSignatureResult
	managedBlocked bool
	managedStatus  int
	managedRuntime *managedSignatureRuntime
	managedOptions managedSignatureOptions
	methodBlocked  bool
	methodStatus   int
	queryBlocked   bool
	// contractBlocked is set when optional API contract enforcement refused
	// the request for a violation not covered by an exception.
	contractBlocked bool

	trapHit    bool
	trapDecoy  compiledDecoy
	trapSignal string

	websocket             *websocketSession
	websocketRelease      func()
	websocketClient       *websocketClientWork
	websocketRefused      bool
	websocketBlocked      bool
	websocketRefuseReason string

	connectionState *connectionRequestState
	upstreamUS      int64
	// hiddenLinkUS accumulates the hidden-link injection time so the
	// forwarding path keeps WAF-added time out of the upstream service time.
	hiddenLinkUS int64
	// honeypotUS accumulates the form honeypot injection time for the same
	// upstream service-time accounting.
	honeypotUS int64
}

// resolveRoute loads the active configuration and resolves the request's
// site by Host header (SNI must agree on TLS). It reports whether the
// request was answered without a route.
func (f *requestFlow) resolveRoute() bool {
	s := f.app.active.Load()
	if s == nil {
		f.app.prom.recordHTTP(http.StatusServiceUnavailable, "unrouted", "blocked")
		f.w.Header().Set("Cache-Control", "no-store")
		http.Error(f.w, "configuration unavailable", http.StatusServiceUnavailable)
		f.app.logEarlyRequest(f.r, f.started, http.StatusServiceUnavailable, "gateway_error", "configuration_unavailable", f.requestID)
		return true
	}
	f.s = s
	f.rt = s.routes[requestHost(f.r.Host)]
	if f.rt == nil {
		f.app.prom.recordHTTP(421, "unrouted", "blocked")
		f.w.Header().Set("Cache-Control", "no-store")
		http.Error(f.w, "unknown hostname", 421)
		f.app.logEarlyRequest(f.r, f.started, 421, "gateway_error", "unknown_hostname", f.requestID)
		return true
	}
	if f.r.TLS != nil && requestHost(f.r.TLS.ServerName) != requestHost(f.r.Host) {
		f.app.prom.recordHTTP(421, "unrouted", "blocked")
		f.w.Header().Set("Cache-Control", "no-store")
		http.Error(f.w, "SNI and Host must match", 421)
		f.app.logEarlyRequest(f.r, f.started, 421, "gateway_error", "sni_host_mismatch", f.requestID)
		return true
	}
	return false
}

// applyRequestContext mutates the request with the shared rate state and the
// application's client-IP context, then enforces the application access
// gate. It reports whether the gate answered the request.
func (f *requestFlow) applyRequestContext(r *http.Request) bool {
	ctx := r.Context()
	s, rt := f.s, f.rt
	if s.rateState != nil && s.rateState.stored.Settings.Backend == "redis" {
		ctx = context.WithValue(ctx, rateStateKey{}, s.rateState)
		r = r.WithContext(ctx)
	}
	secureApplication := r.TLS != nil
	if protection := s.protection[rt.site.ID]; protection != nil {
		secureApplication = secureApplication || protection.forwardedProto(r) == "https"
		ctx = context.WithValue(ctx, applicationClientIPKey{}, protection.clientIP(r).String())
		r = r.WithContext(ctx)
	}
	identityState := &applicationIdentityHeaderState{Configured: applicationIdentityHeaderNames(s.applicationAccess[rt.site.ID].Settings)}
	ctx = withApplicationIdentityHeaderState(ctx, identityState)
	r = r.WithContext(ctx)
	stripIdentityHeaders(r, identityState.Configured)
	mark := &applicationAccessExceptionMark{}
	ctx = context.WithValue(ctx, applicationAccessExceptionMarkKey{}, mark)
	r = r.WithContext(ctx)
	if f.app.applicationAccessGate(f.w, r, rt.site, secureApplication) {
		return true
	}
	f.applicationAccessException = mark.matched
	stripApplicationCredentials(r, identityState.Configured)
	f.r = r
	return false
}

// newResponseRecorder wraps the writer with the status-tracking recorder the
// access event reads, the header security the site applies, and hijack
// tracking for connection limits.
func (f *requestFlow) newResponseRecorder() {
	f.start = time.Now()
	f.secureResponse = f.r.TLS != nil
	f.botOwnedResponse = strings.HasPrefix(f.r.URL.Path, botChallengePrefix)
	f.botEndpoint = strings.HasPrefix(f.r.URL.Path, botChallengePrefix)
	f.signals = []string{}
	rt := f.rt
	f.rec = &statusWriter{ResponseWriter: f.w, status: 200, responseSource: "waf", beforeHeader: func(h http.Header) {
		if f.botOwnedResponse {
			// Application header rewrites must not remove proof cookies, cache a
			// challenge or replace its CSP/content type. Retain host HSTS only.
			security := http.Header{}
			rt.site.Headers.applyResponseSecurity(security, f.secureResponse)
			if value := security.Get("Strict-Transport-Security"); value != "" {
				h.Set("Strict-Transport-Security", value)
			}
			return
		}
		rt.site.Headers.applyResponseSecurity(h, f.secureResponse)
	}, onHijack: func(c net.Conn) net.Conn {
		if f.websocket != nil {
			c = newWebsocketConn(c, f.websocket)
		}
		return &trackedConnection{Conn: c, closed: func() { f.app.ConnectionState(c, http.StateClosed) }}
	}}
}

// serveACMEChallenge answers ACME HTTP-01 challenges from the challenge
// store, recording the early request like any other.
func (a *App) serveACMEChallenge(w http.ResponseWriter, r *http.Request, started time.Time, requestID string) {
	rec := &statusWriter{ResponseWriter: w, status: 200}
	defer func() {
		a.prom.recordHTTP(rec.status, "acme", "allowed")
		a.logEarlyRequest(r, started, rec.status, "acme", "", requestID)
	}()
	a.challenge(rec, r)
}

func (a *App) challenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if len(t) > 256 || strings.ContainsAny(t, "/\r\n") {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var response string
	e := a.db.QueryRow(ctx, "SELECT response FROM acme_challenges WHERE hostname=$1 AND token=$2 AND expires_at>now()", requestHost(r.Host), t).Scan(&response)
	if errors.Is(e, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if e != nil {
		http.Error(w, "challenge store unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	if _, e := fmt.Fprint(w, response); e != nil {
		// The challenge body failed mid-write; the connection is the
		// visitor's and nothing recoverable remains to send.
		slog.Warn("writing the ACME challenge response failed", "error", e)
	}
}
