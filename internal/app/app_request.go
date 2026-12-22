package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func newProxy(target *url.URL, preserve bool) *httputil.ReverseProxy {
	return newProxyWithHeaders(target, preserve, HeaderSettings{})
}
func newProxyWithHeaders(target *url.URL, preserve bool, settings HeaderSettings) *httputil.ReverseProxy { //nolint:revive // legacy code moved as-is from main by this split; tracked in #294
	p := &httputil.ReverseProxy{BufferPool: &forwardingBuffers, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		rewriteProxyHeaders(pr, settings)
		stripBotCookies(pr.Out)
		stripApplicationCredentials(pr.Out)
		if state, _ := pr.In.Context().Value(managedResponseKey{}).(*managedResponseState); state != nil { //nolint:errcheck // legacy code moved as-is from main by this split; tracked in #294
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
		settings.applyResponseSecurity(response.Header, forwardingIdentity(response.Request).Proto == "https")
		return nil
	}, Transport: &http.Transport{Proxy: forwardingProxySetting(), DialContext: forwardingGuardedDialContext(), ForceAttemptHTTP2: true, MaxIdleConns: 200, MaxIdleConnsPerHost: 20, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) { //nolint:revive // legacy code moved as-is from main by this split; tracked in #294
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
	if v, _, e := net.SplitHostPort(raw); e == nil {
		h = v
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
func (a *App) TLSConfig() *tls.Config { //nolint:revive // legacy code moved as-is from main by this split; tracked in #294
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
func (a *App) Public(w http.ResponseWriter, r *http.Request) { //nolint:cyclop,funlen,revive // legacy code moved as-is from main by this split; tracked in #294
	started := time.Now()
	// The correlation ID is assigned before any enforcement decision so every
	// response — allowed, denied or gateway error — carries the same ID that
	// lands on the access row for the request.
	requestID := token()
	w.Header().Set("X-Request-ID", requestID)
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		rec := &statusWriter{ResponseWriter: w, status: 200}
		defer func() {
			a.prom.recordHTTP(rec.status, "acme", "allowed")
			a.logEarlyRequest(r, started, rec.status, "acme", "", requestID)
		}()
		a.challenge(rec, r)
		return
	}
	s := a.active.Load()
	if s == nil {
		a.prom.recordHTTP(503, "unrouted", "blocked")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "configuration unavailable", 503) //nolint:staticcheck // legacy code moved as-is from main by this split; tracked in #294
		a.logEarlyRequest(r, started, 503, "gateway_error", "configuration_unavailable", requestID)
		return
	}
	rt := s.routes[requestHost(r.Host)]
	if rt == nil {
		a.prom.recordHTTP(421, "unrouted", "blocked")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "unknown hostname", 421)
		a.logEarlyRequest(r, started, 421, "gateway_error", "unknown_hostname", requestID)
		return
	}
	if r.TLS != nil && requestHost(r.TLS.ServerName) != requestHost(r.Host) {
		a.prom.recordHTTP(421, "unrouted", "blocked")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "SNI and Host must match", 421)
		a.logEarlyRequest(r, started, 421, "gateway_error", "sni_host_mismatch", requestID)
		return
	}
	if s.rateState != nil && s.rateState.stored.Settings.Backend == "redis" {
		r = r.WithContext(context.WithValue(r.Context(), rateStateKey{}, s.rateState))
	}
	secureApplication := r.TLS != nil
	if protection := s.protection[rt.site.ID]; protection != nil {
		secureApplication = secureApplication || protection.forwardedProto(r) == "https"
		r = r.WithContext(context.WithValue(r.Context(), applicationClientIPKey{}, protection.clientIP(r).String()))
	}
	if a.applicationAccessGate(w, r, rt.site, secureApplication) {
		return
	}
	stripApplicationCredentials(r)
	start := time.Now()
	secureResponse := r.TLS != nil
	botOwnedResponse := strings.HasPrefix(r.URL.Path, botChallengePrefix)
	rec := &statusWriter{ResponseWriter: w, status: 200, responseSource: "waf", beforeHeader: func(h http.Header) {
		if botOwnedResponse {
			// Application header rewrites must not remove proof cookies, cache a
			// challenge or replace its CSP/content type. Retain host HSTS only.
			security := http.Header{}
			rt.site.Headers.applyResponseSecurity(security, secureResponse)
			if value := security.Get("Strict-Transport-Security"); value != "" {
				h.Set("Strict-Transport-Security", value)
			}
			return
		}
		rt.site.Headers.applyResponseSecurity(h, secureResponse)
	}, onHijack: func(c net.Conn) net.Conn {
		return &trackedConnection{Conn: c, closed: func() { a.ConnectionState(c, http.StateClosed) }}
	}}
	policy := s.protection[rt.site.ID]
	clientIP, reliableIdentity := policy.resolveClientIP(r)
	selected := selectPolicy(s.policyBindings[rt.site.ID], clientIP, reliableIdentity)
	activeRules := s.rules[rt.site.ID]
	var connectionState *connectionRequestState
	var policyID, policyRevision int64
	var policyName string
	var managed *managedSignatureRuntime
	if selected != nil {
		policy = selected.Protection
		activeRules = selected.Rules
		policyID = selected.ID
		policyRevision = selected.Revision
		policyName = selected.Name
		managed = selected.Managed
	}
	secureResponse = secureResponse || policy.forwardedProto(r) == "https"
	exemptions := []string{}
	if reliableIdentity {
		exemptions = policy.exemptions(clientIP)
	}
	network := networkAccessResult{}
	if policy != nil {
		network = policy.network.evaluate(clientIP, reliableIdentity, func() string { return countryFor(s.geo, clientIP) })
	}
	botEndpoint := strings.HasPrefix(r.URL.Path, botChallengePrefix)
	botDecision := botResult{}
	botBlocked, botRequired := false, false
	var botReq botRequest
	signals := []string{}
	protectionBlocked, protectionStatus := false, 0
	// Client fingerprinting is a per-site privacy opt-in. The stored and keyed
	// form is the site-scoped install-key HMAC; absent fingerprints (plain
	// HTTP, unparseable handshakes) leave the identity dimension off.
	fingerprint := ""
	if policy != nil && policy.ClientFingerprinting {
		fingerprint = a.connectionFingerprint(rt.site.ID, r)
		if fingerprint != "" {
			r = r.WithContext(context.WithValue(r.Context(), clientFingerprintKey{}, fingerprint))
		}
	}
	if !network.Blocked && !network.BypassWAF {
		signals, protectionBlocked, protectionStatus = a.protectResolved(policy, rt.site.ID, r, clientIP, start, reliableIdentity)
	}
	if policy != nil && policy.BotChallenge.Enabled && policy.BotMode != "off" && !botEndpoint && !network.Blocked && !network.BypassWAF && !protectionBlocked && (!reliableIdentity || !matchesCIDRs(policy.botExempt, clientIP)) {
		botDecision = a.botScore(policy, rt.site.ID, r, clientIP, start, rt.site.TrafficProfile)
		if botDecision.StateUnavailable {
			signals = append(signals, "bot_rate_state_unavailable")
		}
		if botDecision.RateCapacityExceeded {
			signals = append(signals, "bot_rate_capacity_exceeded")
		}
		if botDecision.StateUnavailable && policy.BotMode == "block" {
			protectionBlocked = true
			protectionStatus = 503
			botDecision.Decision = "state_unavailable"
		} else if botDecision.Score >= botDecision.Threshold {
			if policy.BotMode == "observe" {
				botDecision.Decision = "observe"
				if rt.site.machineEndpoint() { //nolint:revive // legacy code moved as-is from main by this split; tracked in #294
					signals = append(signals, "bot_would_block")
				} else {
					signals = append(signals, "bot_would_challenge")
				}
			} else if rt.site.machineEndpoint() { //nolint:revive // legacy code moved as-is from main by this split; tracked in #294
				protectionBlocked, protectionStatus = true, http.StatusForbidden
				botDecision.Decision = "blocked"
				signals = append(signals, "bot_suspicion_blocked")
			} else {
				botReq = a.botContext(policy, rt.site.ID, policyID, policyRevision, r, clientIP, secureResponse)
				botReq.result = botDecision
				ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
				cleared, err := a.hasBotClearance(ctx, r, botReq)
				cancel()
				if err != nil {
					protectionBlocked = true
					protectionStatus = 503
					botDecision.Decision = "unavailable"
					signals = append(signals, "bot_verification_unavailable")
				} else if cleared {
					botDecision.Decision = "cleared"
				} else {
					botRequired = true
					botDecision.Decision = "challenge"
					signals = append(signals, "bot_challenge_required")
				}
			}
		}
	}
	if network.WouldBlock {
		signals = append(signals, network.Decision)
	}
	done := a.metrics.begin(r, rt.site.ID)
	defer done()
	// Upstream service time is measured on the forwarding path: the wall time
	// of the proxy call itself, so WAF-added time falls out as
	// duration - upstream. It stays zero for requests the WAF answers itself
	// (blocks, redirects, challenges), which never reach this leg.
	var upstreamUS int64
	path := r.URL.Path
	facts := newRequestFacts(r)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{clientIP.String()}}
	if fingerprint != "" {
		facts.facts[factKey("client_fingerprint", "")] = Fact{State: "present", Values: []string{fingerprint}}
	}
	results := []RuleResult{}
	blocked := false
	if !botEndpoint && !network.Blocked && !network.BypassWAF {
		results, blocked = evaluateRules(activeRules, facts, start)
	}
	capturePolicy := s.capture[rt.site.ID]
	if botEndpoint {
		capturePolicy = nil
	}
	evidence := a.deferEvidence(capturePolicy, facts, results, start, rt.site.ID)
	managedResult := managedSignatureResult{}
	managedBlocked, managedStatus := false, 0
	// The method allowlist is policy-owned: enforce it natively instead of
	// relying on CRS rule 911100, which a curated set may exclude and which is
	// absent entirely when managed signatures are off. The binding's protection
	// carries the policy's enforcement mode (set at compile, validated on
	// snapshot-cache restore).
	methodBlocked, methodStatus := false, 0
	if !botEndpoint && selected != nil && !network.Blocked && !network.BypassWAF && !protectionBlocked && !blocked && methodDisallowed(selected, r.Method) {
		switch selected.Protection.connectionMode {
		case "block":
			methodBlocked, methodStatus = true, http.StatusForbidden
			signals = append(signals, "method_not_allowed")
		case "observe":
			signals = append(signals, "method_would_block")
		}
	}
	if !botEndpoint && managed != nil && !network.Blocked && !network.BypassWAF && !protectionBlocked && !blocked {
		if managed.Options.ResponseMode != "off" {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			state := &managedResponseState{runtime: managed, result: &managedResult, blocked: &managedBlocked, cancel: cancel, app: a, site: rt.site, clientIP: clientIP, reliable: reliableIdentity}
			defer state.Close()
			r = r.WithContext(context.WithValue(ctx, managedResponseKey{}, state))
		}
		r = r.WithContext(withEndpointProfile(r.Context(), rt.site.TrafficProfile))
		inspected := r
		originalBody := r.Body
		managedResult, managedBlocked, managedStatus = a.inspectManaged(managed, r, clientIP, reliableIdentity)
		// The request-body wrapper owns the only reservation when response
		// inspection is off, and a request that stops before the body is
		// forwarded (dead upstream, redirect, rejected limit) never reads it
		// back. Guarantee the release at handler scope like the response side
		// does with state.Close above; the release is once-guarded, so closing
		// after the prefix-drain fast path cannot double-release.
		defer func() {
			if wrapper, ok := inspected.Body.(*bufferedSignatureBody); ok {
				inspected.Body = originalBody
				// Best-effort cleanup: the response is already written, so
				// the underlying body's close error has no handler left.
				_ = wrapper.Close()
			}
		}()
	}
	a.prom.observeInspection("request", time.Since(start))
	// Client risk enforcement (stage 3, docs/client-risk-scoring.md): the
	// tier ladder evaluated on the request path, after network access and
	// the per-request decisions (clear attacks and network rules still win)
	// and only for a request that would otherwise reach the upstream. The
	// evaluated record is the fingerprint's when the request carried one
	// (NAT separation: a shared egress cannot raise other fingerprints'
	// tiers), the resolved IP's otherwise.
	var riskEnforced riskEnforcement
	if policy != nil && policy.ClientRisk != nil && policy.ClientRisk.Mode == "enforce" && !botEndpoint && !network.Blocked && !network.BypassWAF && !protectionBlocked && !botBlocked && !botRequired && !blocked && !methodBlocked && !managedBlocked {
		enforcement, unavailable, tierSignals := a.enforceClientRisk(r, clientRiskRequest{cfg: policy.ClientRisk, site: rt.site.ID, clientIP: clientIP, fingerprint: fingerprint, reliable: reliableIdentity, counts: clientRiskRequestCounts(path, len(managedResult.RuleIDs), signals)})
		signals = append(signals, tierSignals...)
		switch {
		case unavailable:
			// Fail closed: the risk state cannot be evaluated, so the
			// tier cannot be proven safe to forward (the bot layer's
			// state-unavailable precedent).
			protectionBlocked, protectionStatus = true, http.StatusServiceUnavailable
		case enforcement.action == riskActBlock:
			riskEnforced = enforcement
			protectionBlocked, protectionStatus = true, http.StatusTooManyRequests
			botDecision.Decision = "risk_block"
		case enforcement.action == riskActChallenge && policy.BotChallenge.Enabled && !rt.site.machineEndpoint() && secureResponse:
			// The challenge tier routes through the existing bot-challenge
			// flow: the same caps, the same clearance grant. Challenges off
			// (or a machine endpoint) degrade to the log tier's behavior —
			// the risk_challenge signal already joined the row.
			botReq = a.botContext(policy, rt.site.ID, policyID, policyRevision, r, clientIP, secureResponse)
			botReq.result = botDecision
			botRequired = true
			botDecision.Decision = "risk_challenge"
		}
	}
	defer func() {
		// Client risk scoring (stage 2, docs/client-risk-scoring.md):
		// apply this request's contributions once the response is complete.
		// The update runs off the response path; its signals join the access
		// row (risk_elevated at the log tier, plus availability and capacity
		// degradation) before the event is built. In enforce mode the
		// request-time contributions were already applied by the tier
		// evaluation, so the deferred update carries the response-time
		// contributions only: the upstream 4xx and the bot-challenge failure
		// (the same evidence the observe path reads — the challenge's outcome
		// is known only once the response is written, and the weight-8
		// failure is what escalates a challenge-ignoring bot to the block
		// tier; riskMarkChallengeFailure attributes it once per challenge id).
		if policy != nil && policy.ClientRisk != nil {
			switch policy.ClientRisk.Mode {
			case "observe":
				contrib := clientRiskEvidence{path: path, signals: signals, managedRuleHits: len(managedResult.RuleIDs), challengeFailed: botDecision.ChallengeFailed, status: rec.status, responseSource: rec.responseSource}
				signals = append(signals, a.accumulateClientRisk(r, clientRiskRequest{cfg: policy.ClientRisk, site: rt.site.ID, clientIP: clientIP, fingerprint: fingerprint, reliable: reliableIdentity, counts: contrib.counts()})...)
			case "enforce":
				signals = append(signals, a.accumulateClientRisk(r, clientRiskRequest{cfg: policy.ClientRisk, site: rt.site.ID, clientIP: clientIP, fingerprint: fingerprint, reliable: reliableIdentity, counts: clientRiskResponseCounts(rec.status, rec.responseSource, botDecision)})...)
			}
		}
		if len(managedResult.RuleIDs) > 0 {
			signals = append(signals, "managed_signature")
		}
		if len(managedResult.Decoded) > 0 {
			signals = append(signals, "decoded_signature")
		}
		if len(managedResult.SAMLConfirmed) > 0 {
			signals = append(signals, "saml_confirmed")
		}
		if managedResult.XML != nil {
			signals = append(signals, "xml_"+managedResult.XML.Kind)
		}
		if len(managedResult.ProseWaived) > 0 {
			signals = append(signals, "prose_unconfirmed")
		}
		if len(managedResult.PlaceholderWaived) > 0 {
			signals = append(signals, "placeholder_confirmed")
		}
		if len(managedResult.SearchWaived) > 0 {
			signals = append(signals, "search_confirmed")
		}
		if len(managedResult.GraphQLWaived) > 0 {
			signals = append(signals, "graphql_confirmed")
		}
		if len(managedResult.RichTextWaived) > 0 {
			signals = append(signals, "rich_text_waived")
		}
		if len(managedResult.MarkupWaived) > 0 {
			signals = append(signals, "markup_confirmed")
		}
		if len(managedResult.UploadNameWaived) > 0 {
			signals = append(signals, "upload_name_confirmed")
		}
		if len(managedResult.ImageWaived) > 0 {
			signals = append(signals, "image_confirmed")
		}
		if len(managedResult.DomainWaived) > 0 {
			signals = append(signals, "domain_confirmed")
		}
		if len(managedResult.ODataWaived) > 0 {
			signals = append(signals, "odata_confirmed")
		}
		if len(managedResult.HeaderFields) > 0 {
			signals = append(signals, "header_signature")
		}
		if len(managedResult.PathFields) > 0 {
			signals = append(signals, "path_signature")
		}
		if managedResult.RequestBodyError != "" {
			signals = append(signals, "request_body_parse_error")
		}
		if managedResult.Inspection != "" && managedResult.Inspection != "complete" && managedResult.Inspection != "headers" {
			signals = append(signals, "signature_inspection_incomplete")
		}
		switch v := managedResult.ResponseInspection; v {
		case "partial", "body_limit", "error", "read_error_or_timeout", "unsupported_encoding", "stream_busy", "stream_error", "stream_unavailable":
			signals = append(signals, "response_inspection_"+v)
		}

		if connectionState != nil {
			if connectionState.overCapacity {
				signals = append(signals, "connection_limit_exceeded")
			}
			if connectionState.durationExceeded.Load() {
				signals = append(signals, "upstream_duration_exceeded")
				if connectionState.enforce {
					protectionBlocked = true
				}
			}
			if connectionState.idleExceeded.Load() {
				signals = append(signals, "upstream_idle_timeout")
				if connectionState.enforce {
					protectionBlocked = true
				}
			}
		}
		peer := clientIP.String()
		event := accessEvent{host: hostField(r.Host), siteName: rt.site.Name, localGeo: s.localGeo, responseSource: rec.responseSource, regions: a.regions.Load(), network: network, at: time.Now(), site: rt.site.ID, method: r.Method, status: rec.status, duration: time.Since(start).Milliseconds(), upstreamUS: upstreamUS, peer: peer, pathClass: a.pathClasses.classify(rt.site.ID, path), results: results, geo: s.geo, clientIP: clientIP, blocked: network.Blocked || blocked || protectionBlocked || managedBlocked || botBlocked || methodBlocked, bot: botDecision, signals: signals, exemptions: exemptions, policyID: policyID, policyRevision: policyRevision, policyName: policyName, managed: managedResult, requestID: requestID, fingerprint: fingerprint}
		a.prom.observeEvent(event)
		a.assignAccessSequence(&event)
		if capture := s.capture[rt.site.ID]; capture != nil {
			event.securityDisabled = capture.Settings.SecurityEventsDisabled
			event.securitySamples = capture.Settings.SecuritySamples
		}
		if network.GeoChecked {
			event.country = network.Country
			event.geo = nil
		}
		if len(a.access) >= cap(a.access) {
			evidence.discard()
			a.loss.recordQueueFull(1)
			a.stdoutDropped.Add(1)
			return
		}
		event.prepareEvidence = evidence.finish()
		if evidence != nil {
			event.releaseEvidence = evidence.release
		}
		select {
		case a.access <- event:
		default:
			evidence.release()
			a.loss.recordQueueFull(1)
			a.stdoutDropped.Add(1)
		}
	}()
	if network.Blocked {
		rec.Header().Set("Cache-Control", "no-store")
		rt.site.rejectRequest(rec, r, http.StatusForbidden, "network_access_denied")
		return
	}
	if managedBlocked {
		rec.Header().Set("Cache-Control", "no-store")
		rt.site.rejectRequest(rec, r, managedStatus, "managed_signature_rejected")
		return
	}
	if protectionBlocked {
		rec.Header().Set("Cache-Control", "no-store")
		if protectionStatus == 429 {
			if riskEnforced.remain > 0 {
				rec.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(riskEnforced.remain.Seconds()))))
			} else {
				rec.Header().Set("Retry-After", "1")
			}
		}
		rt.site.rejectRequest(rec, r, protectionStatus, "gateway_protection_denied")
		return
	}
	if blocked {
		rec.Header().Set("Cache-Control", "no-store")
		rt.site.rejectRequest(rec, r, http.StatusForbidden, "policy_denied")
		return
	}
	if methodBlocked {
		rec.Header().Set("Cache-Control", "no-store")
		rt.site.rejectRequest(rec, r, methodStatus, "method_not_allowed")
		return
	}
	if botEndpoint {
		if rt.site.machineEndpoint() {
			rt.site.rejectRequest(rec, r, http.StatusNotFound, "browser_verification_unavailable")
			return
		}
		if policy == nil {
			http.NotFound(rec, r)
			return
		}
		botReq = a.botContext(policy, rt.site.ID, policyID, policyRevision, r, clientIP, secureResponse)
		botDecision = a.serveBotEndpoint(rec, r, botReq, policy, reliableIdentity)
		botBlocked = botDecision.Decision == "failed"
		if botDecision.Decision == "passed" {
			signals = append(signals, "bot_challenge_passed")
		} else if botBlocked {
			signals = append(signals, "bot_challenge_failed")
		}
		return
	}
	if botRequired {
		botOwnedResponse = true
		botBlocked = true
		if !secureResponse && rt.site.CertificateID != nil {
			http.Redirect(rec, r, "https://"+requestHost(r.Host)+r.URL.RequestURI(), 308) //nolint:gosec,staticcheck // legacy code moved as-is from main by this split; tracked in #294
			return
		}
		// The failed-challenge contribution is attributed inside
		// requireBotChallenge (once per challenge id); the signal joins
		// the access row with the other risk signals.
		botReq.identityReliable = reliableIdentity
		botDecision.ChallengeFailed = a.requireBotChallenge(rec, r, botReq)
		return
	}
	if !secureResponse && rt.site.RedirectHTTPS {
		rec.responseSource = "redirect"
		http.Redirect(rec, r, "https://"+requestHost(r.Host)+r.URL.RequestURI(), http.StatusPermanentRedirect) //nolint:gosec // legacy code moved as-is from main by this split; tracked in #294
		return
	}
	if !network.BypassWAF {
		var allowed bool
		r, connectionState, allowed = a.beginConnectionLimits(r, policy, rt.site.ID, clientIP, rec.ResponseWriter)
		if !allowed {
			signals = append(signals, "connection_limit_exceeded")
			protectionBlocked = true
			rec.Header().Set("Retry-After", "1")
			rt.site.rejectRequest(rec, r, http.StatusTooManyRequests, "connection_limit_reached")
			return
		}
		if connectionState != nil {
			rec.limits = connectionState
			defer connectionState.finish(rec.ResponseWriter)
		}
	}
	r = r.WithContext(context.WithValue(r.Context(), proxyIdentityKey{}, proxyIdentity{clientIP, policy.forwardedProto(r)}))
	rec.responseSource = "upstream"
	forwarded := time.Now()
	rt.proxy.ServeHTTP(rec, r)
	upstreamUS = time.Since(forwarded).Microseconds()
	// Attribute the WAF's own buffered response inspection to WAF-added time,
	// not to the upstream: WAF-added = duration - upstream must not count the
	// WAF's inspection work as upstream service time. Streaming window
	// inspections are not subtracted: they run inside this span, because the
	// proxy copies the body while ServeHTTP runs, so their time stays in
	// upstream_us and WAF-added understates it.
	if s, _ := r.Context().Value(managedResponseKey{}).(*managedResponseState); s != nil { //nolint:errcheck // legacy code moved as-is from main by this split; tracked in #294
		if v := s.inspectionUS.Load(); v > 0 && upstreamUS > v {
			upstreamUS -= v
		}
	}
}

func (a *App) challenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405) //nolint:staticcheck // legacy code moved as-is from main by this split; tracked in #294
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
		http.Error(w, "challenge store unavailable", 503) //nolint:staticcheck // legacy code moved as-is from main by this split; tracked in #294
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, response)
}
