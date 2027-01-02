package app

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"time"
)

// httpsRedirectLocation builds the same-origin HTTPS upgrade target for a
// request: the scheme is forced, the host is the one the gateway resolved a
// route for, and the path and query are the request's own — so the redirect
// can only point back at this site.
func httpsRedirectLocation(r *http.Request) string {
	location := &url.URL{Scheme: "https", Host: requestHost(r.Host), Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	return location.String()
}

// rejectEnforced answers the request when an enforcement stage decided to
// block it: network access, managed signatures, gateway protection, policy
// rules or the method allowlist. It reports whether the request was answered.
func (f *requestFlow) rejectEnforced() bool {
	if f.temporaryBlocked {
		f.rec.Header().Set("Cache-Control", "no-store")
		f.rt.site.rejectRequest(f.rec, f.r, http.StatusForbidden, "temporary_block_denied")
		return true
	}
	if f.network.Blocked {
		f.rec.Header().Set("Cache-Control", "no-store")
		f.rt.site.rejectRequest(f.rec, f.r, http.StatusForbidden, "network_access_denied")
		return true
	}
	if f.managedBlocked {
		f.rec.Header().Set("Cache-Control", "no-store")
		f.rt.site.rejectRequest(f.rec, f.r, f.managedStatus, "managed_signature_rejected")
		return true
	}
	if f.protectionBlocked {
		f.rec.Header().Set("Cache-Control", "no-store")
		if f.protectionStatus == 429 {
			// The risk ladder's block answers with its remaining
			// seconds; any other 429 keeps the legacy one-second hint.
			if f.riskEnforced.remain > 0 {
				f.rec.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(f.riskEnforced.remain.Seconds()))))
			} else {
				f.rec.Header().Set("Retry-After", "1")
			}
		}
		f.rt.site.rejectRequest(f.rec, f.r, f.protectionStatus, "gateway_protection_denied")
		return true
	}
	if f.deceptionResponse() {
		return true
	}
	if f.blocked {
		f.rec.Header().Set("Cache-Control", "no-store")
		f.rt.site.rejectRequest(f.rec, f.r, http.StatusForbidden, "policy_denied")
		return true
	}
	if f.methodBlocked {
		f.rec.Header().Set("Cache-Control", "no-store")
		f.rt.site.rejectRequest(f.rec, f.r, f.methodStatus, "method_not_allowed")
		return true
	}
	if f.contractBlocked {
		f.rec.Header().Set("Cache-Control", "no-store")
		f.rt.site.rejectRequest(f.rec, f.r, http.StatusForbidden, "api_contract_violation")
		return true
	}
	return false
}

// answerBotEndpoint serves the bot challenge endpoints: browser-only pages
// for humans, a plain 404 where the site has no browser surface. It reports
// whether the request was answered.
func (f *requestFlow) answerBotEndpoint() bool {
	if !f.botEndpoint {
		return false
	}
	if f.rt.site.machineEndpoint() {
		f.rt.site.rejectRequest(f.rec, f.r, http.StatusNotFound, "browser_verification_unavailable")
		return true
	}
	if f.policy == nil {
		http.NotFound(f.rec, f.r)
		return true
	}
	policy, _ := f.groupChallengePolicyForRequest()
	f.botReq = f.app.botContext(policy, f.rt.site.ID, f.policyID, f.policyRevision, f.r, f.clientIP, f.secureResponse)
	f.botDecision = f.app.serveBotEndpoint(f.rec, f.r, f.botReq, policy, f.reliableIdentity)
	f.botBlocked = f.botDecision.Decision == "failed"
	if f.botDecision.Decision == "passed" {
		f.signals = append(f.signals, "bot_challenge_passed")
	} else if f.botBlocked {
		f.signals = append(f.signals, "bot_challenge_failed")
	}
	return true
}

// requireBotChallenge answers a request that failed bot scoring with the
// challenge flow: an HTTPS redirect first where the site has a certificate,
// the interactive challenge otherwise. It reports whether the request was
// answered.
func (f *requestFlow) requireBotChallenge() bool {
	if !f.botRequired {
		return false
	}
	f.botOwnedResponse = true
	f.botBlocked = true
	if !f.secureResponse && f.rt.site.CertificateID != nil {
		http.Redirect(f.rec, f.r, httpsRedirectLocation(f.r), http.StatusPermanentRedirect)
		return true
	}
	// The failed-challenge contribution is attributed inside
	// requireBotChallenge (once per challenge id); the signal joins
	// the access row with the other risk signals.
	f.botReq.identityReliable = f.reliableIdentity
	f.botDecision.ChallengeFailed = f.app.requireBotChallenge(f.rec, f.r, f.botReq)
	return true
}

// answerTrap serves the decoy response for a matched deception trap: the
// request never reaches the upstream, so the probe sees only what the
// operator configured. Enforcement decisions that already answered (blocks,
// bot challenges) took precedence; this runs after them. It reports whether
// the request was answered.
func (f *requestFlow) answerTrap() bool {
	if !f.trapHit {
		return false
	}
	f.rec.Header().Set("Cache-Control", "no-store")
	f.rec.Header().Set("X-Content-Type-Options", "nosniff")
	if f.trapDecoy.HTML {
		f.rec.Header().Set("Content-Type", "text/html; charset=utf-8")
		f.rec.WriteHeader(f.trapDecoy.Status)
		if _, e := io.WriteString(f.rec, f.trapDecoy.Body); e != nil {
			f.app.logEarlyRequest(f.r, f.started, f.trapDecoy.Status, "waf", "decoy_write_error", f.requestID)
		}
		return true
	}
	if f.trapDecoy.Status == http.StatusOK {
		f.rec.WriteHeader(http.StatusOK)
		return true
	}
	http.NotFound(f.rec, f.r)
	return true
}

// redirectToHTTPS answers plain-HTTP requests with the same-origin HTTPS
// upgrade when the site asks for it. It reports whether it answered.
func (f *requestFlow) redirectToHTTPS() bool {
	if f.secureResponse || !f.rt.site.RedirectHTTPS {
		return false
	}
	f.rec.responseSource = "redirect"
	http.Redirect(f.rec, f.r, httpsRedirectLocation(f.r), http.StatusPermanentRedirect)
	return true
}

// forward hands an allowed request to the upstream: it starts connection
// limits, stamps the proxy identity and serves the reverse proxy, recording
// the upstream service time on the flow.
func (f *requestFlow) forward(r *http.Request) {
	if plan := f.hiddenLinkPlan(); plan != nil {
		ctx, cancel := context.WithCancel(r.Context())
		plan.cancel = cancel
		r = r.WithContext(context.WithValue(ctx, hiddenLinkContextKey{}, plan))
		defer cancel()
	}
	if plan := f.honeypotFieldPlan(); plan != nil {
		ctx, cancel := context.WithCancel(r.Context())
		plan.cancel = cancel
		r = r.WithContext(context.WithValue(ctx, honeypotContextKey{}, plan))
		defer cancel()
	}
	f.forwardVia(r, f.rt.proxy, "upstream")
}

// forwardVia serves a request through a reverse proxy — the site's upstream
// or a deception divert target — with the full forwarding treatment:
// connection limits, the proxy identity stamp, response source labelling and
// upstream service-time accounting.
func (f *requestFlow) forwardVia(r *http.Request, proxy *httputil.ReverseProxy, source string) {
	if f.rejectUnparseableQuery() {
		return
	}
	if !f.network.BypassWAF {
		var allowed bool
		r, f.connectionState, allowed = f.app.beginConnectionLimits(r, f.policy, f.rt.site.ID, f.clientIP, f.rec.ResponseWriter)
		f.r = r
		if !allowed {
			f.signals = append(f.signals, "connection_limit_exceeded")
			f.protectionBlocked = true
			f.rec.Header().Set("Retry-After", "1")
			f.rt.site.rejectRequest(f.rec, r, http.StatusTooManyRequests, "connection_limit_reached")
			return
		}
		if f.connectionState != nil {
			f.rec.limits = f.connectionState
			defer f.connectionState.finish(f.rec.ResponseWriter)
		}
	}
	r = r.WithContext(context.WithValue(r.Context(), proxyIdentityKey{}, proxyIdentity{f.clientIP, f.policy.forwardedProto(r)}))
	f.rec.responseSource = source
	// Upstream service time is measured on the forwarding path: the wall time
	// of the proxy call itself, so WAF-added time falls out as
	// duration - upstream. It stays zero for requests the WAF answers itself
	// (blocks, redirects, challenges), which never reach this leg.
	forwarded := time.Now()
	proxy.ServeHTTP(f.rec, r)
	f.upstreamUS = time.Since(forwarded).Microseconds()
	// Attribute the WAF's own buffered response inspection to WAF-added time,
	// not to the upstream: WAF-added = duration - upstream must not count the
	// WAF's inspection work as upstream service time. Streaming window
	// inspections are not subtracted: they run inside this span, because the
	// proxy copies the body while ServeHTTP runs, so their time stays in
	// upstream_us and WAF-added understates it.
	if state, ok := r.Context().Value(managedResponseKey{}).(*managedResponseState); ok && state != nil {
		if v := state.inspectionUS.Load(); v > 0 && f.upstreamUS > v {
			f.upstreamUS -= v
		}
	}
	if f.hiddenLinkUS > 0 && f.upstreamUS > f.hiddenLinkUS {
		f.upstreamUS -= f.hiddenLinkUS
	}
	if f.honeypotUS > 0 && f.upstreamUS > f.honeypotUS {
		f.upstreamUS -= f.honeypotUS
	}
}
