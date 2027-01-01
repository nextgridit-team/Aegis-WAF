package app

import (
	"context"
	"io"
	"net/http"
	"time"
)

// resolvePolicyContext selects the policy binding that owns this request and
// resolves the identity facts every later stage shares: client IP, network
// access, exemptions and the site's active rule set.
func (f *requestFlow) resolvePolicyContext(r *http.Request) {
	ctx := r.Context()
	s, rt := f.s, f.rt
	f.policy = s.protection[rt.site.ID]
	f.clientIP, f.reliableIdentity = f.policy.resolveClientIP(r)
	f.selected = selectPolicy(s.policyBindings[rt.site.ID], f.clientIP, f.reliableIdentity)
	f.activeRules = s.rules[rt.site.ID]
	f.emergencyRules = s.emergencyRules[rt.site.ID]
	if f.selected != nil {
		f.policy = f.selected.Protection
		f.activeRules = f.selected.Rules
		f.policyID = f.selected.ID
		f.policyRevision = f.selected.Revision
		f.policyName = f.selected.Name
	}
	f.applyUnderAttack()
	f.secureResponse = f.secureResponse || f.policy.forwardedProto(r) == "https"
	f.exemptions = []string{}
	if f.reliableIdentity {
		f.exemptions = f.policy.exemptions(f.clientIP)
	}
	if f.policy != nil {
		f.network = f.policy.network.evaluate(f.clientIP, f.reliableIdentity, func() string { return countryFor(f.s.geo, f.clientIP) })
	}
	if edge := s.edgeBlocks[rt.site.ID]; edge != nil {
		if decision := edge.evaluate(f.clientIP); decision.Blocked {
			f.network = decision
		}
	}
	ctx, r = f.applyClientFingerprint(ctx, r)
	// Field learning (#326, stage 1): arm the inspection's field capture
	// when the effective policy observes. The capture itself is bounded and
	// the store is fed only from the deferred access closure, for allowed
	// requests only.
	if f.policy != nil && f.policy.FieldLearning != nil && f.policy.FieldLearning.Mode == "observe" {
		ctx = context.WithValue(ctx, fieldLearningKey{}, true)
		r = r.WithContext(ctx)
		f.r = r
	}
}

// applyClientFingerprint stamps the per-site client fingerprint onto the
// request context. Fingerprinting is a per-site privacy opt-in. The stored
// and keyed form is the site-scoped install-key HMAC; absent fingerprints
// (plain HTTP, unparseable handshakes) leave the identity dimension off.
func (f *requestFlow) applyClientFingerprint(ctx context.Context, r *http.Request) (context.Context, *http.Request) {
	if f.policy == nil || !f.policy.ClientFingerprinting {
		return ctx, r
	}
	f.fingerprint = f.app.connectionFingerprint(f.rt.site.ID, r)
	if f.fingerprint != "" {
		ctx = context.WithValue(ctx, clientFingerprintKey{}, f.fingerprint)
		r = r.WithContext(ctx)
	}
	f.r = r
	return ctx, r
}

// runProtection applies the resolved protection policy to the request when
// neither the network decision nor a WAF bypass already settled it.
func (f *requestFlow) runProtection() {
	if f.temporaryBlocked || f.network.Blocked || f.network.BypassWAF {
		return
	}
	f.signals, f.protectionBlocked, f.protectionStatus = f.app.protectResolved(f.policy, f.rt.site.ID, f.r, f.clientIP, f.start, f.reliableIdentity)
}

// evaluateBotPolicy scores the request against the site's bot challenge
// policy when it applies, and carries the network's would-block decision
// onto the signal list.
func (f *requestFlow) evaluateBotPolicy(r *http.Request) {
	f.identifyCrawler(r)
	if f.botEligible() {
		f.applyBotDecision(r)
	}
	if f.network.WouldBlock {
		f.signals = append(f.signals, f.network.Decision)
	}
}

// botEligible reports whether bot scoring runs for this request: a challenge
// policy must be selected, the path must not be the challenge endpoint, and
// neither the network nor an earlier protection decision may have settled
// the request already.
func (f *requestFlow) botEligible() bool {
	policy := f.policy
	if policy == nil || !policy.BotChallenge.Enabled || policy.BotMode == "off" || f.botEndpoint || f.temporaryBlocked {
		return false
	}
	if f.network.Blocked || f.network.BypassWAF || f.protectionBlocked {
		return false
	}
	if f.crawlerVerified && policy.BotChallenge.VerifiedCrawlerMode == "allow" {
		return false
	}
	return !f.reliableIdentity || !matchesCIDRs(policy.botExempt, f.clientIP)
}

// evaluateClientRisk runs the client risk enforcement ladder (stage 3,
// docs/client-risk-scoring.md) on the request path, after network access and
// the per-request decisions (clear attacks and network rules still win) and
// only for a request that would otherwise reach the upstream. The evaluated
// record is the fingerprint's when the request carried one (NAT separation: a
// shared egress cannot raise other fingerprints' tiers), the resolved IP's
// otherwise.
func (f *requestFlow) evaluateClientRisk() {
	policy := f.policy
	if policy == nil || policy.ClientRisk == nil || policy.ClientRisk.Mode != "enforce" || !f.riskEligible() {
		return
	}
	enforcement, unavailable, tierSignals := f.app.enforceClientRisk(f.r, clientRiskRequest{cfg: policy.ClientRisk, site: f.rt.site.ID, clientIP: f.clientIP, fingerprint: f.fingerprint, reliable: f.reliableIdentity, counts: clientRiskRequestCounts(f.path, len(f.managedResult.RuleIDs), f.signals)})
	f.riskEvaluated = !unavailable
	f.signals = append(f.signals, tierSignals...)
	switch {
	case unavailable:
		// Fail closed: the risk state cannot be evaluated, so the tier
		// cannot be proven safe to forward (the bot layer's
		// state-unavailable precedent).
		f.protectionBlocked, f.protectionStatus = true, http.StatusServiceUnavailable
	case enforcement.action == riskActBlock:
		f.riskEnforced = enforcement
		f.protectionBlocked, f.protectionStatus = true, http.StatusTooManyRequests
		f.botDecision.Decision = "risk_block"
	case enforcement.action == riskActChallenge:
		f.routeRiskChallenge(policy)
	}
}

// routeRiskChallenge routes a challenge-tier verdict through the existing
// bot-challenge flow: the same caps, the same clearance grant. Challenges off
// (or a machine endpoint, or an insecure response) degrade to the log tier's
// behavior — the risk_challenge signal already joined the row.
func (f *requestFlow) routeRiskChallenge(policy *protectionPolicy) {
	if !policy.BotChallenge.Enabled || f.rt.site.machineEndpoint() || !f.secureResponse {
		return
	}
	f.botReq = f.app.botContext(policy, f.rt.site.ID, f.policyID, f.policyRevision, f.r, f.clientIP, f.secureResponse)
	f.botReq.result = f.botDecision
	f.botRequired = true
	f.botDecision.Decision = "risk_challenge"
}

// riskEligible reports whether the enforcement ladder runs for this request:
// only a request that would otherwise reach the upstream is evaluated. The
// challenge endpoints answer their own traffic, and a request any earlier
// stage settled (network access, bypass, protection, bot decision,
// per-request rules, method or managed signatures) never reaches the tier
// evaluation — it does not contribute to the record.
func (f *requestFlow) riskEligible() bool {
	return !f.botEndpoint && !f.temporaryBlocked && !f.network.Blocked && !f.network.BypassWAF && !f.protectionBlocked && !f.botBlocked && !f.botRequired && !f.blocked && !f.methodBlocked && !f.managedBlocked && !f.contractBlocked
}

// applyBotDecision turns the bot score into a decision: observe it, block it
// outright, or ask for challenge clearance.
// identifyCrawler resolves a known-crawler user-agent claim against the
// published ranges and, within the lookup budget, forward-confirmed reverse
// DNS (#240). The eligibility gate reads the verdict before the bot decision.
func (f *requestFlow) identifyCrawler(r *http.Request) {
	if f.policy == nil || f.policy.BotChallenge.VerifiedCrawlerMode == "off" {
		return
	}
	claim := crawlerClaim(r.UserAgent())
	if claim == nil {
		return
	}
	f.crawlerClaimed = true
	if verdict := f.app.verifier().verify(r.Context(), f.clientIP, claim); verdict.verified != "" {
		f.crawlerVerified = true
		if f.policy.BotChallenge.VerifiedCrawlerMode == "allow" {
			f.signals = append(f.signals, "verified_crawler_"+verdict.method)
		}
	}
}

func (f *requestFlow) applyBotDecision(r *http.Request) {
	policy := f.policy
	f.botDecision = f.app.botScore(policy, f.rt.site.ID, r, f.clientIP, f.start, f.rt.site.TrafficProfile)
	if f.crawlerClaimed && !f.crawlerVerified {
		// The client claims a crawler identity it cannot prove.
		f.botDecision.Score = min(f.botDecision.Score+70, 100)
		f.botDecision.Reasons = append(f.botDecision.Reasons, "spoofed_crawler")
	}
	if f.botDecision.StateUnavailable {
		f.signals = append(f.signals, "bot_rate_state_unavailable")
	}
	if f.botDecision.RateCapacityExceeded {
		f.signals = append(f.signals, "bot_rate_capacity_exceeded")
	}
	if f.botDecision.StateUnavailable && policy.BotMode == "block" {
		f.protectionBlocked = true
		f.protectionStatus = http.StatusServiceUnavailable
		f.botDecision.Decision = "state_unavailable"
		return
	}
	if f.botDecision.Score < f.botDecision.Threshold {
		return
	}
	if policy.BotMode == "observe" {
		f.botDecision.Decision = "observe"
		if f.rt.site.machineEndpoint() {
			f.signals = append(f.signals, "bot_would_block")
		} else {
			f.signals = append(f.signals, "bot_would_challenge")
		}
		return
	}
	if f.rt.site.machineEndpoint() {
		f.protectionBlocked, f.protectionStatus = true, http.StatusForbidden
		f.botDecision.Decision = "blocked"
		f.signals = append(f.signals, "bot_suspicion_blocked")
		return
	}
	f.applyBotChallengeClearance(r)
}

// applyBotChallengeClearance asks whether this client already passed the bot
// challenge and either clears the request or marks it for one.
func (f *requestFlow) applyBotChallengeClearance(r *http.Request) {
	f.botReq = f.app.botContext(f.policy, f.rt.site.ID, f.policyID, f.policyRevision, r, f.clientIP, f.secureResponse)
	f.botReq.result = f.botDecision
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	cleared, err := f.app.hasBotClearance(ctx, r, f.botReq)
	cancel()
	if err != nil {
		f.protectionBlocked = true
		f.protectionStatus = http.StatusServiceUnavailable
		f.botDecision.Decision = "unavailable"
		f.signals = append(f.signals, "bot_verification_unavailable")
		return
	}
	if cleared {
		f.botDecision.Decision = "cleared"
		return
	}
	f.botRequired = true
	f.botDecision.Decision = "challenge"
	f.signals = append(f.signals, "bot_challenge_required")
	if f.policy.underAttack {
		f.signals = append(f.signals, underAttackSignalChallenge)
	}
}

// evaluateRequestRules builds the request facts, evaluates the site's active
// rules, and reserves capture evidence for the access event.
func (f *requestFlow) evaluateRequestRules() {
	f.path = f.r.URL.Path
	facts := newRequestFacts(f.r)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{f.clientIP.String()}}
	if f.fingerprint != "" {
		facts.facts[factKey("client_fingerprint", "")] = Fact{State: "present", Values: []string{f.fingerprint}}
	}
	f.results = []RuleResult{}
	f.blocked = false
	f.deception = ""
	if !f.botEndpoint && !f.network.Blocked && !f.network.BypassWAF && !f.temporaryBlocked {
		now := f.app.ruleEvaluationTime(f.start)
		f.results, f.blocked = evaluateRules(f.activeRules, facts, now)
		// The canary shadow compares the pending revision's policy rules on
		// the same facts; the response keeps the active decision.
		f.app.recordCanaryPolicyRules(f, facts, now)
		emergency, emergencyBlocked := evaluateEmergencyRules(f.emergencyRules, facts.get, now)
		f.results = append(f.results, emergency...)
		f.blocked = f.blocked || emergencyBlocked
		f.deception = deceptionActionFor(f.results)
	}
	f.evidence = f.app.deferEvidence(f.capturePolicy(), facts, f.results, f.start, f.rt.site.ID)
}

// ruleEvaluationTime returns the time rule expiry is compared against while
// serving a request: the request arrival time, unless a test supplied a
// clock to observe expiry without waiting for the wall clock.
func (a *App) ruleEvaluationTime(requestStart time.Time) time.Time {
	if a.ruleClock != nil {
		return a.ruleClock()
	}
	return requestStart
}

// capturePolicy is the site's capture policy, suppressed for the bot
// challenge endpoints the WAF itself serves.
func (f *requestFlow) capturePolicy() *capturePolicy {
	if f.botEndpoint {
		return nil
	}
	return f.s.capture[f.rt.site.ID]
}

// methodPolicyApplies reports whether the selected policy's method allowlist
// owns this request.
func (f *requestFlow) methodPolicyApplies() bool {
	return !f.botEndpoint && !f.temporaryBlocked && f.selected != nil && !f.network.Blocked && !f.network.BypassWAF && !f.protectionBlocked && !f.blocked && methodDisallowed(f.selected, f.r.Method)
}

// evaluateMethodPolicy enforces the selected policy's method allowlist. The
// allowlist is policy-owned: enforce it natively instead of relying on CRS
// rule 911100, which a curated set may exclude and which is absent entirely
// when managed signatures are off. The binding's protection carries the
// policy's enforcement mode (set at compile, validated on snapshot-cache
// restore).
func (f *requestFlow) evaluateMethodPolicy() {
	if !f.methodPolicyApplies() {
		return
	}
	switch f.selected.Protection.connectionMode {
	case "block":
		f.methodBlocked, f.methodStatus = true, http.StatusForbidden
		f.signals = append(f.signals, "method_not_allowed")
	case "observe":
		f.signals = append(f.signals, "method_would_block")
	}
}

// evaluateTrapPolicy records a deception trap hit: when the request's method
// and path match one of the selected policy's trap routes, the flow marks
// the request trap-answered and appends the trap_path signal the risk
// scorer reads. When the policy opts into robots.txt traps and no hand-picked
// trap matches, a path the site's own robots.txt disallows is answered with
// the same decoy and records the distinct robots_ignored signal. The decoy
// itself is served after the enforcement stages by answerTrap; clients with a
// WAF bypass never match traps, because the bypass promises no interference.
func (f *requestFlow) evaluateTrapPolicy() {
	if f.network.BypassWAF || f.temporaryBlocked {
		return
	}
	policy := f.policy
	if policy == nil {
		return
	}
	if f.hiddenLinkVisit() {
		f.recordTrapHit(policy.decoy, "trap_path")
		return
	}
	if len(policy.traps) == 0 && policy.robots == nil {
		return
	}
	if decoy, hit := policy.matchTrap(f.r.Method, f.path); hit {
		f.recordTrapHit(decoy, "trap_path")
		return
	}
	if policy.robots == nil {
		return
	}
	if decoy, _, hit := matchRobotsTraps(policy, f.app.robotsRules(f.rt.site.ID), f.r.Method, f.path); hit {
		f.recordTrapHit(decoy, "robots_ignored")
	}
}

// recordTrapHit marks the flow trap-answered with the policy's decoy and the
// signal naming which rule matched.
func (f *requestFlow) recordTrapHit(decoy compiledDecoy, signal string) {
	f.trapHit = true
	f.trapDecoy = decoy
	f.trapSignal = signal
	f.signals = append(f.signals, signal)
}

// skipManagedInspection reports whether this flow never inspects managed
// signatures: bot and trap endpoints answer themselves, and network,
// protection or trap verdicts have already decided the request.
func (f *requestFlow) skipManagedInspection() bool {
	return f.botEndpoint || f.trapHit || f.temporaryBlocked || f.network.Blocked || f.network.BypassWAF || f.protectionBlocked || f.blocked || f.contractBlocked
}

// answerCompilingEngine answers a request whose engine is not ready yet
// under Block (a 503 with the inspection result) and reports whether it
// answered; otherwise it records the inspection state and lets the flow
// continue.
func (f *requestFlow) answerCompilingEngine(options managedSignatureOptions, state managedEngineState) bool {
	result, answered := managedCompilingResult(options, state, f.rt.site, f.rec, f.r)
	f.managedResult = result
	if answered {
		f.managedBlocked, f.managedStatus = true, http.StatusServiceUnavailable
	}
	return answered
}

// beginManagedInspection resolves the shared managed-signature engine the
// selected policy compiles to (issue #236: the engine cache compiles it on
// demand) and runs request inspection, arming the response state the proxy
// reads when response inspection is also on. It returns the cleanup Public
// defers and whether the request continues: a still-building or failed engine
// under Block is answered here and stops the flow, while Observe records the
// engine state and continues.
func (f *requestFlow) beginManagedInspection(r *http.Request) (func(), bool) {
	if f.skipManagedInspection() {
		return nil, true
	}
	managed, options, state := f.app.managedRequestEngine(f.selected)
	switch state {
	case managedEngineAbsent:
		return nil, true
	case managedEngineReady:
		return f.armManagedInspection(managed, options, r), true
	case managedEngineCompiling, managedEngineFailed:
		if f.answerCompilingEngine(options, state) {
			return nil, false
		}
	}
	return nil, true
}

// armManagedInspection arms the response state the proxy reads when response
// inspection is on, then runs request inspection and returns the cleanup
// Public defers.
func (f *requestFlow) armManagedInspection(managed *managedSignatureRuntime, options managedSignatureOptions, r *http.Request) func() {
	cleanup := managedInspectionCleanup{}
	f.managedRuntime, f.managedOptions = managed, options
	if options.ResponseMode != "off" {
		ctx, cancel := context.WithCancel(r.Context())
		cleanup.cancel = cancel
		cleanup.state = &managedResponseState{runtime: managed, options: options, result: &f.managedResult, blocked: &f.managedBlocked, cancel: cancel, app: f.app, site: f.rt.site, clientIP: f.clientIP, reliable: f.reliableIdentity}
		r = r.WithContext(context.WithValue(ctx, managedResponseKey{}, cleanup.state))
	}
	// The application's declarations are request-scoped (#301): they
	// ride the request like the endpoint profile, so the shared engine
	// never sees them.
	waivers := effectiveDeclarationWaivers(options, f.s.siteDeclarations[f.rt.site.ID], r.URL.Path)
	r = r.WithContext(withDeclarationWaivers(withEndpointProfile(r.Context(), f.rt.site.TrafficProfile), waivers))
	f.r = r
	cleanup.inspected = r
	cleanup.originalBody = r.Body
	f.managedResult, f.managedBlocked, f.managedStatus = f.app.inspectManaged(managed, options, r, f.clientIP, f.reliableIdentity)
	// A canary on this policy compares the pending revision's
	// managed decision on the same request and records where they
	// differ; the response keeps the active policy's decision.
	if shadow := f.s.canaries[f.policyID]; shadow != nil {
		f.app.evaluateCanary(shadow, cleanup.inspected, primaryDecision{result: f.managedResult, blocked: f.managedBlocked, declarations: f.s.siteDeclarations[f.rt.site.ID], clientIP: f.clientIP, reliable: f.reliableIdentity})
	}
	if watch := f.s.ruleSetWatches[f.policyID]; watch != nil {
		f.app.evaluateRuleSetWatch(watch, cleanup.inspected, primaryDecision{result: f.managedResult, blocked: f.managedBlocked, declarations: f.s.siteDeclarations[f.rt.site.ID], clientIP: f.clientIP, reliable: f.reliableIdentity})
	}
	return cleanup.run
}

// managedInspectionCleanup holds the resources a managed inspection reserved
// on the request path: the wrapped body, the response-inspection state and
// the state's cancel. run releases them once the response is written.
type managedInspectionCleanup struct {
	inspected    *http.Request
	originalBody io.ReadCloser
	state        *managedResponseState
	cancel       context.CancelFunc
}

// run releases the managed inspection's reservations in reverse setup order.
// The request-body wrapper owns the only reservation when response inspection
// is off, and a request that stops before the body is forwarded (dead
// upstream, redirect, rejected limit) never reads it back. The release is
// once-guarded, so closing after the prefix-drain fast path cannot
// double-release.
func (c *managedInspectionCleanup) run() {
	if wrapper, ok := c.inspected.Body.(*bufferedSignatureBody); ok {
		c.inspected.Body = c.originalBody
		// Best-effort cleanup: the response is already written, so
		// the underlying body's close error has no handler left.
		_ = wrapper.Close()
	}
	if c.state != nil {
		c.state.Close()
	}
	if c.cancel != nil {
		c.cancel()
	}
}
