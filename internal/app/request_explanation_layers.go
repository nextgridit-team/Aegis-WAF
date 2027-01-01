package app

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"
)

func (b *decisionBuilder) applyApplicationAccess() bool {
	access := b.ev.snapshot.applicationAccess[b.ev.route.site.ID]
	if !access.Settings.Enabled {
		return false
	}
	if b.ev.recorded {
		b.addLayer(explainLayer{Layer: "application_access", Outcome: "unknown", Reason: "identity_unknown"})
		b.addUnknown("application_access_identity", "retained traffic has no identity claims")
		return false
	}
	if applicationAccessExceptionRequest(b.ev.request, access.Exceptions, b.ev.clientIP) {
		b.addLayer(explainLayer{Layer: "application_access", Outcome: "allow", Reason: "open_path"})
		return false
	}
	if !access.ProviderEnabled || b.ev.identity == nil || !identityAllowed(access.Settings, *b.ev.identity, access.ProviderType) {
		b.addLayer(explainLayer{Layer: "application_access", Outcome: "block", Reason: "identity_denied"})
		b.addMatched(explainMatch{Field: "identity"})
		b.addBlock("application_access", "identity_denied", http.StatusForbidden)
		return true
	}
	b.addLayer(explainLayer{Layer: "application_access", Outcome: "allow", Reason: "identity_allowed"})
	return false
}

func (b *decisionBuilder) applyNetwork() bool {
	if b.policy == nil {
		return false
	}
	network := b.policy.network.evaluate(b.ev.clientIP, !b.ev.identityUnreliable, func() string {
		return countryFor(b.ev.snapshot.geo, b.ev.clientIP)
	})
	if network.Decision == "" {
		return false
	}
	b.applyPrivateCountryRemedy(network)
	if network.Blocked {
		b.addLayer(explainLayer{Layer: "network_access", Outcome: "block", Mode: network.Mode, Reason: network.Decision})
		b.addMatched(explainMatch{Field: "client_ip"})
		b.addBlock("network_access", network.Decision, http.StatusForbidden)
		b.addReason(network.Decision)
		return true
	}
	if network.BypassWAF {
		b.addLayer(explainLayer{Layer: "network_access", Outcome: "allow", Mode: network.Mode, Reason: "bypass_waf"})
		b.networkBypass = true
		return true
	}
	outcome := "allow"
	if network.WouldBlock {
		outcome = "observe"
	}
	b.addLayer(explainLayer{Layer: "network_access", Outcome: outcome, Mode: network.Mode, Reason: network.Decision})
	return false
}

func (b *decisionBuilder) applyRateAndLegacyBot() {
	if b.policy == nil {
		return
	}
	rateActive, legacyActive := b.protectionLayersActive()
	if !rateActive && !legacyActive {
		return
	}
	if b.syntheticProtection() {
		signals, blocked, status := b.ev.app.protectResolved(b.policy, b.ev.route.site.ID, b.ev.request, b.ev.clientIP, time.Now(), true)
		b.recordSyntheticProtection(signals, blocked, status, rateActive, legacyActive)
		return
	}
	b.recordUnknownProtection(rateActive, legacyActive)
}

func (b *decisionBuilder) protectionLayersActive() (bool, bool) {
	rate := b.policy.Mode != "off" && !matchesCIDRs(b.policy.floodExempt, b.ev.clientIP)
	legacy := b.policy.BotMode != "off" && !b.policy.BotChallenge.Enabled && !matchesCIDRs(b.policy.botExempt, b.ev.clientIP)
	return rate, legacy
}

func (b *decisionBuilder) syntheticProtection() bool {
	return b.ev.mode == stateSynthetic && b.ev.request != nil && b.ev.app != nil
}

//nolint:revive // activation flags keep the rate and legacy-bot outcomes explicit
func (b *decisionBuilder) recordUnknownProtection(rateActive, legacyActive bool) {
	if rateActive {
		b.addLayer(explainLayer{Layer: "rate_limit", Outcome: "unknown", Mode: b.policy.Mode, Reason: "rate_state_unknown"})
		b.addUnknown("rate_limit_state", "live token-bucket counters cannot be read offline")
	}
	if legacyActive {
		b.recordUnknownLegacyBot()
	}
}

func (b *decisionBuilder) recordUnknownLegacyBot() {
	if b.ev.botRequest == nil {
		b.addLayer(explainLayer{Layer: "bot", Outcome: "unknown", Mode: b.policy.BotMode, Reason: "bot_headers_unknown"})
		b.addUnknown("bot_headers", "retained request headers are insufficient to score the client")
		return
	}
	b.recordLegacyBot(legacyBotSignal(b.policy, b.ev.botRequest))
}

var rateSignalNames = map[string]bool{
	"client_rate": true, "application_rate": true, "endpoint_rate": true,
	"fingerprint_rate": true, "rate_state_unavailable": true,
}

func firstRateSignal(signals []string) string {
	for _, signal := range signals {
		if rateSignalNames[signal] {
			return signal
		}
	}
	return ""
}

//nolint:revive // activation flags keep the rate and legacy-bot outcomes explicit
func (b *decisionBuilder) recordSyntheticProtection(signals []string, blocked bool, status int, rateActive, legacyActive bool) {
	if rateActive {
		b.recordSyntheticRate(signals, blocked, status)
	}
	if legacyActive {
		b.recordLegacyBot(firstLegacyBotSignal(signals))
	}
}

//nolint:revive // blocked is the live protection verdict passed from protectResolved
func (b *decisionBuilder) recordSyntheticRate(signals []string, blocked bool, status int) {
	rateSignal := firstRateSignal(signals)
	if syntheticRateBlocked(blocked, status, rateSignal) {
		reason := rateSignal
		if reason == "" {
			reason = "rate_limit"
		}
		b.recordRateBlock(reason, status)
		return
	}
	if b.policy.Mode == "observe" && rateSignal != "" {
		b.addLayer(explainLayer{Layer: "rate_limit", Outcome: "observe", Mode: b.policy.Mode, Reason: rateSignal})
		return
	}
	b.addLayer(explainLayer{Layer: "rate_limit", Outcome: "allow", Mode: b.policy.Mode, Reason: "within_budget"})
}

//nolint:revive // blocked is the live protection verdict
func syntheticRateBlocked(blocked bool, status int, signal string) bool {
	if !blocked {
		return false
	}
	if status == http.StatusTooManyRequests {
		return true
	}
	return status == http.StatusServiceUnavailable && signal == "rate_state_unavailable"
}

func (b *decisionBuilder) recordRateBlock(reason string, status int) {
	b.addLayer(explainLayer{Layer: "rate_limit", Outcome: "block", Mode: b.policy.Mode, Reason: reason})
	if field := rateBlockMatchField(reason); field != "" {
		b.addMatched(explainMatch{Field: field})
	}
	b.addBlock("rate_limit", reason, status)
	b.protectionBlocked = true
}

// rateBlockMatchField names the request part each rate-limit denial was
// keyed on. An outage denial matched no request part at all.
func rateBlockMatchField(reason string) string {
	switch reason {
	case "endpoint_rate":
		return "path"
	case "application_rate":
		return "host"
	case "fingerprint_rate":
		return "client_fingerprint"
	case "rate_state_unavailable":
		return ""
	default:
		return "client_ip"
	}
}

func firstLegacyBotSignal(signals []string) string {
	for _, candidate := range signals {
		if candidate == "automation_user_agent" || candidate == "empty_user_agent" {
			return candidate
		}
	}
	return ""
}

func (b *decisionBuilder) recordLegacyBot(signal string) {
	if signal == "" {
		b.addLayer(explainLayer{Layer: "bot", Outcome: "allow", Mode: b.policy.BotMode, Reason: "no_bot_signal"})
		return
	}
	matched := []explainMatch{}
	if strings.Contains(signal, "user_agent") {
		matched = append(matched, explainMatch{Field: "header", Key: "user-agent"})
	}
	outcome := "observe"
	if b.policy.BotMode == "block" {
		outcome = "block"
		b.addBlock("bot", signal, http.StatusForbidden)
		b.protectionBlocked = true
	}
	b.addLayer(explainLayer{Layer: "bot", Outcome: outcome, Mode: b.policy.BotMode, Reason: signal})
	b.addMatched(matched...)
}

func (b *decisionBuilder) applyBotChallenge() {
	policy := b.policy
	if !b.botChallengeActive(policy) {
		return
	}
	req := b.ev.botRequest
	if req == nil {
		b.addLayer(explainLayer{Layer: "bot", Outcome: "unknown", Mode: policy.BotMode, Reason: "bot_headers_unknown"})
		b.addUnknown("bot_headers", "retained request headers are insufficient to score the client")
		return
	}
	score, reasons, uncertain := b.botExplanationScore(policy, req)
	for _, reason := range reasons {
		b.addReason(reason)
	}
	matched := botReasonMatches(reasons)
	threshold := policy.BotChallenge.Threshold
	layer := explainLayer{Layer: "bot", Outcome: "allow", Mode: policy.BotMode, Reason: "below_threshold", Score: &score, Threshold: &threshold}
	if uncertain != "" {
		layer.Outcome, layer.Reason = "unknown", uncertain
		b.addLayer(layer)
		b.addMatched(matched...)
		return
	}
	if score < threshold {
		b.addLayer(layer)
		b.addMatched(matched...)
		return
	}
	b.applyBotCrossedThreshold(policy, layer, matched)
}

// botChallengeActive mirrors the live bot eligibility gate: the challenge
// policy must be active, an earlier protection block (a synthetic rate-limit
// verdict) must not already have settled the request, and the client address
// must not be in the policy's bot exemption list.
func (b *decisionBuilder) botChallengeActive(policy *protectionPolicy) bool {
	if policy == nil || !policy.BotChallenge.Enabled || policy.BotMode == "off" || b.protectionBlocked {
		return false
	}
	return !matchesCIDRs(policy.botExempt, b.ev.clientIP)
}

func (b *decisionBuilder) applyBotCrossedThreshold(policy *protectionPolicy, layer explainLayer, matched []explainMatch) {
	if policy.BotMode == "observe" {
		layer.Outcome, layer.Reason = "observe", "bot_would_challenge"
		if b.ev.route.site.machineEndpoint() {
			layer.Reason = "bot_would_block"
		}
		b.addLayer(layer)
		b.addMatched(matched...)
		return
	}
	if b.ev.route.site.machineEndpoint() {
		layer.Outcome, layer.Reason = "block", "bot_suspicion_blocked"
		b.addLayer(layer)
		b.addMatched(matched...)
		b.addBlock("bot", "bot_suspicion_blocked", http.StatusForbidden)
		b.protectionBlocked = true
		return
	}
	layer.Outcome, layer.Reason = "challenge", "bot_challenge_required"
	b.addLayer(layer)
	b.challenge = &layer
	b.botRequired = true
	b.addMatched(matched...)
	b.addUnknown("bot_clearance", "existing browser clearance is live state")
}

func (b *decisionBuilder) botExplanationScore(policy *protectionPolicy, req *http.Request) (int, []string, string) {
	if b.syntheticProtection() {
		return b.syntheticBotScore(policy, req)
	}
	return b.offlineBotScore(policy, req)
}

func (b *decisionBuilder) syntheticBotScore(policy *protectionPolicy, req *http.Request) (int, []string, string) {
	result := b.ev.app.botScore(policy, b.ev.route.site.ID, req, b.ev.clientIP, time.Now(), b.ev.route.site.TrafficProfile)
	if result.StateUnavailable {
		return min(result.Score, 100), result.Reasons, "bot_rate_state_unavailable"
	}
	return result.Score, result.Reasons, ""
}

func (b *decisionBuilder) offlineBotScore(policy *protectionPolicy, req *http.Request) (int, []string, string) {
	base := botRequestHeuristics(policy, req, b.ev.route.site.TrafficProfile)
	score := min(base.Score, 100)
	reasons := append([]string{}, base.Reasons...)
	b.addUnknown("bot_rate_state", "request frequency counters cannot be read offline")
	threshold := policy.BotChallenge.Threshold
	claimed := crawlerClaim(req.UserAgent()) != nil && policy.BotChallenge.VerifiedCrawlerMode != "off"
	if claimed {
		b.addUnknown("verified_crawler", "forward-confirmed crawler verification needs live DNS")
	}
	return score, reasons, offlineBotVerdict(score, threshold, claimed, policy.BotChallenge.VerifiedCrawlerMode)
}

//nolint:revive // claimed is the crawler user-agent claim flag
func offlineBotVerdict(score, threshold int, claimed bool, crawlerMode string) string {
	if claimed && crawlerMode == "allow" {
		if score >= threshold || score+110 >= threshold {
			return "verified_crawler_unknown"
		}
		return ""
	}
	if score >= threshold {
		return ""
	}
	if score+40 >= threshold {
		return "bot_state_unknown"
	}
	if claimed && score+110 >= threshold {
		return "verified_crawler_unknown"
	}
	return ""
}

func botReasonMatches(reasons []string) []explainMatch {
	out := []explainMatch{}
	for _, reason := range reasons {
		switch reason {
		case "scanner_user_agent", "headless_user_agent", "empty_user_agent":
			out = append(out, explainMatch{Field: "header", Key: "user-agent"})
		case "browser_header_mismatch":
			out = append(out, explainMatch{Field: "header", Key: "accept"}, explainMatch{Field: "header", Key: "accept-language"})
		case "sensitive_path_probe":
			out = append(out, explainMatch{Field: "path"})
		case "request_frequency":
			out = append(out, explainMatch{Field: "client_ip"})
		}
	}
	return out
}

type customRuleCounts struct {
	matched      int
	anyUnknown   bool
	unknownBlock bool
}

func (b *decisionBuilder) applyCustomRules() {
	if len(b.rules) == 0 {
		return
	}
	results, blocked := evaluateRulesWith(b.rules, b.ev.facts, time.Now())
	byID := make(map[int64]compiledRule, len(b.rules))
	for _, rule := range b.rules {
		byID[rule.ID] = rule
	}
	counts := customRuleCounts{}
	for _, result := range results {
		matched, unknown, unknownBlock := b.addCustomRuleResult(result, byID[result.RuleID])
		if matched {
			counts.matched++
		}
		counts.anyUnknown = counts.anyUnknown || unknown
		counts.unknownBlock = counts.unknownBlock || unknownBlock
	}
	b.finishCustomRules(results, blocked, counts)
}

func (b *decisionBuilder) addCustomRuleResult(result RuleResult, rule compiledRule) (bool, bool, bool) {
	entry := explainRule{Layer: "custom_rule", ID: result.RuleID, Name: rule.Spec.Name, Group: result.Group, Action: result.Action, Result: result.Result}
	matched, unknown, unknownBlock := false, false, false
	if result.Result == "matched" {
		entry.Matched = matchedRuleParts(rule, b.ev.facts)
		matched = true
	}
	if result.Result == "unknown" {
		unknown = true
		unknownBlock = result.Action == "block" || deceptionAction(result.Action)
	}
	b.addRule(entry)
	return matched, unknown, unknownBlock
}

//nolint:revive // blocked is the live custom-rule verdict
func (b *decisionBuilder) finishCustomRules(results []RuleResult, blocked bool, counts customRuleCounts) {
	if b.customDeceptionActive(results) {
		b.addLayer(explainLayer{Layer: "custom_rule", Outcome: "allow", Mode: "block", Reason: "deception_" + b.deception})
		return
	}
	if blocked {
		b.addLayer(explainLayer{Layer: "custom_rule", Outcome: "block", Mode: b.ruleMode(), Reason: "matched_blocking_rule"})
		b.addBlock("custom_rule", "matched_blocking_rule", http.StatusForbidden)
		b.customBlocked = true
		return
	}
	if counts.unknownBlock || counts.anyUnknown {
		b.addLayer(explainLayer{Layer: "custom_rule", Outcome: "unknown", Mode: b.ruleMode(), Reason: "rule_facts_unknown"})
		if counts.unknownBlock {
			b.addUnknown("custom_rule_facts", "retained request facts are incomplete, so a blocking rule cannot be decided")
		}
		return
	}
	if counts.matched > 0 {
		b.addLayer(explainLayer{Layer: "custom_rule", Outcome: "observe", Mode: b.ruleMode(), Reason: "rule_matched_not_blocking"})
		return
	}
	b.addLayer(explainLayer{Layer: "custom_rule", Outcome: "allow", Mode: b.ruleMode(), Reason: "no_rule_matched"})
}

func (b *decisionBuilder) customDeceptionActive(results []RuleResult) bool {
	deception := deceptionActionFor(results)
	if deception == "" || b.selected == nil || b.selected.Protection == nil {
		return false
	}
	if b.selected.Protection.connectionMode != "block" || !b.selected.deceptionReadyFor(deception) {
		return false
	}
	b.deception = deception
	return true
}

func (b *decisionBuilder) ruleMode() string {
	if b.selected != nil && b.selected.Protection != nil {
		return b.selected.Protection.connectionMode
	}
	return ""
}

func matchedRuleParts(rule compiledRule, get func(string, string) Fact) []explainMatch {
	out := []explainMatch{}
	if rule.GroupPrefix != "" && pathPrefixMatches(rule.GroupPrefix, get) {
		out = append(out, explainMatch{Field: "path", Op: "prefix"})
	}
	if groupMethodMatches(rule, get) {
		out = append(out, explainMatch{Field: "method", Op: "in"})
	}
	if rule.Spec.Scope.PathPrefix != "" && pathPrefixMatches(rule.Spec.Scope.PathPrefix, get) {
		out = append(out, explainMatch{Field: "path", Op: "prefix"})
	}
	for _, condition := range rule.Conditions {
		if conditionMatches(condition, get) {
			out = append(out, explainMatch{Field: condition.Field, Key: condition.Key, Op: condition.Op})
		}
	}
	return out
}

func pathPrefixMatches(prefix string, get func(string, string) Fact) bool {
	fact := matchPathFact(get("path", ""))
	return fact.State == "present" && len(fact.Values) > 0 && strings.HasPrefix(fact.Values[0], matchPath(prefix))
}

func groupMethodMatches(rule compiledRule, get func(string, string) Fact) bool {
	if len(rule.GroupMethods) == 0 {
		return false
	}
	method := get("method", "")
	if method.State != "present" || len(method.Values) == 0 {
		return false
	}
	for _, allowed := range rule.GroupMethods {
		if method.Values[0] == allowed {
			return true
		}
	}
	return false
}

func conditionMatches(condition compiledCondition, get func(string, string) Fact) bool {
	fact := get(condition.Field, condition.Key)
	if condition.Field == "path" && condition.Op == "prefix" {
		fact = matchPathFact(fact)
	}
	return condition.match(fact) == "matched"
}

func (b *decisionBuilder) applyMethodPolicy() {
	if b.selected == nil || b.selected.Protection == nil || b.protectionBlocked || b.emergencyBlocked || b.customBlocked {
		return
	}
	if !methodDisallowed(b.selected, b.ev.method) {
		return
	}
	switch b.selected.Protection.connectionMode {
	case "block":
		b.addLayer(explainLayer{Layer: "method", Outcome: "block", Mode: "block", Reason: "method_not_allowed"})
		b.addMatched(explainMatch{Field: "method", Op: "in"})
		b.addBlock("method", "method_not_allowed", http.StatusForbidden)
		b.methodBlocked = true
	case "observe":
		b.addLayer(explainLayer{Layer: "method", Outcome: "observe", Mode: "observe", Reason: "method_would_block"})
		b.addMatched(explainMatch{Field: "method", Op: "in"})
	}
}

func (b *decisionBuilder) applyTrapPolicy() {
	if b.policy == nil || (len(b.policy.traps) == 0 && b.policy.robots == nil && b.policy.hiddenLink == nil) {
		return
	}
	if !b.ev.pathKnown {
		b.addLayer(explainLayer{Layer: "deception", Outcome: "unknown", Reason: "trap_path_unknown"})
		b.addUnknown("trap_route", "retained request path was not available")
		return
	}
	if b.policy.hiddenLink != nil && b.ev.app != nil && matchPath(b.ev.path) == b.ev.app.hiddenLinkPath() && !b.previewAgentRequest() {
		b.trapHit = true
		b.trapReason = "hidden_link"
		b.addLayer(explainLayer{Layer: "deception", Outcome: "allow", Reason: "hidden_link"})
		b.addMatched(explainMatch{Field: "path"})
		return
	}
	if _, hit := b.policy.matchTrap(b.ev.method, b.ev.path); hit {
		b.trapHit = true
		b.trapReason = "trap_path"
		b.addLayer(explainLayer{Layer: "deception", Outcome: "allow", Reason: "trap_path"})
		b.addMatched(explainMatch{Field: "path"})
		return
	}
	b.applyRobotsTrapPolicy()
}

// previewAgentRequest reports whether the explained request's User-Agent
// names a link-preview or prefetch agent that the hidden-link visit path
// allow-lists.
func (b *decisionBuilder) previewAgentRequest() bool {
	req := b.ev.request
	if req == nil {
		req = b.ev.botRequest
	}
	return req != nil && isLinkPreviewUserAgent(req.UserAgent())
}

// applyRobotsTrapPolicy explains a robots.txt-derived trap match when the
// policy honors the application's robots.txt and the site's cached file is
// available. The matched Disallow pattern is named in the matched list.
func (b *decisionBuilder) applyRobotsTrapPolicy() {
	if b.policy.robots == nil || b.ev.app == nil || b.ev.route == nil {
		return
	}
	_, trap, hit := matchRobotsTraps(b.policy, b.ev.app.robotsRules(b.ev.route.site.ID), b.ev.method, b.ev.path)
	if !hit {
		return
	}
	b.trapHit = true
	b.trapReason = "robots_ignored"
	b.addLayer(explainLayer{Layer: "deception", Outcome: "allow", Reason: "robots_ignored"})
	mode := "prefix"
	if trap.Exact {
		mode = "exact"
	}
	b.addMatched(explainMatch{Field: "path", Key: trap.Pattern, Op: mode})
}

func (b *decisionBuilder) applyManaged(ctx context.Context) error {
	if b.skipManagedExplanation() {
		return nil
	}
	options := b.selected.ManagedOptions
	if options.Mode == "" || options.Mode == "off" {
		return nil
	}
	if b.ev.recorded || b.ev.request == nil {
		b.addLayer(explainLayer{Layer: "managed_signatures", Outcome: "unknown", Mode: options.Mode, Reason: "request_content_unknown"})
		b.addUnknown("managed_signatures", "retained evidence does not contain the full request")
		return nil
	}
	runtime, reason := b.managedRuntime(options)
	if reason != "" {
		b.managedUnavailable(options, reason)
		return nil
	}
	result, blocked, status, e := b.inspectManagedRequest(ctx, runtime, options)
	if e != nil {
		return e
	}
	b.recordManagedResult(options, result, blocked, status)
	return nil
}

func (b *decisionBuilder) skipManagedExplanation() bool {
	return b.selected == nil || b.selected.ManagedKey == "" || b.networkBypass || b.protectionBlocked || b.emergencyBlocked || b.customBlocked || b.trapHit
}

func (b *decisionBuilder) managedRuntime(options managedSignatureOptions) (*managedSignatureRuntime, string) {
	runtime, e := b.ev.app.acquireManagedEngine(b.selected.ManagedSet, b.selected.ManagedKey, options)
	if e != nil {
		return nil, "managed_signature_engine_error"
	}
	if runtime == nil {
		return nil, "managed_signature_engine_compiling"
	}
	return runtime, ""
}

func (b *decisionBuilder) managedUnavailable(options managedSignatureOptions, reason string) {
	if options.Mode == "block" {
		b.addLayer(explainLayer{Layer: "managed_signatures", Outcome: "block", Mode: options.Mode, Reason: reason})
		b.addBlock("managed_signatures", reason, http.StatusServiceUnavailable)
		b.managedBlocked = true
		return
	}
	b.addLayer(explainLayer{Layer: "managed_signatures", Outcome: "unknown", Mode: options.Mode, Reason: reason})
	b.addUnknown("managed_signatures", "managed signature engine was not ready")
}

func (b *decisionBuilder) inspectManagedRequest(ctx context.Context, runtime *managedSignatureRuntime, options managedSignatureOptions) (managedSignatureResult, bool, int, error) {
	site := b.ev.route.site.ID
	waivers := effectiveDeclarationWaivers(options, b.ev.snapshot.siteDeclarations[site], b.ev.path)
	baseCtx := withDeclarationWaivers(withEndpointProfile(ctx, b.ev.route.site.TrafficProfile), waivers)
	req := b.ev.request.WithContext(baseCtx)
	var result managedSignatureResult
	managedBlocked := false
	var state *managedResponseState
	if options.ResponseMode != "off" && b.ev.response != nil {
		state = &managedResponseState{runtime: runtime, options: options, result: &result, blocked: &managedBlocked, cancel: func() {}, site: b.ev.route.site, clientIP: b.ev.clientIP, reliable: true}
		req = req.WithContext(context.WithValue(baseCtx, managedResponseKey{}, state))
		defer state.Close()
	}
	harness := &App{managedSlots: make(chan struct{}, 8)}
	result, blocked, status := harness.inspectManaged(runtime, options, req, b.ev.clientIP, true)
	managedBlocked = managedBlocked || blocked
	if state != nil && !managedBlocked {
		if e := b.inspectSyntheticResponse(state); e != nil {
			managedBlocked, status = true, http.StatusBadGateway
		}
	}
	if state != nil {
		state.Close()
	}
	if options.ResponseMode != "off" && b.ev.response == nil {
		b.addUnknown("response_inspection", "upstream response is not available offline")
	}
	return result, managedBlocked, status, nil
}

func (b *decisionBuilder) inspectSyntheticResponse(state *managedResponseState) error {
	headers, status, e := syntheticResponseHead(b.ev.response)
	if e != nil {
		return e
	}
	upstream := &http.Response{StatusCode: status, Proto: "HTTP/1.1", Header: headers, Body: io.NopCloser(strings.NewReader(b.ev.response.Body)), ContentLength: int64(len(b.ev.response.Body)), Request: b.ev.request}
	defer upstream.Body.Close()
	if e := state.inspect(upstream); e != nil {
		return e
	}
	_, e = io.Copy(io.Discard, upstream.Body)
	return e
}

func syntheticResponseHead(response *simulationResponse) (http.Header, int, error) {
	if len(response.Body) > maxInspectionBytes || len(response.Headers) > 32 {
		return nil, 0, invalid("bound synthetic response body to 64 KiB and headers to 32")
	}
	status := response.Status
	if status == 0 {
		status = http.StatusOK
	}
	if status < 200 || status > 599 {
		return nil, 0, invalid("invalid synthetic response status")
	}
	headers := http.Header{}
	for k, v := range response.Headers {
		if len(k) > 128 || len(v) > 4096 {
			return nil, 0, invalid("response header too large")
		}
		headers.Set(k, v)
	}
	return headers, status, nil
}

func (b *decisionBuilder) recordManagedResult(options managedSignatureOptions, result managedSignatureResult, blocked bool, status int) {
	b.addManagedRules(result)
	threshold := options.Threshold
	layer := explainLayer{Layer: "managed_signatures", Outcome: "allow", Mode: options.Mode, Threshold: &threshold}
	if result.AnomalyScoreKnown {
		score := result.AnomalyScore
		layer.Score = &score
	}
	b.applyManagedOutcome(&layer, options, result, blocked, status)
	b.addLayer(layer)
}

func (b *decisionBuilder) addManagedRules(result managedSignatureResult) {
	names := managedRuleNames(b.selected.ManagedSet)
	for _, id := range result.RuleIDs {
		entry := explainRule{Layer: "managed_signatures", ID: int64(id), Name: names[id], Result: "matched"}
		for _, part := range result.Targets[id] {
			entry.Matched = append(entry.Matched, explainMatchFromPart(part))
		}
		b.addRule(entry)
	}
}

//nolint:revive // blocked is the live managed-inspection verdict
func (b *decisionBuilder) applyManagedOutcome(layer *explainLayer, options managedSignatureOptions, result managedSignatureResult, blocked bool, status int) {
	switch {
	case blocked:
		layer.Outcome = "block"
		layer.Reason = "managed_signature_rejected"
		if result.ResponseInspection != "" && result.ResponseInspection != "not_reached" {
			layer.Reason = "response_rejected"
		}
		if status == 0 {
			status = http.StatusForbidden
		}
		b.addBlock("managed_signatures", layer.Reason, status)
		b.managedBlocked = true
	case options.Mode == "observe" && len(result.RuleIDs) > 0:
		layer.Outcome, layer.Reason = "observe", "managed_signature_matches"
	case len(result.RuleIDs) > 0:
		layer.Reason = "below_threshold"
	default:
		layer.Reason = "no_signature_match"
	}
}

func managedRuleNames(set *signatureSet) map[int]string {
	names := map[int]string{}
	if set == nil {
		return names
	}
	entries, e := inventoryForSignatures(*set)
	if e != nil {
		return names
	}
	for _, entry := range entries {
		names[entry.ID] = entry.Name
	}
	return names
}

func (b *decisionBuilder) applyClientRisk() {
	policy := b.policy
	if !clientRiskActive(policy) {
		return
	}
	if b.clientRiskSkipped() {
		return
	}
	layer := explainLayer{Layer: "client_risk", Mode: policy.ClientRisk.Mode, Thresholds: clientRiskThresholdSlice(policy.ClientRisk)}
	if policy.ClientRisk.Mode == "enforce" {
		layer.Outcome, layer.Reason = "unknown", "risk_state_unknown"
		b.addUnknown("client_risk_state", "client risk score is live state in the rate-state backend")
	} else {
		layer.Outcome, layer.Reason = "observe", "observe_only"
		b.addUnknown("client_risk_score", "client risk score is live state in the rate-state backend")
	}
	b.addLayer(layer)
}

func clientRiskActive(policy *protectionPolicy) bool {
	return policy != nil && policy.ClientRisk != nil && policy.ClientRisk.Mode != "off"
}

func (b *decisionBuilder) clientRiskSkipped() bool {
	return b.protectionBlocked || b.emergencyBlocked || b.customBlocked || b.methodBlocked || b.managedBlocked || b.challenge != nil || len(b.blocks) > 0
}

func clientRiskThresholdSlice(settings *clientRiskSettings) []int {
	if settings.Thresholds == nil {
		return nil
	}
	values := settings.Thresholds.array()
	return values[:]
}

func (b *decisionBuilder) applyForwardUnknowns() {
	if b.forwardUnknownsSkipped() {
		return
	}
	if !connectionLimitsActive(b.policy) {
		return
	}
	b.addLayer(explainLayer{Layer: "connection_limits", Outcome: "unknown", Mode: b.policy.connectionMode, Reason: "connection_state_unknown"})
	b.addUnknown("connection_limits", "live connection counters are not available offline")
}

func (b *decisionBuilder) forwardUnknownsSkipped() bool {
	return b.policy == nil || len(b.blocks) > 0 || b.challenge != nil || b.deception != "" || b.trapHit
}

func connectionLimitsActive(policy *protectionPolicy) bool {
	limits := policy.connectionLimits
	return limits != nil && limits.Enabled && policy.connectionMode != "off" && policy.connectionMode != ""
}
