package app

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/netip"
)

// simulateWebsocketMessageExplanation evaluates one synthetic client-to-server
// WebSocket text message against the candidate policy's WebSocket control and
// message inspection. It runs the same cheap first check, managed-signature
// pass, custom-rule pass and scoped exceptions the live socket uses, and reports
// the resulting allow or block decision with the layers and matched rules.
func simulateWebsocketMessageExplanation(ctx context.Context, app *App, snapshot *snapshot, payload simulationPayload, route *route) (requestExplanation, error) {
	host := requestHost(payload.Host)
	if payload.Identity != nil && !boundedApplicationIdentity(*payload.Identity) {
		return requestExplanation{}, refused("invalid synthetic identity", refusalProblem{Code: codeInvalidValue, Field: "identity", Hint: "provide a non-empty subject and bounded username, email and group values"})
	}
	ip, err := netip.ParseAddr(payload.ClientIP)
	if err != nil {
		return requestExplanation{}, refused("invalid test client IP", refusalProblem{Code: codeInvalidValue, Field: "client_ip", Hint: "provide one IPv4 or IPv6 address"})
	}
	request, err := simulationPayloadRequest(ctx, payload, host)
	if err != nil {
		return requestExplanation{}, err
	}
	defer closeSimulationBody(request)
	// The payload states the connection scheme: HTTPS unless it names a plain
	// HTTP listener, so the same-origin rule compares the scheme the live
	// listener reports.
	if payload.Scheme != "http" {
		request.TLS = &tls.ConnectionState{ServerName: host}
	}
	facts := newRequestFacts(request)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{ip.String()}}
	ev := requestEvaluation{
		snapshot: snapshot, app: app, mode: stateSynthetic, route: route, host: host,
		method: payload.Method, path: request.URL.Path, pathKnown: true, clientIP: ip,
		identity: payload.Identity, request: request, botRequest: request, facts: facts.get,
		websocketMessage: payload.WebsocketMessage,
	}
	b := newDecisionBuilder(ev)
	b.policy, b.selected, b.rules = resolveDecisionPolicy(ev)
	b.emergencyRules = snapshot.emergencyRules[route.site.ID]
	if b.selected != nil {
		b.exp.Policy = &explainPolicy{ID: b.selected.ID, Revision: b.selected.Revision, Name: b.selected.Name}
	}
	var settings *compiledWebsocket
	if b.policy != nil {
		settings = b.policy.websocket
	}
	if b.applyWebsocketControl(settings, request, ip) {
		return b.finish(), nil
	}
	return b.finish(), nil
}

// applyWebsocketControl evaluates the handshake rules and then the message
// check. It reports whether a handshake-layer block was recorded.
func (b *decisionBuilder) applyWebsocketControl(settings *compiledWebsocket, request *http.Request, ip netip.Addr) bool {
	if settings == nil || settings.Mode == "" || settings.Mode == "off" {
		b.addLayer(explainLayer{Layer: "websocket", Outcome: "allow", Mode: "off", Reason: "websocket_control_off"})
		b.addLayer(explainLayer{Layer: "websocket_message", Outcome: "allow", Mode: "off", Reason: "not_checked"})
		return false
	}
	if b.applyWebsocketHandshake(settings, request, b.policy.forwardedProto(request)) {
		return true
	}
	b.applyWebsocketMessage(settings, request, ip, *b.ev.websocketMessage)
	return false
}

// applyWebsocketHandshake mirrors the handshake allow/origin decision for the
// candidate policy, comparing the origin against the connection scheme the
// synthetic request models. Live open-socket counts are replica state and are
// not reconstructed, so this layer reports only the allow/origin decision.
func (b *decisionBuilder) applyWebsocketHandshake(settings *compiledWebsocket, request *http.Request, scheme string) bool {
	if !settings.Allow {
		return b.websocketHandshakeOutcome(settings.Mode, "websocket_refused", "websocket_refused_would_block")
	}
	if !websocketOriginAllowed(request, settings.AllowedOrigins, scheme) {
		return b.websocketHandshakeOutcome(settings.Mode, "websocket_origin_denied", "websocket_origin_would_block")
	}
	b.addLayer(explainLayer{Layer: "websocket", Outcome: "allow", Mode: settings.Mode, Reason: "handshake_allowed"})
	return false
}

func (b *decisionBuilder) websocketHandshakeOutcome(mode, blockSignal, observeSignal string) bool {
	if mode == "block" {
		b.addLayer(explainLayer{Layer: "websocket", Outcome: "block", Mode: mode, Reason: blockSignal})
		b.addBlock("websocket", blockSignal, http.StatusForbidden)
		return true
	}
	b.addLayer(explainLayer{Layer: "websocket", Outcome: "observe", Mode: mode, Reason: observeSignal})
	return false
}

// applyWebsocketMessage runs the live message check order: wire-size bound,
// cheap first check, then one full signature and custom-rule check.
func (b *decisionBuilder) applyWebsocketMessage(settings *compiledWebsocket, request *http.Request, ip netip.Addr, message string) {
	if len(message) > settings.MaxMessageBytes {
		b.websocketMessageFailure(settings.Mode, "websocket_message_too_large", "websocket_message_size_would_close")
		return
	}
	payload := []byte(message)
	if !websocketMessageSuspicious(payload) {
		b.addLayer(explainLayer{Layer: "websocket_message", Outcome: "allow", Mode: settings.Mode, Reason: "clean_first_check"})
		return
	}
	inspector := b.websocketMessageInspector(request, ip)
	outcome := inspector.inspect(payload)
	b.recordWebsocketMessageOutcome(settings, inspector, payload, outcome)
}

// websocketMessageInspector prepares the live inspector against the candidate
// binding. An engine that cannot be prepared leaves runtime nil so the
// inspection reports unavailable, matching the live failure path.
func (b *decisionBuilder) websocketMessageInspector(request *http.Request, ip netip.Addr) *websocketInspector {
	inspector := &websocketInspector{app: b.ev.app, request: request, ip: ip, reliable: true, rules: b.rules}
	if b.selected == nil || b.selected.ManagedKey == "" || b.selected.ManagedOptions.Mode == "" || b.selected.ManagedOptions.Mode == "off" {
		return inspector
	}
	inspector.signatureConfigured = true
	inspector.options = b.selected.ManagedOptions
	runtime, _ := b.managedRuntime(b.selected.ManagedOptions)
	inspector.runtime = runtime
	return inspector
}

func (b *decisionBuilder) recordWebsocketMessageOutcome(settings *compiledWebsocket, inspector *websocketInspector, payload []byte, outcome websocketInspectOutcome) {
	b.addWebsocketSignatureLayer(inspector, outcome, settings.Mode)
	b.addWebsocketCustomRules(inspector, payload, outcome, settings.Mode)
	switch {
	case outcome.matched:
		b.websocketMessageFailure(settings.Mode, "websocket_message_blocked", "websocket_message_would_block")
	case outcome.unavailable:
		b.websocketMessageFailure(settings.Mode, "websocket_inspection_unavailable", "websocket_inspection_unavailable")
	case outcome.limited:
		b.websocketMessageFailure(settings.Mode, "websocket_inspection_limit", "websocket_inspection_limit")
	default:
		b.addLayer(explainLayer{Layer: "websocket_message", Outcome: "allow", Mode: settings.Mode, Reason: "message_checked"})
	}
}

func (b *decisionBuilder) websocketMessageFailure(mode, blockReason, observeReason string) {
	if mode == "block" {
		b.addLayer(explainLayer{Layer: "websocket_message", Outcome: "block", Mode: mode, Reason: blockReason})
		b.addBlock("websocket_message", blockReason, http.StatusForbidden)
		return
	}
	b.addLayer(explainLayer{Layer: "websocket_message", Outcome: "observe", Mode: mode, Reason: observeReason})
}

func (b *decisionBuilder) addWebsocketSignatureLayer(inspector *websocketInspector, outcome websocketInspectOutcome, mode string) {
	if !inspector.signatureConfigured {
		return
	}
	layer := explainLayer{Layer: "managed_signatures", Mode: inspector.options.Mode}
	switch {
	case outcome.unavailable:
		layer.Outcome, layer.Reason = "unknown", "managed_signature_engine_unavailable"
	case outcome.limited:
		layer.Outcome, layer.Reason = "unknown", "inspection_limit"
	case len(outcome.ruleIDs) > 0:
		layer.Outcome, layer.Reason = "observe", "managed_signature_matches"
		if mode == "block" {
			layer.Outcome = "block"
		}
		b.addWebsocketSignatureRules(outcome)
	default:
		layer.Outcome, layer.Reason = "allow", "no_signature_match"
	}
	b.addLayer(layer)
}

func (b *decisionBuilder) addWebsocketSignatureRules(outcome websocketInspectOutcome) {
	if b.selected == nil {
		return
	}
	names := managedRuleNames(b.selected.ManagedSet)
	for _, id := range outcome.ruleIDs {
		entry := explainRule{Layer: "managed_signatures", ID: int64(id), Name: names[id], Result: "matched"}
		for _, part := range outcome.targets[id] {
			entry.Matched = append(entry.Matched, explainMatchFromPart(part))
		}
		b.addRule(entry)
	}
}

// addWebsocketCustomRules records the custom-rule results the live message
// pass returns, with the matched parts read from the same message facts.
func (b *decisionBuilder) addWebsocketCustomRules(inspector *websocketInspector, payload []byte, outcome websocketInspectOutcome, mode string) {
	if len(b.rules) == 0 {
		return
	}
	byID := make(map[int64]compiledRule, len(b.rules))
	for _, rule := range b.rules {
		byID[rule.ID] = rule
	}
	facts := inspector.messageFacts(payload)
	for _, result := range outcome.custom {
		rule := byID[result.RuleID]
		entry := explainRule{Layer: "custom_rule", ID: result.RuleID, Name: rule.Spec.Name, Group: result.Group, Action: result.Action, Result: result.Result}
		if result.Result == "matched" {
			entry.Matched = matchedRuleParts(rule, facts.get)
		}
		b.addRule(entry)
	}
	outcomeName, reason := websocketCustomLayer(outcome.custom, mode)
	b.addLayer(explainLayer{Layer: "custom_rule", Outcome: outcomeName, Mode: b.ruleMode(), Reason: reason})
}

func websocketCustomLayer(results []RuleResult, mode string) (string, string) {
	outcomes := summarizeWebsocketRuleOutcomes(results)
	switch {
	case outcomes.unknown:
		return "unknown", "rule_facts_unknown"
	case outcomes.blocking && mode == "block":
		return "block", "matched_blocking_rule"
	case outcomes.blocking:
		return "observe", "matched_blocking_rule_recorded"
	case outcomes.matched:
		return "observe", "rule_matched_not_blocking"
	default:
		return "allow", "no_rule_matched"
	}
}

// websocketRuleOutcomes summarizes the custom-rule results of one message
// check: whether a rule matched, whether a matched rule's action blocks, and
// whether any rule's facts were unknown.
type websocketRuleOutcomes struct {
	blocking, matched, unknown bool
}

func summarizeWebsocketRuleOutcomes(results []RuleResult) websocketRuleOutcomes {
	outcomes := websocketRuleOutcomes{}
	for _, result := range results {
		if result.Result == "unknown" {
			outcomes.unknown = true
		}
		if result.Result != "matched" {
			continue
		}
		outcomes.matched = true
		if result.Action != "observe" {
			outcomes.blocking = true
		}
	}
	return outcomes
}
