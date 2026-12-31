package app

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// Per-socket message inspection (issue #900, stage 2 and 3). Every text
// message passes the cheap first check, which sends on every message it
// cannot positively read as plain text; each such message spends part of the
// socket, client and replica full-check processing-time budget on the
// policy's managed signatures and custom rules; the message content is never
// stored or logged.
// In Observe a match is recorded on the access row and signals without
// closing the socket; in Block a match, an unavailable or limited inspection
// and an exhausted allowance close the socket with a standard close code.
// Messages that were not fully checked are counted.
const (
	websocketMaxSessionDecoded      = 16
	websocketMaxSessionCustomResult = 64
	websocketMaxSessionTargets      = 16
)

type websocketInspector struct {
	app                 *App
	runtime             *managedSignatureRuntime
	options             managedSignatureOptions
	signatureConfigured bool
	rules               []compiledRule
	request             *http.Request
	ip                  netip.Addr
	reliable            bool
}

type websocketInspectOutcome struct {
	matched     bool
	limited     bool
	unavailable bool
	ruleIDs     []int
	decoded     []decodedField
	targets     map[int][]string
	custom      []RuleResult
}

// websocketPreparedMessage carries one text message's signature-engine
// arguments and whether building them hit an inspection bound.
type websocketPreparedMessage struct {
	candidates []decodeCandidate
	limited    bool
}

// newWebsocketInspector captures the policy inputs a socket's message
// inspection reads. The managed runtime is the one the handshake inspection
// already resolved; a configured signature policy whose engine is not ready is
// recorded as unavailable so no message is skipped silently.
func (f *requestFlow) newWebsocketInspector(r *http.Request) *websocketInspector {
	inspector := &websocketInspector{app: f.app, rules: f.activeRules, request: r.WithContext(context.WithoutCancel(r.Context())), ip: f.clientIP, reliable: f.reliableIdentity}
	if f.selected != nil && f.selected.ManagedKey != "" && f.selected.ManagedOptions.Mode != "off" {
		inspector.signatureConfigured = true
		inspector.runtime = f.managedRuntime
		inspector.options = f.selected.ManagedOptions
	}
	return inspector
}

// signatureOutcome is one message's managed-signature result.
type websocketSignatureOutcome struct {
	matched     bool
	limited     bool
	unavailable bool
	ruleIDs     []int
	decoded     []decodedField
	targets     map[int][]string
}

// inspectOneTextMessage runs the cheap first check and, for a suspicious
// message within the socket's budget, the full signature and custom-rule
// checks. Its counters and signals live on the session. It returns the Block
// close decision, or nil when the message may continue.
func (s *websocketSession) inspectTextMessage(payload []byte) *wsViolation {
	return s.inspectTextMessageAt(payload, time.Now())
}

func (s *websocketSession) inspectTextMessageAt(payload []byte, now time.Time) *wsViolation {
	if websocketMessagePlain(payload) {
		return nil
	}
	candidates, _, limited := websocketMessageCandidates(payload)
	prepared := websocketPreparedMessage{candidates: candidates, limited: limited}
	reservation, level := s.reserveFullCheck(now, websocketEstimateWork(len(payload), len(candidates)))
	if level != "" {
		s.noteUnchecked()
		s.signal(websocketBudgetSignal(level))
		return s.blockViolation(1008, websocketBudgetReason(level))
	}
	if s.inspector == nil {
		reservation.settle(0)
		s.noteUnchecked()
		s.signal("websocket_inspection_unavailable")
		return s.blockViolation(1011, "inspection unavailable")
	}
	started := time.Now()
	outcome := s.inspector.inspectPrepared(payload, prepared)
	reservation.settle(time.Since(started))
	if outcome.unavailable {
		s.noteUnchecked()
		s.signal("websocket_inspection_unavailable")
	}
	if outcome.limited {
		s.noteUnchecked()
		s.signal("websocket_inspection_limit")
	}
	if s.applyInspectionOutcome(outcome) {
		if s.settings.Mode == "block" {
			s.signal("websocket_message_blocked")
			return s.blockViolation(1008, "message blocked")
		}
		s.signal("websocket_message_would_block")
		return nil
	}
	return s.inspectionFailureViolation(outcome)
}

// blockViolation builds the Block-mode close decision for an inspection
// failure; Observe records the signal and lets the message continue.
func (s *websocketSession) blockViolation(code uint16, reason string) *wsViolation {
	if s.settings.Mode != "block" {
		return nil
	}
	return &wsViolation{code: code, reason: reason}
}

func (s *websocketSession) inspectionFailureViolation(outcome websocketInspectOutcome) *wsViolation {
	if outcome.unavailable {
		return s.blockViolation(1011, "inspection unavailable")
	}
	if outcome.limited {
		return s.blockViolation(1009, "inspection limit")
	}
	return nil
}

// inspect runs the signature and custom-rule passes for one suspicious text
// message. Both passes still run when the other is unavailable so matches are
// recorded as completely as the configuration allows.
func (in *websocketInspector) inspect(payload []byte) websocketInspectOutcome {
	candidates, _, limited := websocketMessageCandidates(payload)
	return in.inspectPrepared(payload, websocketPreparedMessage{candidates: candidates, limited: limited})
}

// inspectPrepared runs the signature and custom-rule passes over a message
// prepared by the caller, so a socket's budget can price the message before
// the check starts.
func (in *websocketInspector) inspectPrepared(payload []byte, prepared websocketPreparedMessage) websocketInspectOutcome {
	out := websocketInspectOutcome{ruleIDs: []int{}}
	if prepared.limited {
		out.limited = true
	}
	signature := in.checkSignatures(prepared.candidates)
	out.unavailable = out.unavailable || signature.unavailable
	out.limited = out.limited || signature.limited
	if signature.matched {
		out.matched = true
		out.ruleIDs = signature.ruleIDs
		out.decoded = signature.decoded
		out.targets = signature.targets
	}
	custom, customMatched := in.checkCustomRules(payload)
	out.custom = custom
	out.matched = out.matched || customMatched
	return out
}

// checkSignatures runs the message's engine arguments through the policy's
// signature detectors. It asks inspectCandidates for the threshold verdict
// regardless of the policy's configured mode; this stage records matches only.
func (in *websocketInspector) checkSignatures(candidates []decodeCandidate) websocketSignatureOutcome {
	out := websocketSignatureOutcome{ruleIDs: []int{}}
	if !in.signatureConfigured {
		return out
	}
	engine := in.signatureEngine()
	if engine == nil || len(candidates) == 0 {
		out.unavailable = engine == nil
		return out
	}
	if !in.acquireSlot() {
		out.limited = true
		return out
	}
	defer in.releaseSlot()
	result := managedSignatureResult{SetID: in.runtime.Set.ID, Version: in.runtime.Set.Version, Mode: in.options.Mode, Inspection: "complete", RuleIDs: []int{}}
	options := in.options
	options.Mode = "block"
	d := &managedInspection{app: in.app, runtime: in.runtime, options: options, request: in.request, ip: in.ip, reliable: in.reliable, result: &result, declinedParameters: map[string]bool{}}
	matched, _ := d.inspectCandidates(engine, candidates)
	return signatureOutcomeFromResult(websocketSignatureVerdict{matched: matched, result: result})
}

func (in *websocketInspector) signatureEngine() coraza.WAF {
	if in.runtime == nil {
		return nil
	}
	if in.runtime.DecodeWAF != nil {
		return in.runtime.DecodeWAF
	}
	return in.runtime.LiteralWAF
}

type websocketSignatureVerdict struct {
	matched bool
	result  managedSignatureResult
}

func signatureOutcomeFromResult(verdict websocketSignatureVerdict) websocketSignatureOutcome {
	out := websocketSignatureOutcome{ruleIDs: []int{}}
	result := verdict.result
	switch result.Inspection {
	case "complete", "":
	case "error":
		out.unavailable = true
		return out
	default:
		out.limited = true
		return out
	}
	if !verdict.matched {
		return out
	}
	out.matched = true
	out.ruleIDs = result.RuleIDs
	out.decoded = result.Decoded
	out.targets = websocketTargetsFromDecoded(result.Decoded)
	return out
}

func (in *websocketInspector) acquireSlot() bool {
	if in.app.managedSlots == nil {
		return false
	}
	select {
	case in.app.managedSlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (in *websocketInspector) releaseSlot() {
	<-in.app.managedSlots
}

// websocketTargetsFromDecoded maps each matched rule id to the message fields
// that matched, mirroring the request path's target evidence.
func websocketTargetsFromDecoded(fields []decodedField) map[int][]string {
	targets := map[int][]string{}
	seen := map[int]map[string]bool{}
	for _, field := range fields {
		for _, id := range field.RuleIDs {
			if len(targets[id]) >= websocketMaxSessionTargets {
				continue
			}
			if seen[id] == nil {
				seen[id] = map[string]bool{}
			}
			if seen[id][field.Field] {
				continue
			}
			seen[id][field.Field] = true
			targets[id] = append(targets[id], field.Field)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	return targets
}

// checkCustomRules evaluates the application's active custom rules against the
// handshake request's facts plus the message text and, for JSON messages, the
// JSON body selectors. A blocking match reports true; every non-missing result
// is returned for the access row.
func (in *websocketInspector) checkCustomRules(payload []byte) ([]RuleResult, bool) {
	if len(in.rules) == 0 {
		return nil, false
	}
	facts := in.messageFacts(payload)
	results, _ := evaluateRulesWith(in.rules, facts.get, time.Now())
	matched := false
	filtered := results[:0]
	for _, result := range results {
		if result.Result == "not_matched" {
			continue
		}
		filtered = append(filtered, result)
		if result.Result == "matched" && result.Action != "observe" {
			matched = true
		}
	}
	return filtered, matched
}

// messageFacts builds the request-shaped fact source for one message: the
// handshake's method, path, host and headers, plus the message as a JSON body
// when it is JSON so json_body selectors read it through the given bounds.
func (in *websocketInspector) messageFacts(payload []byte) *requestFacts {
	request := in.messageRequest(payload)
	facts := newRequestFacts(request)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{in.ip.String()}}
	facts.facts[factKey("websocket_message", "")] = Fact{State: "present", Values: []string{string(payload)}}
	return facts
}

// messageRequest builds the request-shaped fact source for one message: the
// handshake's method, path, host and headers, plus the message as a JSON body
// when it is JSON so json_body selectors read it through the given bounds.
func (in *websocketInspector) messageRequest(payload []byte) *http.Request {
	copied := *in.request
	urlCopy := url.URL{Path: in.request.URL.Path, RawQuery: in.request.URL.RawQuery}
	copied.URL = &urlCopy
	copied.Header = in.request.Header.Clone()
	copied.Body = nil
	copied.ContentLength = 0
	if websocketLooksJSON(payload) {
		copied.Header.Set("Content-Type", "application/json")
		copied.Body = io.NopCloser(bytes.NewReader(payload))
		copied.ContentLength = int64(len(payload))
	}
	return &copied
}

func (s *websocketSession) noteUnchecked() {
	s.mu.Lock()
	s.unchecked++
	s.mu.Unlock()
}

func (s *websocketSession) noteBinary() {
	s.mu.Lock()
	s.binary++
	s.mu.Unlock()
}

// applyInspectionOutcome folds one message's matches into the session's
// accumulated message evidence and reports whether the message matched a rule.
func (s *websocketSession) applyInspectionOutcome(outcome websocketInspectOutcome) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mergeMessageRuleIDs(outcome)
	s.mergeMessageDecoded(outcome)
	s.mergeMessageTargets(outcome)
	for _, result := range outcome.custom {
		if len(s.customResults) < websocketMaxSessionCustomResult {
			s.customResults = append(s.customResults, result)
		}
	}
	if !outcome.matched {
		return false
	}
	s.matchedMessages++
	return true
}

func (s *websocketSession) mergeMessageRuleIDs(outcome websocketInspectOutcome) {
	if s.ruleIDs == nil {
		s.ruleIDs = map[int]bool{}
	}
	for _, id := range outcome.ruleIDs {
		s.ruleIDs[id] = true
	}
}

func (s *websocketSession) mergeMessageDecoded(outcome websocketInspectOutcome) {
	for _, field := range outcome.decoded {
		if len(s.decoded) < websocketMaxSessionDecoded {
			s.decoded = append(s.decoded, field)
		}
	}
}

func (s *websocketSession) mergeMessageTargets(outcome websocketInspectOutcome) {
	if len(outcome.targets) > 0 && s.targets == nil {
		s.targets = map[int][]string{}
	}
	for id, names := range outcome.targets {
		s.targets[id] = appendWebsocketTargets(s.targets[id], names)
	}
}

func appendWebsocketTargets(existing, names []string) []string {
	for _, name := range names {
		if len(existing) >= websocketMaxSessionTargets || websocketContainsString(existing, name) {
			continue
		}
		existing = append(existing, name)
	}
	return existing
}

func websocketContainsString(values []string, value string) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}

// takeMatchState returns the accumulated message matches and clears them.
func (s *websocketSession) takeMatchState() websocketMatchState {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := websocketMatchState{ruleIDs: s.ruleIDs, decoded: s.decoded, targets: s.targets, custom: s.customResults}
	s.ruleIDs, s.decoded, s.targets, s.customResults = nil, nil, nil, nil
	return state
}

type websocketMatchState struct {
	ruleIDs map[int]bool
	decoded []decodedField
	targets map[int][]string
	custom  []RuleResult
}

// mergeWebsocketMatches folds a socket's message matches into the request's
// access row: signature rule ids and decoded fields into the managed result,
// custom rule results into the request's rule results, and signals into the
// flow's signals.
func (f *requestFlow) mergeWebsocketMatches(state websocketMatchState) {
	if len(state.custom) > 0 {
		f.results = append(f.results, state.custom...)
	}
	if len(state.ruleIDs) == 0 && len(state.decoded) == 0 {
		return
	}
	f.mergeWebsocketRuleIDs(state.ruleIDs)
	f.mergeWebsocketDecoded(state.decoded)
	f.mergeWebsocketTargets(state.targets)
}

func (f *requestFlow) mergeWebsocketRuleIDs(stateIDs map[int]bool) {
	ids := map[int]bool{}
	for _, id := range f.managedResult.RuleIDs {
		ids[id] = true
	}
	for id := range stateIDs {
		ids[id] = true
	}
	merged := make([]int, 0, len(ids))
	for id := range ids {
		merged = append(merged, id)
	}
	sort.Ints(merged)
	f.managedResult.Matches = len(merged)
	if len(merged) > 128 {
		merged = merged[:128]
	}
	f.managedResult.RuleIDs = merged
}

func (f *requestFlow) mergeWebsocketDecoded(fields []decodedField) {
	for _, field := range fields {
		if len(f.managedResult.Decoded) >= websocketMaxSessionDecoded {
			break
		}
		f.managedResult.Decoded = append(f.managedResult.Decoded, field)
	}
}

func (f *requestFlow) mergeWebsocketTargets(targets map[int][]string) {
	if len(targets) == 0 {
		return
	}
	if f.managedResult.Targets == nil {
		f.managedResult.Targets = map[int][]string{}
	}
	for id, names := range targets {
		f.managedResult.Targets[id] = appendWebsocketTargets(f.managedResult.Targets[id], names)
	}
	f.managedResult.TargetsUntrusted = true
}
