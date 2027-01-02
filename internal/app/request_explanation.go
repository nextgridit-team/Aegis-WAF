package app

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
)

// Request decision explanations answer one question without changing or
// logging anything: would this request be blocked now, and by which layer?
// The same per-layer helpers live traffic uses decide the answer; dynamic
// live state that cannot be known offline (rate counters, client risk scores,
// connection counts, clearances and upstream responses) is named unknown.

type explainRequestInput struct {
	ID      int64               `json:"id,omitempty"`
	Request *explainRequestSpec `json:"request,omitempty"`
}

type explainRequestSpec struct {
	SiteID   int64                `json:"site_id,omitempty"`
	Host     string               `json:"host,omitempty"`
	Method   string               `json:"method,omitempty"`
	Path     string               `json:"path,omitempty"`
	ClientIP string               `json:"client_ip,omitempty"`
	Headers  map[string]string    `json:"headers,omitempty"`
	Body     string               `json:"body,omitempty"`
	Identity *applicationIdentity `json:"identity,omitempty"`
}

type explainMatch struct {
	Field string `json:"field"`
	Key   string `json:"key,omitempty"`
	Op    string `json:"op,omitempty"`
}

type explainRule struct {
	Layer   string         `json:"layer"`
	ID      int64          `json:"id"`
	Name    string         `json:"name,omitempty"`
	Group   string         `json:"group,omitempty"`
	Action  string         `json:"action,omitempty"`
	Result  string         `json:"result"`
	Matched []explainMatch `json:"matched,omitempty"`
}

type explainLayer struct {
	Layer      string `json:"layer"`
	Outcome    string `json:"outcome"`
	Mode       string `json:"mode,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Score      *int   `json:"score,omitempty"`
	Threshold  *int   `json:"threshold,omitempty"`
	Thresholds []int  `json:"thresholds,omitempty"`
}

type explainUnknown struct {
	Part   string `json:"part"`
	Reason string `json:"reason,omitempty"`
}

type explainApplication struct {
	ID   int64  `json:"id"`
	Name string `json:"name,omitempty"`
	Host string `json:"host,omitempty"`
}

type explainPolicy struct {
	ID       int64  `json:"id"`
	Revision int64  `json:"revision,omitempty"`
	Name     string `json:"name,omitempty"`
}

type requestExplanation struct {
	Decision          string              `json:"decision"`
	Layer             string              `json:"layer,omitempty"`
	Status            int                 `json:"status,omitempty"`
	Application       *explainApplication `json:"application,omitempty"`
	Policy            *explainPolicy      `json:"policy,omitempty"`
	RecordedRequestID int64               `json:"recorded_request_id,omitempty"`
	RuleIDs           []int64             `json:"rule_ids"`
	Rules             []explainRule       `json:"rules"`
	Score             *int                `json:"score,omitempty"`
	Threshold         *int                `json:"threshold,omitempty"`
	Matched           []explainMatch      `json:"matched"`
	Layers            []explainLayer      `json:"layers"`
	Unknowns          []explainUnknown    `json:"unknowns"`
	Reasons           []string            `json:"reasons,omitempty"`
	// Remedy names the one change that lets a refused client in, when the
	// explanation knows one (a private address refused by a country rule).
	Remedy *explainRemedy `json:"remedy,omitempty"`
	// SuggestedException is the narrowest scoped exclusion that would stop the
	// managed-signature matches of this request: the block it produced, or the
	// matches it only recorded while the policy was watching (Observe) (#873,
	// item 6; #1443). It is in the exact scoped_exclusion input shape.
	SuggestedException *suggestedException `json:"suggested_exception,omitempty"`
}

// evaluationStateMode selects whether live dynamic state is evaluated from an
// isolated synthetic harness (simulation test payloads) or named unknown
// (the read-only explanation call and recorded requests).
type evaluationStateMode int

const (
	stateUnknown evaluationStateMode = iota
	stateSynthetic
)

type requestEvaluation struct {
	snapshot  *snapshot
	app       *App
	mode      evaluationStateMode
	route     *route
	host      string
	method    string
	path      string
	pathKnown bool
	clientIP  netip.Addr
	// identityUnreliable marks a recorded decision that ran on an unreliable
	// client identity (a missing, malformed or oversized forwarding chain).
	identityUnreliable bool
	identity           *applicationIdentity
	request            *http.Request
	// botRequest carries the request view the bot heuristics can read: the
	// full synthetic request, or a synthetic request rebuilt from retained
	// evidence when its required headers were captured.
	botRequest *http.Request
	facts      func(field, key string) Fact
	recorded   bool
	recordedID int64
	response   *simulationResponse
	// websocketMessage carries one synthetic client-to-server WebSocket text
	// message when the simulation test payload is a WebSocket message test.
	websocketMessage *string
}

type blockCandidate struct {
	layer  string
	reason string
	status int
}

type decisionBuilder struct {
	ev             requestEvaluation
	exp            requestExplanation
	unknownSeen    map[string]bool
	matchedSeen    map[string]bool
	blocks         map[string]blockCandidate
	policy         *protectionPolicy
	selected       *compiledPolicyBinding
	rules          []compiledRule
	emergencyRules []compiledEmergencyRule

	networkBypass     bool
	protectionBlocked bool
	customBlocked     bool
	emergencyBlocked  bool
	methodBlocked     bool
	managedBlocked    bool
	botRequired       bool
	challenge         *explainLayer
	deception         string
	trapHit           bool
	trapReason        string
}

func newDecisionBuilder(ev requestEvaluation) *decisionBuilder {
	b := &decisionBuilder{
		ev:          ev,
		unknownSeen: map[string]bool{},
		matchedSeen: map[string]bool{},
		blocks:      map[string]blockCandidate{},
		exp: requestExplanation{
			RuleIDs:  []int64{},
			Rules:    []explainRule{},
			Matched:  []explainMatch{},
			Layers:   []explainLayer{},
			Unknowns: []explainUnknown{},
		},
	}
	if ev.route != nil {
		b.exp.Application = &explainApplication{ID: ev.route.site.ID, Name: ev.route.site.Name, Host: ev.host}
	}
	if ev.recorded {
		b.exp.RecordedRequestID = ev.recordedID
	}
	return b
}

func (b *decisionBuilder) addLayer(layer explainLayer) {
	b.exp.Layers = append(b.exp.Layers, layer)
}

func (b *decisionBuilder) addBlock(layer, reason string, status int) {
	if existing, ok := b.blocks[layer]; ok {
		if existing.reason == "" {
			b.blocks[layer] = blockCandidate{layer: layer, reason: reason, status: status}
		}
		return
	}
	b.blocks[layer] = blockCandidate{layer: layer, reason: reason, status: status}
}

func (b *decisionBuilder) addUnknown(part, reason string) {
	if part == "" || b.unknownSeen[part] {
		return
	}
	b.unknownSeen[part] = true
	b.exp.Unknowns = append(b.exp.Unknowns, explainUnknown{Part: part, Reason: reason})
}

func (b *decisionBuilder) addMatched(matches ...explainMatch) {
	for _, match := range matches {
		key := match.Field + "\x00" + match.Key + "\x00" + match.Op
		if match.Field == "" || b.matchedSeen[key] {
			continue
		}
		b.matchedSeen[key] = true
		b.exp.Matched = append(b.exp.Matched, match)
	}
}

func (b *decisionBuilder) addRule(rule explainRule) {
	b.exp.Rules = append(b.exp.Rules, rule)
	if rule.Result == "matched" {
		b.exp.RuleIDs = append(b.exp.RuleIDs, rule.ID)
		b.addMatched(rule.Matched...)
	}
}

func (b *decisionBuilder) addReason(reason string) {
	if reason == "" {
		return
	}
	for _, existing := range b.exp.Reasons {
		if existing == reason {
			return
		}
	}
	b.exp.Reasons = append(b.exp.Reasons, reason)
}

// blockPrecedence is the live request path's enforcement precedence
// (rejectEnforced): network, managed signatures and gateway protection (rate,
// bot, client risk) answer before a plain custom-rule block and the method
// allowlist; the application sign-in gate answers before all of them, and the
// temporary block overlay right after it.
var blockPrecedence = []string{"application_access", "temporary_block", "attacker_group_action", "network_access", "managed_signatures", "rate_limit", "bot", "client_risk", "emergency_rule", "custom_rule", "method", "api_contract", "websocket", "websocket_message"}

func (b *decisionBuilder) finish() requestExplanation {
	switch {
	case len(b.blocks) > 0:
		for _, layer := range blockPrecedence {
			candidate, ok := b.blocks[layer]
			if !ok {
				continue
			}
			b.exp.Decision = "block"
			b.exp.Layer = candidate.layer
			b.exp.Status = candidate.status
			b.addReason(candidate.reason)
			break
		}
	case b.deception != "":
		b.exp.Decision = "allow"
		b.exp.Layer = "custom_rule"
		b.addReason("deception_" + b.deception)
	case b.challenge != nil:
		b.exp.Decision = "challenge"
		b.exp.Layer = "bot"
		b.addReason(b.challenge.Reason)
	case b.trapHit:
		b.exp.Decision = "allow"
		b.exp.Layer = "deception"
		b.addReason(b.trapReason)
	case b.networkBypass:
		b.exp.Decision = "allow"
		b.exp.Layer = "network_access"
		b.addReason("bypass_waf")
	default:
		b.exp.Decision = "allow"
	}
	b.copyScore()
	b.exp.SuggestedException = b.suggestException()
	return b.exp
}

// copyScore carries the deciding layer's score and threshold to the top level
// (and the managed or bot layer's when the decision was an allow), so a
// caller reading only the headline still sees them.
func (b *decisionBuilder) copyScore() {
	chosen := b.decisionScoreLayer()
	if chosen == nil {
		chosen = b.lastScoreLayer()
	}
	if chosen == nil {
		return
	}
	b.exp.Score = chosen.Score
	b.exp.Threshold = chosen.Threshold
}

func layerHasScore(layer *explainLayer) bool {
	return layer.Score != nil || layer.Threshold != nil || len(layer.Thresholds) > 0
}

func (b *decisionBuilder) decisionScoreLayer() *explainLayer {
	for i := range b.exp.Layers {
		layer := &b.exp.Layers[i]
		if layer.Layer == b.exp.Layer && layerHasScore(layer) {
			return layer
		}
	}
	return nil
}

func (b *decisionBuilder) lastScoreLayer() *explainLayer {
	for i := len(b.exp.Layers) - 1; i >= 0; i-- {
		if layerHasScore(&b.exp.Layers[i]) {
			return &b.exp.Layers[i]
		}
	}
	return nil
}

func evaluateRequestDecision(ctx context.Context, ev requestEvaluation) (requestExplanation, error) {
	b := newDecisionBuilder(ev)
	if ev.route == nil {
		b.exp.Decision = "unroutable"
		b.exp.Status = http.StatusMisdirectedRequest
		b.addReason("unknown_hostname")
		return b.finish(), nil
	}
	b.policy, b.selected, b.rules = resolveDecisionPolicy(ev)
	b.emergencyRules = ev.snapshot.emergencyRules[ev.route.site.ID]
	if b.selected != nil {
		b.exp.Policy = &explainPolicy{ID: b.selected.ID, Revision: b.selected.Revision, Name: b.selected.Name}
	}
	if b.applyApplicationAccess() {
		return b.finish(), nil
	}
	if b.applyTemporaryBlock() {
		return b.finish(), nil
	}
	if b.applyAttackerGroupBlock() {
		return b.finish(), nil
	}
	if b.applyNetwork() {
		return b.finish(), nil
	}
	b.applyRateAndLegacyBot()
	b.applyBotChallenge()
	b.applyEmergencyRules()
	b.applyCustomRules()
	b.applyMethodPolicy()
	b.applyTrapPolicy()
	b.applyAPIContract()
	if err := b.applyManaged(ctx); err != nil {
		return requestExplanation{}, err
	}
	b.applyClientRisk()
	b.applyForwardUnknowns()
	return b.finish(), nil
}

func resolveDecisionPolicy(ev requestEvaluation) (*protectionPolicy, *compiledPolicyBinding, []compiledRule) {
	site := ev.route.site.ID
	policy := ev.snapshot.protection[site]
	rules := ev.snapshot.rules[site]
	selected := selectPolicy(ev.snapshot.policyBindings[site], ev.clientIP, !ev.identityUnreliable)
	if selected != nil {
		policy = selected.Protection
		rules = selected.Rules
	}
	return policy, selected, rules
}

// explainMatchFromPart turns one Coraza matched location (for example
// ARGS:q or REQUEST_HEADERS:user-agent) into a field and key pair. Values are
// never part of the location.
func explainMatchFromPart(part string) explainMatch {
	field, key, found := strings.Cut(part, ":")
	if !found {
		return explainMatch{Field: part}
	}
	return explainMatch{Field: field, Key: key}
}
