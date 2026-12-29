package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func websocketSimulationBinding(t *testing.T, settings *compiledWebsocket, rules []compiledRule) (*snapshot, *App) {
	t.Helper()
	policy, err := compileProtection(defaultProtection())
	if err != nil {
		t.Fatal(err)
	}
	policy.websocket = settings
	rt := &route{site: Site{ID: 1, Name: "WS"}}
	binding := compiledPolicyBinding{ID: 1, Name: "WS", Priority: 10000, Protection: policy, Rules: rules}
	snap := &snapshot{
		routes:         map[string]*route{"ws.test": rt},
		policyBindings: map[int64][]compiledPolicyBinding{1: {binding}},
		protection:     map[int64]*protectionPolicy{1: policy},
		rules:          map[int64][]compiledRule{1: rules},
	}
	app := &App{managedSlots: make(chan struct{}, 64)}
	return snap, app
}

func websocketMessageTestRule(t *testing.T, value string, action string) compiledRule {
	t.Helper()
	rule, err := compileRule(probeRule("websocket_message", "", "contains", value))
	if err != nil {
		t.Fatal(err)
	}
	rule.ID = 7101
	rule.Spec.Action = action
	rule.Expires = time.Now().Add(time.Hour)
	return rule
}

func simulateWebsocketMessage(t *testing.T, snap *snapshot, app *App, message string) requestExplanation {
	t.Helper()
	return simulateWebsocketPayload(t, snap, app, simulationPayload{WebsocketMessage: &message})
}

func simulateWebsocketPayload(t *testing.T, snap *snapshot, app *App, payload simulationPayload) requestExplanation {
	t.Helper()
	if payload.Host == "" {
		payload.Host = "ws.test"
	}
	if payload.Path == "" {
		payload.Path = "/socket"
	}
	explanation, err := simulatePayloadExplanation(context.Background(), app, snap, payload)
	if err != nil {
		t.Fatalf("simulate websocket message: %v", err)
	}
	return explanation
}

func TestSimulationWebsocketMessageCustomRuleModes(t *testing.T) {
	rule := websocketMessageTestRule(t, "wstoken", "block")
	blockSettings := &compiledWebsocket{Mode: "block", Allow: true, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	snap, app := websocketSimulationBinding(t, blockSettings, []compiledRule{rule})
	explanation := simulateWebsocketMessage(t, snap, app, "hello wstoken <x>")
	if explanation.Decision != "block" || explanation.Layer != "websocket_message" || !hasExplanationRule(explanation, 7101, rule.Spec.Name) {
		t.Fatalf("block-mode websocket simulation = %+v", explanation)
	}
	observeSettings := *blockSettings
	observeSettings.Mode = "observe"
	snap, app = websocketSimulationBinding(t, &observeSettings, []compiledRule{rule})
	explanation = simulateWebsocketMessage(t, snap, app, "hello wstoken <x>")
	if explanation.Decision != "allow" || !hasExplanationRule(explanation, 7101, rule.Spec.Name) || !hasExplanationLayer(explanation, "websocket_message", "observe") {
		t.Fatalf("observe-mode websocket simulation = %+v", explanation)
	}
	// The cheap first check matches the live socket: a clean message skips the
	// full engine even when a custom rule would match its text.
	cleanRule := websocketMessageTestRule(t, "hello", "block")
	snap, app = websocketSimulationBinding(t, blockSettings, []compiledRule{cleanRule})
	explanation = simulateWebsocketMessage(t, snap, app, "hello everyone")
	if explanation.Decision != "allow" || hasExplanationRule(explanation, 7101, cleanRule.Spec.Name) {
		t.Fatalf("clean message went to the full engine: %+v", explanation)
	}
	// A policy with WebSocket control off does not inspect messages.
	snap, app = websocketSimulationBinding(t, nil, []compiledRule{rule})
	explanation = simulateWebsocketMessage(t, snap, app, "hello wstoken <x>")
	if explanation.Decision != "allow" || !hasExplanationLayer(explanation, "websocket_message", "allow") {
		t.Fatalf("off-mode websocket simulation = %+v", explanation)
	}
}

func TestSimulationWebsocketMessageSizeAndHandshake(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, MaxMessageBytes: 1024, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	snap, app := websocketSimulationBinding(t, settings, nil)
	large := strings.Repeat("a", 1025)
	explanation := simulateWebsocketMessage(t, snap, app, large)
	if explanation.Decision != "block" || explanation.Layer != "websocket_message" {
		t.Fatalf("oversize message simulation = %+v", explanation)
	}
	refusing := *settings
	refusing.Allow = false
	snap, app = websocketSimulationBinding(t, &refusing, nil)
	explanation = simulateWebsocketMessage(t, snap, app, "ordinary chatter")
	if explanation.Decision != "block" || explanation.Layer != "websocket" {
		t.Fatalf("refused handshake simulation = %+v", explanation)
	}
	observe := refusing
	observe.Mode = "observe"
	snap, app = websocketSimulationBinding(t, &observe, nil)
	explanation = simulateWebsocketMessage(t, snap, app, "ordinary chatter")
	if explanation.Decision != "allow" || !hasExplanationLayer(explanation, "websocket", "observe") {
		t.Fatalf("observe-mode refused handshake simulation = %+v", explanation)
	}
}

func websocketSimulationManagedFixture(t *testing.T, settings *compiledWebsocket) (*snapshot, *App) {
	t.Helper()
	fixture := websocketInspectFixtureFor(t)
	snap, app := websocketSimulationBinding(t, settings, nil)
	binding := &snap.policyBindings[1][0]
	binding.ManagedKey = managedEngineKey(fixture.options)
	binding.ManagedSet = &signatureSet{ID: fixture.options.SetID}
	binding.ManagedOptions = fixture.options
	engines := newEngineCache(defaultManagedEngineMemory)
	engines.ownsRuntimes = false
	engines.install(binding.ManagedKey, fixture.runtime, 1)
	app.engines = engines
	return snap, app
}

func TestSimulationWebsocketMessageManagedSignaturesAndExceptions(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	snap, app := websocketSimulationManagedFixture(t, settings)
	explanation := simulateWebsocketMessage(t, snap, app, "hello <wstoken> world")
	if explanation.Decision != "block" || !hasExplanationRule(explanation, 942999, "") || !hasExplanationLayer(explanation, "managed_signatures", "block") {
		t.Fatalf("managed signature websocket simulation = %+v", explanation)
	}
	observe := *settings
	observe.Mode = "observe"
	snap, app = websocketSimulationManagedFixture(t, &observe)
	explanation = simulateWebsocketMessage(t, snap, app, "hello <wstoken> world")
	if explanation.Decision != "allow" || !hasExplanationLayer(explanation, "managed_signatures", "observe") {
		t.Fatalf("observe managed signature websocket simulation = %+v", explanation)
	}
	// Path-scoped and JSON-field-scoped exceptions apply exactly as on the live
	// socket path.
	binding := &snap.policyBindings[1][0]
	pathOptions := binding.ManagedOptions
	pathOptions.ScopedExclusions = []signatureException{{RuleIDs: []int{942999}, PathPrefix: "/socket"}}
	binding.ManagedOptions = pathOptions
	explanation = simulateWebsocketMessage(t, snap, app, "hello <wstoken> world")
	if explanation.Decision != "allow" {
		t.Fatalf("path exception did not apply in simulation: %+v", explanation)
	}
	snap, app = websocketSimulationManagedFixture(t, settings)
	binding = &snap.policyBindings[1][0]
	fieldOptions := binding.ManagedOptions
	fieldOptions.ScopedExclusions = []signatureException{{RuleIDs: []int{942999}, PathPrefix: "/socket", Parameters: []string{"json.allowed"}}}
	binding.ManagedOptions = fieldOptions
	explanation = simulateWebsocketMessage(t, snap, app, `{"allowed":"<wstoken>"}`)
	if explanation.Decision != "allow" {
		t.Fatalf("JSON field exception did not apply in simulation: %+v", explanation)
	}
	explanation = simulateWebsocketMessage(t, snap, app, `{"other":"<wstoken>"}`)
	if explanation.Decision != "block" {
		t.Fatalf("JSON field exception widened in simulation: %+v", explanation)
	}
}

func TestSimulationWebsocketMessageOriginScheme(t *testing.T) {
	settings := &compiledWebsocket{Mode: "block", Allow: true, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	message := "ordinary chatter"
	cases := []struct {
		name    string
		scheme  string
		origin  string
		blocked bool
	}{
		{name: "https listener accepts own https origin", origin: "https://ws.test"},
		{name: "https listener refuses own http origin", origin: "http://ws.test", blocked: true},
		{name: "http listener accepts own http origin", scheme: "http", origin: "http://ws.test"},
		{name: "http listener refuses own https origin", scheme: "http", origin: "https://ws.test", blocked: true},
		{name: "cross-origin refused", origin: "https://other.test", blocked: true},
	}
	for _, test := range cases {
		snap, app := websocketSimulationBinding(t, settings, nil)
		explanation := simulateWebsocketPayload(t, snap, app, simulationPayload{
			Headers:          map[string]string{"Origin": test.origin},
			WebsocketMessage: &message,
			Scheme:           test.scheme,
		})
		if test.blocked {
			if explanation.Decision != "block" || explanation.Layer != "websocket" {
				t.Fatalf("%s: decision = %+v", test.name, explanation)
			}
			continue
		}
		if explanation.Decision != "allow" || !hasExplanationLayer(explanation, "websocket", "allow") {
			t.Fatalf("%s: decision = %+v", test.name, explanation)
		}
	}
	// An explicit allowed_origins list compares exactly, independent of the
	// listener scheme.
	listed := *settings
	listed.AllowedOrigins = []string{"http://other.example"}
	snap, app := websocketSimulationBinding(t, &listed, nil)
	explanation := simulateWebsocketPayload(t, snap, app, simulationPayload{
		Headers:          map[string]string{"Origin": "http://other.example"},
		WebsocketMessage: &message,
	})
	if explanation.Decision != "allow" {
		t.Fatalf("explicit allowed origin = %+v", explanation)
	}
}

func TestSimulationWebsocketMessageObserveReasons(t *testing.T) {
	observe := &compiledWebsocket{Mode: "observe", Allow: true, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	blockingRule := websocketMessageTestRule(t, "wstoken", "block")
	snap, app := websocketSimulationBinding(t, observe, []compiledRule{blockingRule})
	explanation := simulateWebsocketMessage(t, snap, app, "hello wstoken <x>")
	if explanation.Decision != "allow" || !layerHasOutcomeReason(explanation, "custom_rule", "observe", "matched_blocking_rule_recorded") {
		t.Fatalf("blocking rule in observe mode = %+v", explanation)
	}
	observeRule := websocketMessageTestRule(t, "wstoken", "observe")
	observeRule.ID = 7102
	snap, app = websocketSimulationBinding(t, observe, []compiledRule{observeRule})
	explanation = simulateWebsocketMessage(t, snap, app, "hello wstoken <x>")
	if explanation.Decision != "allow" || !layerHasOutcomeReason(explanation, "custom_rule", "observe", "rule_matched_not_blocking") {
		t.Fatalf("observe rule in observe mode = %+v", explanation)
	}
}

func layerHasOutcomeReason(explanation requestExplanation, layer, outcome, reason string) bool {
	for _, entry := range explanation.Layers {
		if entry.Layer == layer && entry.Outcome == outcome && entry.Reason == reason {
			return true
		}
	}
	return false
}

func TestSimulationWebsocketMessageValidationAndSchema(t *testing.T) {
	props := schemaProps(t, simulationTestPayloadSchema())
	message, ok := props["websocket_message"].(map[string]any)
	if !ok || message["type"] != "string" || message["maxLength"] != maxInspectionBytes {
		t.Fatalf("test payload schema lacks bounded websocket_message: %v", props["websocket_message"])
	}
	scheme, ok := props["scheme"].(map[string]any)
	if !ok || scheme["type"] != "string" || fmt.Sprint(scheme["enum"]) != "[http https]" {
		t.Fatalf("test payload schema lacks scheme enum: %v", props["scheme"])
	}
	input, err := decodeSimulationInput(json.RawMessage(`{"method":"PUT","path":"/api/policies/1","input":{},"test_payloads":[{"host":"ws.test","websocket_message":"hello","scheme":"http"}]}`))
	if err != nil || len(input.TestPayloads) != 1 || input.TestPayloads[0].WebsocketMessage == nil || *input.TestPayloads[0].WebsocketMessage != "hello" || input.TestPayloads[0].Scheme != "http" {
		t.Fatalf("websocket_message decode: %v %+v", err, input.TestPayloads)
	}
	problems := simulationPayloadProblemsAcross(simulationPayloadList{{WebsocketMessage: strPtr("hello"), Body: "x", Method: "POST", Path: "/", Response: &simulationResponse{Status: 200}}})
	wantFields := map[string]bool{}
	for _, problem := range problems {
		wantFields[problem.Field] = true
	}
	if !wantFields["test_payloads[0].body"] || !wantFields["test_payloads[0].method"] || !wantFields["test_payloads[0].response"] {
		t.Fatalf("websocket message problems = %+v", problems)
	}
	if problems = simulationPayloadProblems(simulationPayload{WebsocketMessage: strPtr("hello"), Method: "GET", Path: "/", Scheme: "http"}, ""); len(problems) != 0 {
		t.Fatalf("valid websocket message scheme problems = %+v", problems)
	}
	if problems = simulationPayloadProblems(simulationPayload{WebsocketMessage: strPtr("hello"), Method: "GET", Path: "/", Scheme: "ftp"}, ""); len(problems) != 1 || problems[0].Field != "scheme" || problems[0].Code != codeInvalidValue {
		t.Fatalf("invalid websocket scheme problems = %+v", problems)
	}
	if problems = simulationPayloadProblems(simulationPayload{Method: "GET", Path: "/", Scheme: "http"}, ""); len(problems) != 1 || problems[0].Field != "scheme" || problems[0].Code != codeInvalidValue {
		t.Fatalf("scheme without websocket message problems = %+v", problems)
	}
	long := strings.Repeat("a", maxInspectionBytes+1)
	problems = simulationPayloadProblems(simulationPayload{WebsocketMessage: &long, Method: "GET", Path: "/"}, "")
	if len(problems) != 1 || problems[0].Field != "websocket_message" || problems[0].Code != codeTooLarge {
		t.Fatalf("oversize websocket message problems = %+v", problems)
	}
}

func strPtr(value string) *string { return &value }
