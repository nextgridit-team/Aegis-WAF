package app

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

// simulatePayloadExplanation evaluates one synthetic simulation test payload
// with the same layer evaluators and explanation shape as explain_request.
// Simulation runs its rate and bot counters on the isolated harness app it is
// given, preserving the documented synthetic-state behavior; the read-only
// explanation call names those live counters unknown instead.
func simulatePayloadExplanation(ctx context.Context, app *App, snapshot *snapshot, payload simulationPayload) (requestExplanation, error) {
	normaliseSimulationPayload(&payload)
	if e := validateSimulationPayloadBounds(payload, ""); e != nil {
		return requestExplanation{}, e
	}
	host := requestHost(payload.Host)
	route := snapshot.routes[host]
	if route == nil {
		return evaluateRequestDecision(ctx, requestEvaluation{snapshot: snapshot, app: app, mode: stateSynthetic, route: nil, host: host})
	}
	if payload.WebsocketMessage != nil {
		return simulateWebsocketMessageExplanation(ctx, app, snapshot, payload, route)
	}
	if payload.Identity != nil && !boundedApplicationIdentity(*payload.Identity) {
		return requestExplanation{}, refused("invalid synthetic identity", refusalProblem{Code: codeInvalidValue, Field: "identity", Hint: "provide a non-empty subject and bounded username, email and group values"})
	}
	ip, e := netip.ParseAddr(payload.ClientIP)
	if e != nil {
		return requestExplanation{}, refused("invalid test client IP", refusalProblem{Code: codeInvalidValue, Field: "client_ip", Hint: "provide one IPv4 or IPv6 address"})
	}
	request, e := simulationPayloadRequest(ctx, payload, host)
	if e != nil {
		return requestExplanation{}, e
	}
	defer closeSimulationBody(request)
	facts := newRequestFacts(request)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{ip.String()}}
	ev := requestEvaluation{
		snapshot: snapshot, app: app, mode: stateSynthetic, route: route, host: host,
		method: payload.Method, path: request.URL.Path, pathKnown: true, clientIP: ip,
		identity: payload.Identity, request: request, botRequest: request,
		facts: facts.get, response: payload.Response,
	}
	return evaluateRequestDecision(ctx, ev)
}

func normaliseSimulationPayload(payload *simulationPayload) {
	if payload.Method == "" {
		payload.Method = http.MethodGet
	}
	if payload.Path == "" {
		payload.Path = "/"
	}
	if payload.ClientIP == "" {
		payload.ClientIP = "198.51.100.1"
	}
}

// maxSimulationTestNameBytes bounds the optional test name echoed in each
// simulation test result.
const maxSimulationTestNameBytes = 128

// simulationPayloadProblems lists every problem of one test payload, with
// prefix naming its position in test_payloads when called from the tool
// (#873). Callers send the defaults through normaliseSimulationPayload first.
func simulationPayloadProblems(payload simulationPayload, prefix string) []refusalProblem {
	field := func(name string) string {
		if prefix == "" {
			return name
		}
		return prefix + "." + name
	}
	problems := simulationPayloadBoundProblems(payload, field)
	return append(problems, simulationPayloadValueProblems(payload, field)...)
}

// simulationPayloadBoundProblems checks the synthetic request's size bounds:
// body, path length and header count and size.
func simulationPayloadBoundProblems(payload simulationPayload, field func(string) string) []refusalProblem {
	problems := []refusalProblem{}
	if len(payload.Name) > maxSimulationTestNameBytes {
		problems = append(problems, refusalProblem{Code: codeTooLarge, Field: field("name"), Received: len(payload.Name), Limit: maxLimit(maxSimulationTestNameBytes, "bytes"), Hint: "shorten the test name to at most 128 bytes"})
	}
	if len(payload.Body) > maxInspectionBytes {
		problems = append(problems, refusalProblem{Code: codeTooLarge, Field: field("body"), Received: len(payload.Body), Limit: maxLimit(maxInspectionBytes, "bytes"), Hint: "shorten the synthetic request body"})
	}
	if payload.WebsocketMessage != nil {
		if len(*payload.WebsocketMessage) > maxInspectionBytes {
			problems = append(problems, refusalProblem{Code: codeTooLarge, Field: field("websocket_message"), Received: len(*payload.WebsocketMessage), Limit: maxLimit(maxInspectionBytes, "bytes"), Hint: "shorten the synthetic WebSocket message"})
		}
		if payload.Body != "" {
			problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: field("body"), Hint: "omit body when testing a WebSocket message; send websocket_message"})
		}
		if payload.Response != nil {
			problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: field("response"), Hint: "omit response when testing a WebSocket message; response-stage inspection does not run for it"})
		}
	}
	if len(payload.Path) > 2048 {
		problems = append(problems, refusalProblem{Code: codeTooLarge, Field: field("path"), Received: len(payload.Path), Limit: maxLimit(2048, "bytes"), Hint: "shorten the synthetic request path"})
	}
	if len(payload.Headers) > 32 {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: field("headers"), Received: len(payload.Headers), Limit: maxLimit(32, "headers"), Hint: "send at most 32 request headers"})
	}
	keys := make([]string, 0, len(payload.Headers))
	for name := range payload.Headers {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		if len(name) > 128 {
			problems = append(problems, refusalProblem{Code: codeTooLarge, Field: field("headers"), Received: len(name), Limit: maxLimit(128, "bytes"), Hint: "shorten the request header name"})
		}
		if len(payload.Headers[name]) > 4096 {
			problems = append(problems, refusalProblem{Code: codeTooLarge, Field: field("headers") + "." + name, Received: len(payload.Headers[name]), Limit: maxLimit(4096, "bytes"), Hint: "shorten the request header value"})
		}
	}
	return problems
}

// simulationPayloadValueProblems checks the payload's path, client address,
// identity and expected verdict values.
func simulationPayloadValueProblems(payload simulationPayload, field func(string) string) []refusalProblem {
	problems := []refusalProblem{}
	for _, check := range []func(simulationPayload, func(string) string) *refusalProblem{
		simulationPayloadPathProblem,
		simulationPayloadClientProblem,
		simulationPayloadIdentityProblem,
		simulationPayloadExpectedProblem,
		simulationPayloadWebsocketProblem,
		simulationPayloadSchemeProblem,
	} {
		if problem := check(payload, field); problem != nil {
			problems = append(problems, *problem)
		}
	}
	return problems
}

func simulationPayloadWebsocketProblem(payload simulationPayload, field func(string) string) *refusalProblem {
	if payload.WebsocketMessage == nil || payload.Method == http.MethodGet {
		return nil
	}
	return &refusalProblem{Code: codeInvalidValue, Field: field("method"), Received: payload.Method, Hint: "WebSocket message tests use a GET handshake"}
}

// simulationPayloadSchemeProblem checks the optional connection scheme a
// WebSocket handshake test models is http or https, and refuses it on any
// other payload where no handshake reads it.
func simulationPayloadSchemeProblem(payload simulationPayload, field func(string) string) *refusalProblem {
	if payload.Scheme == "" {
		return nil
	}
	if payload.Scheme != "http" && payload.Scheme != "https" {
		return &refusalProblem{Code: codeInvalidValue, Field: field("scheme"), Received: payload.Scheme, Allowed: []string{"http", "https"}, Hint: "set scheme to http or https"}
	}
	if payload.WebsocketMessage == nil {
		return &refusalProblem{Code: codeInvalidValue, Field: field("scheme"), Received: payload.Scheme, Hint: "omit scheme unless testing a websocket_message"}
	}
	return nil
}

// simulationPayloadPathProblem checks the synthetic request path is relative.
func simulationPayloadPathProblem(payload simulationPayload, field func(string) string) *refusalProblem {
	parsed, e := url.ParseRequestURI(payload.Path)
	if e != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(payload.Path, "/") {
		return &refusalProblem{Code: codeInvalidValue, Field: field("path"), Hint: "provide a relative test request path starting with /"}
	}
	return nil
}

// simulationPayloadClientProblem checks the synthetic client address parses.
func simulationPayloadClientProblem(payload simulationPayload, field func(string) string) *refusalProblem {
	if payload.ClientIP == "" {
		return nil
	}
	if _, e := netip.ParseAddr(payload.ClientIP); e != nil {
		return &refusalProblem{Code: codeInvalidValue, Field: field("client_ip"), Received: payload.ClientIP, Hint: "provide one IPv4 or IPv6 address"}
	}
	return nil
}

// simulationPayloadIdentityProblem checks the optional synthetic identity
// bounds.
func simulationPayloadIdentityProblem(payload simulationPayload, field func(string) string) *refusalProblem {
	if payload.Identity != nil && !boundedApplicationIdentity(*payload.Identity) {
		return &refusalProblem{Code: codeInvalidValue, Field: field("identity"), Hint: "provide a non-empty subject and bounded username, email and group values"}
	}
	return nil
}

// simulationPayloadExpectedProblem checks the optional expected verdict is one
// of the four documented outcomes.
func simulationPayloadExpectedProblem(payload simulationPayload, field func(string) string) *refusalProblem {
	switch payload.Expected {
	case "", "allow", "block", "challenge", "unroutable":
		return nil
	}
	return &refusalProblem{Code: codeInvalidValue, Field: field("expected"), Received: payload.Expected, Allowed: []string{"allow", "block", "challenge", "unroutable"}, Hint: "set expected to allow, block, challenge or unroutable"}
}

// simulationPayloadProblemsAcross lists every problem of every test payload
// before the simulation starts, so one refusal reports all of them (#873).
func simulationPayloadProblemsAcross(payloads []simulationPayload) []refusalProblem {
	problems := []refusalProblem{}
	for i := range payloads {
		payload := payloads[i]
		normaliseSimulationPayload(&payload)
		problems = append(problems, simulationPayloadProblems(payload, fmt.Sprintf("test_payloads[%d]", i))...)
	}
	return problems
}

// validateSimulationPayloadBounds checks one payload, naming its fields with
// prefix when it has one.
func validateSimulationPayloadBounds(payload simulationPayload, prefix string) error {
	problems := simulationPayloadProblems(payload, prefix)
	if len(problems) == 0 {
		return nil
	}
	base := "bound test bodies to 64 KiB, paths to 2048 bytes and headers to 32"
	return refused(refusalDetailMessage(base, problems), problems...)
}

func simulationPayloadRequest(ctx context.Context, payload simulationPayload, host string) (*http.Request, error) {
	request, e := http.NewRequestWithContext(ctx, payload.Method, "https://"+host+payload.Path, strings.NewReader(payload.Body))
	if e != nil {
		return nil, refused("invalid test request", refusalProblem{Code: codeInvalidValue, Field: "method", Hint: "provide an uppercase HTTP method name and a relative path"})
	}
	for k, v := range payload.Headers {
		if len(k) > 128 || len(v) > 4096 {
			return nil, refused("test header too large", refusalProblem{Code: codeTooLarge, Field: "headers." + k, Hint: "keep header names within 128 bytes and values within 4096 bytes"})
		}
		request.Header.Set(k, v)
	}
	return request, nil
}

func closeSimulationBody(request *http.Request) {
	if request.Body != nil {
		_ = request.Body.Close()
	}
}

func simulatePayload(ctx context.Context, app *App, snapshot *snapshot, payload simulationPayload) (string, []int64, error) {
	explanation, e := simulatePayloadExplanation(ctx, app, snapshot, payload)
	if e != nil {
		return "", nil, e
	}
	return explanation.Decision, customRuleResultIDs(explanation), nil
}

// customRuleResultIDs keeps the simulation result's historical rule_ids
// meaning: the matched custom rule ids, in evaluation order.
func customRuleResultIDs(explanation requestExplanation) []int64 {
	ids := []int64{}
	for _, rule := range explanation.Rules {
		if (rule.Layer == "custom_rule" || rule.Layer == "emergency_rule") && rule.Result == "matched" {
			ids = append(ids, rule.ID)
		}
	}
	return ids
}
