package app

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// simulatePayloadExplanation evaluates one synthetic simulation test payload
// with the same layer evaluators and explanation shape as explain_request.
// Simulation runs its rate and bot counters on the isolated harness app it is
// given, preserving the documented synthetic-state behavior; the read-only
// explanation call names those live counters unknown instead.
func simulatePayloadExplanation(ctx context.Context, app *App, snapshot *snapshot, payload simulationPayload) (requestExplanation, error) {
	if e := normaliseSimulationPayload(&payload); e != nil {
		return requestExplanation{}, e
	}
	host := requestHost(payload.Host)
	route := snapshot.routes[host]
	if route == nil {
		return evaluateRequestDecision(ctx, requestEvaluation{snapshot: snapshot, app: app, mode: stateSynthetic, route: nil, host: host})
	}
	if payload.Identity != nil && !boundedApplicationIdentity(*payload.Identity) {
		return requestExplanation{}, invalid("invalid synthetic identity")
	}
	ip, e := netip.ParseAddr(payload.ClientIP)
	if e != nil {
		return requestExplanation{}, invalid("invalid test client IP")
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

func normaliseSimulationPayload(payload *simulationPayload) error {
	if payload.Method == "" {
		payload.Method = http.MethodGet
	}
	if payload.Path == "" {
		payload.Path = "/"
	}
	if payload.ClientIP == "" {
		payload.ClientIP = "198.51.100.1"
	}
	return validateSimulationPayloadBounds(*payload)
}

func validateSimulationPayloadBounds(payload simulationPayload) error {
	if len(payload.Body) > maxInspectionBytes || len(payload.Path) > 2048 || len(payload.Headers) > 32 {
		return invalid("bound test bodies to 64 KiB, paths to 2048 bytes and headers to 32")
	}
	parsed, e := url.ParseRequestURI(payload.Path)
	if e != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(payload.Path, "/") {
		return invalid("provide a relative test request path")
	}
	return nil
}

func simulationPayloadRequest(ctx context.Context, payload simulationPayload, host string) (*http.Request, error) {
	request, e := http.NewRequestWithContext(ctx, payload.Method, "https://"+host+payload.Path, strings.NewReader(payload.Body))
	if e != nil {
		return nil, invalid("invalid test request")
	}
	for k, v := range payload.Headers {
		if len(k) > 128 || len(v) > 4096 {
			return nil, invalid("test header too large")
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
