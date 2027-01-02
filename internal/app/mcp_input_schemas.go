package app

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"strings"
)

// Published input shapes for the MCP tools whose input is not a management
// API payload (#267): the access-log filters, the rule activation body and
// the simulate_rule_impact test payloads. Each schema mirrors the
// validation its endpoint or simulation run enforces; the tool table and
// the simulation registration consume them through agentToolInput.

// agentInputSpec is the published input contract of one body tool: the
// JSON schema of its input object and whether the input may be omitted.
type agentInputSpec struct {
	schema   map[string]any
	optional bool
}

// agentToolInput publishes the input contract of one body tool. Tools whose
// input is a management API payload or a RuleSpec keep the generic object
// schema: their shape is published by the management contract and
// get_rule_schema, not repeated here.
func agentToolInput(name string) agentInputSpec {
	switch name {
	case "list_access_logs":
		return agentInputSpec{schema: accessLogFilterSchema(), optional: true}
	case "get_attack_summary":
		return agentInputSpec{schema: liveSummaryFilterSchema(), optional: true}
	case "get_attacker_view":
		return agentInputSpec{schema: attackerViewInputSchema(), optional: true}
	case "get_changes":
		return agentInputSpec{schema: changesFilterSchema(), optional: true}
	case "get_posture":
		return agentInputSpec{schema: postureInputSchema()}
	case "get_action_report":
		return agentInputSpec{schema: actionReportInputSchema()}
	case "explain_request":
		return agentInputSpec{schema: explainRequestInputSchema()}
	case "check_protection":
		return agentInputSpec{schema: protectionCheckInputSchema()}
	case "activate_rule":
		return agentInputSpec{schema: ruleActivationSchema()}
	case "block_temporary":
		return agentInputSpec{schema: temporaryBlockInputSchema()}
	case "list_policies":
		return agentInputSpec{schema: listDetailSchema("policy definitions (the present full list)"), optional: true}
	case "list_applications":
		return agentInputSpec{schema: listApplicationsSchema(), optional: true}
	case "list_rules":
		return agentInputSpec{schema: listDetailSchema("rule definitions (the present full list)"), optional: true}
	case "get_api_contract_inventory":
		return agentInputSpec{schema: contractInventoryInputSchema(), optional: true}
	case "get_api_contract_violations":
		return agentInputSpec{schema: contractViolationsInputSchema(), optional: true}
	case "list_undeclared_endpoints":
		return agentInputSpec{schema: contractUndeclaredInputSchema(), optional: true}
	}
	return agentInputSpec{schema: map[string]any{"type": "object"}}
}

// listDetailSchema publishes the summary/detail switch shared by the list
// tools that default to summarizing: detail full returns the complete list.
func listDetailSchema(full string) map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"detail": map[string]any{
				"type":        "string",
				"enum":        []string{"summary", "full"},
				"description": "summary (default) returns compact rows; full returns the complete " + full,
			},
		},
	}
}

// listApplicationsSchema publishes list_applications input: the summary/detail
// switch plus the optional technology filter that selects applications
// carrying one stack label without reading policy specs.
func listApplicationsSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"detail": map[string]any{
				"type":        "string",
				"enum":        []string{"summary", "full"},
				"description": "summary (default) returns compact rows; full returns the complete application configuration (the present full list)",
			},
			"technology": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   maxTechnologyLabelBytes,
				"description": "Only applications carrying this technology label, for example php",
			},
		},
	}
}

// listApplicationsInput is list_applications' accepted input object.
type listApplicationsInput struct {
	Detail     string  `json:"detail"`
	Technology *string `json:"technology"`
}

// listApplicationsQuery turns one list_applications input into the endpoint
// query: compact rows by default, detail full for the complete list, and the
// optional technology filter. Unknown keys and values are refused.
func listApplicationsQuery(input json.RawMessage) (string, error) {
	body, e := decodeListApplicationsInput(input)
	if e != nil {
		return "", e
	}
	values := url.Values{}
	if e := applyListApplicationsDetail(body.Detail, values); e != nil {
		return "", e
	}
	if body.Technology != nil {
		if e := applyListApplicationsTechnology(*body.Technology, values); e != nil {
			return "", e
		}
	}
	if len(values) == 0 {
		return "", nil
	}
	return "?" + values.Encode(), nil
}

// decodeListApplicationsInput decodes one strict input object; an omitted
// input means the defaults.
func decodeListApplicationsInput(input json.RawMessage) (listApplicationsInput, error) {
	var body listApplicationsInput
	if len(input) == 0 {
		return body, nil
	}
	allowed := []string{"detail", "technology"}
	if unknown := unknownObjectFields(input, stringSet(allowed)); len(unknown) > 0 {
		problems := make([]refusalProblem, 0, len(unknown))
		for _, field := range unknown {
			problems = append(problems, refusalProblem{Code: codeUnknownField, Field: "input." + field, Allowed: allowed, Hint: "remove the unknown field; accepted fields: " + strings.Join(allowed, ", ")})
		}
		return body, refused("invalid list_applications input: "+unknownFieldMessage(unknown), problems...)
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&body); e != nil {
		return body, refused("invalid list_applications input: provide only detail and technology", refusalProblem{Code: codeInvalidType, Field: "input", Hint: "provide an input object with detail and technology"})
	}
	if e := decoder.Decode(new(any)); e != io.EOF {
		return body, refused("invalid list_applications input: provide one object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "provide one JSON object"})
	}
	return body, nil
}

// applyListApplicationsDetail sets summary or full on the endpoint query.
func applyListApplicationsDetail(detail string, values url.Values) error {
	switch detail {
	case "", "summary":
		values.Set("summary", "true")
	case "full":
	default:
		return refused("detail must be summary or full", refusalProblem{Code: codeInvalidValue, Field: "input.detail", Received: detail, Allowed: []string{"summary", "full"}, Hint: "set detail to summary or full"})
	}
	return nil
}

// applyListApplicationsTechnology validates and sets one technology filter.
func applyListApplicationsTechnology(value string, values url.Values) error {
	label := strings.TrimSpace(value)
	if len(label) < 1 || len(label) > maxTechnologyLabelBytes {
		return refused("technology labels must be 1-64 bytes", refusalProblem{Code: codeOutOfRange, Field: "input.technology", Received: len(label), Limit: rangeLimit(1, maxTechnologyLabelBytes), Hint: "pass one technology label of 1-64 bytes"})
	}
	values.Set("technology", label)
	return nil
}

// listReadPath maps one summary-default list tool to its management read.
func listReadPath(tool string) string {
	switch tool {
	case "list_policies":
		return "/api/policies"
	case "list_applications":
		return "/api/sites"
	case "list_rules":
		return "/api/rules"
	}
	return ""
}

// listDetailQuery turns one list tool input into the endpoint query: the
// summary form by default, no query for detail full. Unknown keys and values
// are refused rather than silently ignored.
func listDetailQuery(tool string, input json.RawMessage) (string, error) {
	var body struct {
		Detail string `json:"detail"`
	}
	if len(input) > 0 {
		if unknown := unknownObjectFields(input, stringSet([]string{"detail"})); len(unknown) > 0 {
			problems := make([]refusalProblem, 0, len(unknown))
			for _, field := range unknown {
				problems = append(problems, refusalProblem{Code: codeUnknownField, Field: "input." + field, Allowed: []string{"detail"}, Hint: "remove the unknown field; pass only detail as summary or full"})
			}
			return "", refused("invalid "+tool+" input: "+unknownFieldMessage(unknown), problems...)
		}
		decoder := json.NewDecoder(bytes.NewReader(input))
		decoder.DisallowUnknownFields()
		if e := decoder.Decode(&body); e != nil {
			return "", refused("invalid "+tool+" input: provide only detail as summary or full", refusalProblem{Code: codeInvalidType, Field: "input", Hint: "provide {\"detail\":\"summary\"} or {\"detail\":\"full\"}"})
		}
		if e := decoder.Decode(new(any)); e != io.EOF {
			return "", refused("invalid "+tool+" input: provide one object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "provide one JSON object"})
		}
	}
	switch body.Detail {
	case "", "summary":
		return "?summary=true", nil
	case "full":
		return "", nil
	}
	return "", refused("detail must be summary or full", refusalProblem{Code: codeInvalidValue, Field: "input.detail", Received: body.Detail, Allowed: []string{"summary", "full"}, Hint: "set detail to summary or full"})
}

// agentInputAccepted reports whether one body tool's raw input is
// acceptable: a present input must be a JSON object, and a missing input
// only where the tool publishes it as optional.
func agentInputAccepted(input json.RawMessage, spec agentInputSpec) bool {
	if len(input) == 0 {
		return spec.optional
	}
	return input[0] == '{'
}

// accessLogFilterSchema publishes the filter object list_access_logs reads
// under input. The keys mirror accessLogQueryFromInput's allowlist and the
// bounds parseAccessLogQuery enforces; an omitted input means no filters.
func accessLogFilterSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"site_id":    map[string]any{"type": "integer", "minimum": 1},
			"client_ip":  map[string]any{"type": "string", "description": "Exact IP address or CIDR"},
			"blocked":    map[string]any{"type": "boolean"},
			"status":     map[string]any{"type": "integer", "minimum": 100, "maximum": 599},
			"rule_id":    map[string]any{"type": "integer", "minimum": 1},
			"request_id": map[string]any{"type": "string"},
			"host":       map[string]any{"type": "string"},
			"policy_id":  map[string]any{"type": "integer", "minimum": 1},
			"path_class": map[string]any{"type": "string"},
			"min_risk_tier": map[string]any{
				"type": "string",
				"enum": []string{"log", "challenge", "block", "long_block"},
			},
			"country":  map[string]any{"type": "string", "description": "Two-letter country code"},
			"source":   map[string]any{"type": "string", "enum": []string{liveSourceLAN, liveSourceInternet}},
			"kind":     map[string]any{"type": "string", "description": "Block kind code, for example sql_injection"},
			"result":   map[string]any{"type": "string", "enum": []string{"allowed", "blocked", "observed"}},
			"q":        map[string]any{"type": "string", "maxLength": 128, "description": "Text search over application, host, method, path class, address, country, kind, rule and result"},
			"from":     map[string]any{"type": "string", "description": "RFC3339 timestamp"},
			"to":       map[string]any{"type": "string", "description": "RFC3339 timestamp"},
			"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": accessPageSizeMax},
			"cursor":   map[string]any{"type": "string"},
			"method":   map[string]any{"type": "string", "maxLength": 16, "description": "HTTP request method, for example GET or POST"},
			"after_id": map[string]any{"type": "integer", "minimum": 0, "description": "Only rows newer than this row id, oldest first; pass the greatest returned id on the next call, allowing a small overlap and deduplicating by id when replicas write concurrently"},
		},
	}
}

// ruleActivationSchema publishes the body activate_rule sends to
// POST /api/rules/{id}/activate. compileRule enforces the action vocabulary
// and the 60–86400 second lifetime; tighten-only keys narrow block
// activations further, which a static schema cannot express.
func ruleActivationSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"action":      map[string]any{"type": "string", "description": "observe or block"},
			"ttl_seconds": map[string]any{"type": "integer", "minimum": 60, "maximum": 86400},
		},
		"required": []string{"action", "ttl_seconds"},
	}
}

// temporaryBlockInputSchema publishes the body block_temporary sends to
// POST /api/temporary-blocks. Exactly one of site_id, site_ids and
// all_applications selects the applications (checked by the handler); at least
// one of source_cidrs and path_prefix must be supplied; the lifetime bound
// matches the API's 60–86400 second limit.
func temporaryBlockInputSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"site_id":          map[string]any{"type": "integer", "minimum": 1, "description": "One application id; mutually exclusive with site_ids and all_applications"},
			"site_ids":         map[string]any{"type": "array", "minItems": 1, "maxItems": maxTemporaryBlockSites, "items": map[string]any{"type": "integer", "minimum": 1}, "description": "Applications the block applies to; mutually exclusive with site_id and all_applications"},
			"all_applications": map[string]any{"type": "boolean", "description": "Apply to every application this key may manage; mutually exclusive with site_id and site_ids"},
			"source_cidrs":     map[string]any{"type": "array", "maxItems": maxTemporaryBlockCIDRs, "items": map[string]any{"type": "string", "maxLength": 128}},
			"path_prefix":      map[string]any{"type": "string", "maxLength": maxTemporaryBlockPathPrefix},
			"ttl_seconds":      map[string]any{"type": "integer", "minimum": minTemporaryBlockSeconds, "maximum": maxTemporaryBlockSeconds},
			"reason":           map[string]any{"type": "string", "minLength": 1, "maxLength": maxTemporaryBlockReason},
		},
		"required": []string{"ttl_seconds", "reason"},
	}
}

// explanationIdentitySchema publishes the optional synthetic identity fields
// the explanation and simulation payloads accept.
func explanationIdentitySchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"subject":  map[string]any{"type": "string", "maxLength": 2048},
			"username": map[string]any{"type": "string", "maxLength": 512},
			"email":    map[string]any{"type": "string", "maxLength": 512},
			"groups":   map[string]any{"type": "array", "maxItems": 512, "items": map[string]any{"type": "string", "maxLength": 2048}},
		},
		"required": []string{"subject"},
	}
}

// explainRequestInputSchema publishes the explain_request input contract: one
// recorded request id or one described synthetic request.
func explainRequestInputSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"id": map[string]any{"type": "integer", "minimum": 1, "description": "Recorded access log id to explain"},
			"request": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"site_id":   map[string]any{"type": "integer", "minimum": 1, "description": "Application id; with host omitted picks its routed hostname"},
					"host":      map[string]any{"type": "string", "maxLength": 253, "description": "Application hostname the request targets"},
					"method":    map[string]any{"type": "string", "maxLength": 24, "description": "Defaults to GET"},
					"path":      map[string]any{"type": "string", "maxLength": 2048, "description": "Relative request path; defaults to /"},
					"client_ip": map[string]any{"type": "string", "description": "Resolved client address; defaults to 198.51.100.1"},
					"headers":   map[string]any{"type": "object", "maxProperties": 32, "additionalProperties": map[string]any{"type": "string"}},
					"body":      map[string]any{"type": "string", "maxLength": maxInspectionBytes},
					"identity":  explanationIdentitySchema(),
				},
			},
		},
	}
}

// protectionCheckInputSchema publishes check_protection input: the single
// application the built-in protection check runs against.
func protectionCheckInputSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"site_id": map[string]any{"type": "integer", "minimum": 1, "description": "Application id from list_applications or GET /api/sites"},
		},
		"required": []string{"site_id"},
	}
}

// simulationTestPayloadSchema publishes the shape of one synthetic test
// payload for simulate_rule_impact. It mirrors simulationPayload and the
// bounds validateSimulationPayloadBounds enforces; keep the two in step.
func simulationTestPayloadSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"name":      map[string]any{"type": "string", "maxLength": maxSimulationTestNameBytes, "description": "Optional label echoed with this test's result"},
			"host":      map[string]any{"type": "string", "description": "Hostname the synthetic request targets; a host no route covers answers unroutable"},
			"method":    map[string]any{"type": "string", "description": "Defaults to GET"},
			"path":      map[string]any{"type": "string", "maxLength": 2048, "description": "Relative request path; defaults to /"},
			"client_ip": map[string]any{"type": "string", "description": "Source address; defaults to 198.51.100.1"},
			"headers":   map[string]any{"type": "object", "maxProperties": 32, "additionalProperties": map[string]any{"type": "string"}},
			"body":      map[string]any{"type": "string", "maxLength": maxInspectionBytes},
			"response": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"status":  map[string]any{"type": "integer", "description": "0 or omitted means 200; otherwise 200–599"},
					"headers": map[string]any{"type": "object", "maxProperties": 32, "additionalProperties": map[string]any{"type": "string"}},
					"body":    map[string]any{"type": "string", "maxLength": maxInspectionBytes},
				},
			},
			"identity": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"subject":  map[string]any{"type": "string", "maxLength": 2048},
					"username": map[string]any{"type": "string", "maxLength": 512},
					"email":    map[string]any{"type": "string", "maxLength": 512},
					"groups":   map[string]any{"type": "array", "maxItems": 512, "items": map[string]any{"type": "string", "maxLength": 2048}},
				},
				"required": []string{"subject"},
			},
			"expected":          map[string]any{"type": "string", "enum": []string{"allow", "block", "challenge", "unroutable"}},
			"websocket_message": map[string]any{"type": "string", "maxLength": maxInspectionBytes, "description": "One client-to-server WebSocket text message to check against the candidate WebSocket control and message inspection; omit body with it"},
			"scheme":            map[string]any{"type": "string", "enum": []string{"http", "https"}, "description": "Connection scheme a websocket_message handshake models; defaults to https"},
		},
	}
}
