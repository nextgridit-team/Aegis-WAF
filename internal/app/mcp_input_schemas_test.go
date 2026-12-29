package app

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Published MCP input shapes and named decode errors (#267): the tools
// whose input is not a management API payload publish their real shape,
// list_access_logs reads a missing input as "no filters", and argument
// decode failures name the offending field — the test payload's index too.

// schemaProps extracts a schema's properties map, failing the test when the
// schema publishes none.
func schemaProps(t *testing.T, schema map[string]any) map[string]any {
	t.Helper()
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("schema publishes no object properties: %v", schema)
	}
	return props
}

func TestAgentToolInputSchemas(t *testing.T) {
	t.Parallel()
	logs := agentToolInput("list_access_logs")
	if !logs.optional {
		t.Fatal("list_access_logs must accept a missing input as no filters")
	}
	for _, key := range []string{"site_id", "client_ip", "blocked", "status", "rule_id", "request_id", "host", "policy_id", "path_class", "min_risk_tier", "from", "to", "limit", "cursor"} {
		if _, ok := schemaProps(t, logs.schema)[key]; !ok {
			t.Fatalf("access-log filter schema lacks %q", key)
		}
	}
	if logs.schema["additionalProperties"] != false {
		t.Fatal("access-log filter schema must reject unknown filters")
	}
	activation := agentToolInput("activate_rule")
	if activation.optional {
		t.Fatal("activate_rule input must stay required")
	}
	activationProps := schemaProps(t, activation.schema)
	if _, ok := activationProps["action"]; !ok {
		t.Fatal("activation schema lacks action")
	}
	ttl, ok := activationProps["ttl_seconds"].(map[string]any)
	if !ok || ttl["minimum"] != 60 || ttl["maximum"] != 86400 {
		t.Fatalf("activation ttl bounds wrong: %v", ttl)
	}
	if required, ok := activation.schema["required"].([]string); !ok || len(required) != 2 {
		t.Fatalf("activation schema required = %v", activation.schema["required"])
	}
	// Tools whose input is a management API payload or a RuleSpec keep the
	// generic object schema.
	generic := agentToolInput("replay_rule")
	if generic.schema["type"] != "object" || generic.schema["properties"] != nil {
		t.Fatalf("payload tools keep the generic object schema: %v", generic.schema)
	}
}

func TestSimulationTestPayloadSchema(t *testing.T) {
	t.Parallel()
	schema := simulationTestPayloadSchema()
	if schema["additionalProperties"] != false {
		t.Fatal("test payload schema must reject unknown fields")
	}
	props := schemaProps(t, schema)
	for _, field := range []string{"name", "host", "method", "path", "client_ip", "headers", "body", "response", "identity", "expected"} {
		if _, ok := props[field]; !ok {
			t.Fatalf("test payload schema lacks %q", field)
		}
	}
	if name, ok := props["name"].(map[string]any); !ok || name["maxLength"] != maxSimulationTestNameBytes {
		t.Fatalf("test payload name schema = %v", props["name"])
	}
	expected, ok := props["expected"].(map[string]any)
	if !ok {
		t.Fatal("test payload schema lacks an expected schema")
	}
	if enum, ok := expected["enum"].([]string); !ok || strings.Join(enum, ",") != "allow,block,challenge,unroutable" {
		t.Fatalf("expected enum = %v", expected["enum"])
	}
	identity, ok := props["identity"].(map[string]any)
	if !ok {
		t.Fatal("test payload schema lacks identity")
	}
	if _, ok := schemaProps(t, identity)["subject"]; !ok {
		t.Fatal("test identity schema lacks subject")
	}
	if required, ok := identity["required"].([]string); !ok || len(required) != 1 || required[0] != "subject" {
		t.Fatalf("identity required = %v", identity["required"])
	}
	response, ok := props["response"].(map[string]any)
	if !ok {
		t.Fatal("test payload schema lacks response")
	}
	for _, field := range []string{"status", "headers", "body"} {
		if _, ok := schemaProps(t, response)[field]; !ok {
			t.Fatalf("test response schema lacks %q", field)
		}
	}
}

func TestSimulationPayloadDecodeNamesFields(t *testing.T) {
	t.Parallel()
	decode := func(args string) (simulationInput, error) {
		t.Helper()
		var input simulationInput
		d := json.NewDecoder(strings.NewReader(args))
		d.DisallowUnknownFields()
		e := d.Decode(&input)
		return input, e
	}
	base := `"method":"POST","path":"/api/rules/1/activate","input":{}`
	for _, tc := range []struct{ name, args, want string }{
		{"top-level misspelling", "{" + base + `,"test_payload":[]}`, `unknown field "test_payload"`},
		{"payload misspelling", "{" + base + `,"test_payloads":[{"hostname":"trial.example.com"}]}`, `unknown field "hostname" in test_payloads[0]`},
		{"second payload index", "{" + base + `,"test_payloads":[{"host":"a.example.com"},{"host":"b.example.com","nope":1}]}`, `unknown field "nope" in test_payloads[1]`},
		{"payload field type", "{" + base + `,"test_payloads":[{"host":5}]}`, `field "host" has the wrong type: expected a string, got number in test_payloads[0]`},
		{"payload not an object", "{" + base + `,"test_payloads":[5]}`, `test_payloads[0] must be an object`},
		{"payloads not an array", "{" + base + `,"test_payloads":{}}`, `field "test_payloads" has the wrong type: expected an array, got object`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, e := decode(tc.args)
			if e == nil {
				t.Fatal("decode accepted malformed input")
			}
			if got := simulationInputFailure(e); got != tc.want {
				t.Fatalf("decode failure = %q, want %q", got, tc.want)
			}
		})
	}
	// A null test_payloads stays empty and a well-formed list decodes.
	input, e := decode("{" + base + `,"test_payloads":null}`)
	if e != nil || input.TestPayloads != nil {
		t.Fatalf("null test_payloads: %v %+v", e, input.TestPayloads)
	}
	input, e = decode("{" + base + `,"test_payloads":[{"name":"benign home","host":"trial.example.com","expected":"block"}]}`)
	if e != nil || len(input.TestPayloads) != 1 || input.TestPayloads[0].Name != "benign home" || input.TestPayloads[0].Expected != "block" {
		t.Fatalf("payload list decode: %v %+v", e, input.TestPayloads)
	}
}

// mcpSchemaSession starts one MCP session with a read/evidence/enforce key
// for the #267 schema tests.
func mcpSchemaSession(t *testing.T) boundaryClient {
	t.Helper()
	a, _, api, _, _ := captchaFixture(t)
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Schema agent", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, api, map[string]any{
		"name":              "Schema agent",
		"allowed_addresses": addressSelection{ObjectIDs: []int64{object}},
		"scopes":            []string{"read", "evidence", "enforce"},
	})
	server := httptest.NewTLSServer(a.Management())
	t.Cleanup(server.Close)
	return boundaryKeySession(t, server, secret)
}

func TestMCPInputSchemasPublished(t *testing.T) {
	t.Parallel()
	bc := mcpSchemaSession(t)
	ctx, cancel := bc.callContext()
	defer cancel()
	list, e := bc.session.ListTools(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	tools := map[string]*mcp.Tool{}
	for _, tool := range list.Tools {
		tools[tool.Name] = tool
	}
	// simulate_rule_impact publishes real test payload properties with the
	// expected verdicts as an enum.
	sim, ok := tools["simulate_rule_impact"]
	if !ok {
		t.Fatal("simulate_rule_impact not listed")
	}
	simSchema, ok := sim.InputSchema.(map[string]any)
	if !ok {
		t.Fatal("simulate_rule_impact publishes no schema")
	}
	payloads, ok := schemaProps(t, simSchema)["test_payloads"].(map[string]any)
	if !ok {
		t.Fatal("simulate_rule_impact does not publish test_payloads")
	}
	items, ok := payloads["items"].(map[string]any)
	if !ok {
		t.Fatal("test_payloads publishes no item schema")
	}
	itemProps := schemaProps(t, items)
	for _, field := range []string{"name", "host", "method", "path", "client_ip", "headers", "body", "response", "identity", "expected"} {
		if _, ok := itemProps[field]; !ok {
			t.Fatalf("published test payload schema lacks %q", field)
		}
	}
	if items["additionalProperties"] != false {
		t.Fatal("published test payload items must reject unknown fields")
	}
	expected, ok := itemProps["expected"].(map[string]any)
	if !ok {
		t.Fatal("published test payload schema lacks expected")
	}
	enum, ok := expected["enum"].([]any)
	if !ok {
		t.Fatal("published expected is not an enum")
	}
	verdicts := map[string]bool{}
	for _, v := range enum {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("expected enum entry %v is not a string", v)
		}
		verdicts[s] = true
	}
	for _, want := range []string{"allow", "block", "challenge", "unroutable"} {
		if !verdicts[want] {
			t.Fatalf("published expected enum lacks %q", want)
		}
	}
	// list_access_logs publishes its filters and does not require input.
	logs, ok := tools["list_access_logs"]
	if !ok {
		t.Fatal("list_access_logs not listed")
	}
	logsSchema, ok := logs.InputSchema.(map[string]any)
	if !ok {
		t.Fatal("list_access_logs publishes no schema")
	}
	filters, ok := schemaProps(t, logsSchema)["input"].(map[string]any)
	if !ok {
		t.Fatal("list_access_logs does not publish an input schema")
	}
	for _, key := range []string{"site_id", "client_ip", "blocked", "status", "rule_id", "request_id", "host", "policy_id", "path_class", "min_risk_tier", "from", "to", "limit", "cursor"} {
		if _, ok := schemaProps(t, filters)[key]; !ok {
			t.Fatalf("published access-log filters lack %q", key)
		}
	}
	inputRequired := false
	if required, ok := logsSchema["required"].([]any); ok {
		for _, r := range required {
			if s, ok := r.(string); ok && s == "input" {
				inputRequired = true
			}
		}
	}
	if inputRequired {
		t.Fatal("list_access_logs must accept a missing input as no filters")
	}
	// activate_rule publishes its fixed body shape.
	act, ok := tools["activate_rule"]
	if !ok {
		t.Fatal("activate_rule not listed")
	}
	actSchema, ok := act.InputSchema.(map[string]any)
	if !ok {
		t.Fatal("activate_rule publishes no schema")
	}
	actInput, ok := schemaProps(t, actSchema)["input"].(map[string]any)
	if !ok {
		t.Fatal("activate_rule does not publish an input schema")
	}
	if _, ok := schemaProps(t, actInput)["action"]; !ok {
		t.Fatal("published activate_rule input lacks action")
	}
	if _, ok := schemaProps(t, actInput)["ttl_seconds"]; !ok {
		t.Fatal("published activate_rule input lacks ttl_seconds")
	}
}

func TestMCPArgumentErrorsNameFields(t *testing.T) {
	t.Parallel()
	bc := mcpSchemaSession(t)
	// A misspelled top-level field is named (#267).
	bc.mustRefuse("simulate_rule_impact", map[string]any{
		"method":       "POST",
		"path":         "/api/rules/1/activate",
		"input":        map[string]any{"action": "block", "ttl_seconds": 300},
		"test_payload": []any{map[string]any{"host": "trial.example.com"}},
	}, `unknown field "test_payload"`)
	// A field inside a test payload is named with the payload's index.
	bc.mustRefuse("simulate_rule_impact", map[string]any{
		"method": "POST",
		"path":   "/api/rules/1/activate",
		"input":  map[string]any{"action": "block", "ttl_seconds": 300},
		"test_payloads": []any{map[string]any{
			"hostname": "trial.example.com", "path": "/", "expected": "allow",
		}},
	}, `unknown field "hostname" in test_payloads[0]`)
	// The generic tool wrapper names the offending field too.
	bc.mustRefuse("list_access_logs", map[string]any{"limit": 10}, `unknown field "limit"`)
	// A missing input is "no filters", not a refusal.
	bc.mustCall("list_access_logs", map[string]any{})
}
