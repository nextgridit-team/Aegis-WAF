package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestSecurityEventSchemaMatchesEmitter keeps docs/security-events.schema.json
// in step with the fields the stdout request emitter can write: every emitted
// key must be declared with a matching basic type, and every declared property
// must be reachable from a real event with the optional parts switched on.
func TestSecurityEventSchemaMatchesEmitter(t *testing.T) {
	declared := securityEventSchemaKinds(t)
	emitted := map[string]bool{}
	events := map[string]accessEvent{
		"all-optional": maximalSecurityEvent(t),
		"minimal":      {at: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC), peer: "198.51.100.10", status: 200},
	}
	for name, event := range events {
		for key, value := range emitSecurityEventRecord(t, event) {
			emitted[key] = true
			kinds, ok := declared[key]
			if !ok {
				t.Errorf("%s: emitted field %q is not declared in the schema", name, key)
				continue
			}
			if !acceptsJSONKind(kinds, jsonKind(value)) {
				t.Errorf("%s: field %q has JSON kind %s, schema declares %v", name, key, jsonKind(value), kinds)
			}
		}
	}
	for key := range declared {
		if !emitted[key] {
			t.Errorf("schema declares property %q that emitted request events never carry", key)
		}
	}
}

func maximalSecurityEvent(t *testing.T) accessEvent {
	t.Helper()
	facts := TrafficEvidence{Facts: map[string]Fact{"query:q": {State: "present", Values: []string{"example"}}}}
	data, e := json.Marshal(facts)
	if e != nil {
		t.Fatal(e)
	}
	return accessEvent{
		requestID: "req-schema", replica: "replica-1", sequence: 42,
		host: "app.example.com", siteName: "Example", policyName: "Default",
		country: "US", regionCode: "CA", regionName: "California",
		at: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC), site: 1,
		policyID: 2, policyRevision: 3, method: "POST", status: 403, duration: 12,
		peer: "198.51.100.10", responseSource: "waf", listener: "https",
		pathClass: "/login", userAgent: "Mozilla/5.0", includeUserAgent: true,
		results: []RuleResult{{RuleID: 7, Result: "matched", Action: "block"}},
		managed: managedSignatureResult{
			RuleIDs: []int{942100}, Inspection: "complete",
			Decoded:       []decodedField{{Field: "ARGS:q", Chain: []string{"base64"}, RuleIDs: []int{942100}}},
			GraphQLFields: []string{"query"}, GraphQLWaived: []int{942100},
			HeaderFields: []string{"REQUEST_HEADERS:x-api"}, PathFields: []string{"path.0"},
			XML: &xmlFinding{Field: "body", Kind: "external_dtd"},
		},
		bot:         botResult{Score: 10, Threshold: 50, Reasons: []string{"user_agent"}, Decision: "allow"},
		network:     networkAccessResult{Decision: "cidr_block", Mode: "block", CIDR: "203.0.113.0/24", AllowScope: "geo", Country: "US", GeoChecked: true, WouldBlock: true, Blocked: true},
		violations:  []contractViolation{{Endpoint: "POST /login", Field: "body.user", Rule: "required", Detail: "missing"}},
		websocket:   &websocketLog{Opened: true, CloseReason: "eof", Messages: 1, Bytes: 2, Outbound: 3, DurationMS: 4, FullChecks: 1, MatchedMessages: 1},
		fingerprint: "hmac-value", signals: []string{"client_rate_limit"},
		blocked: true, securitySamples: true, evidence: &evidenceEvent{id: "ev-1", data: data},
	}
}

func emitSecurityEventRecord(t *testing.T, event accessEvent) map[string]any {
	t.Helper()
	var output bytes.Buffer
	if e := emitSecurityEvent(slog.New(slog.NewJSONHandler(&output, nil)), event); e != nil {
		t.Fatal(e)
	}
	var record map[string]any
	if e := json.Unmarshal(output.Bytes(), &record); e != nil {
		t.Fatalf("%v: %s", e, output.String())
	}
	return record
}

func securityEventSchemaKinds(t *testing.T) map[string][]string {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("..", "..", "docs", "security-events.schema.json"))
	if e != nil {
		t.Fatal(e)
	}
	var schema struct {
		Properties map[string]any `json:"properties"`
	}
	if e := json.Unmarshal(raw, &schema); e != nil {
		t.Fatal(e)
	}
	if len(schema.Properties) == 0 {
		t.Fatal("schema declares no properties")
	}
	out := make(map[string][]string, len(schema.Properties))
	for name, rawProp := range schema.Properties {
		prop, ok := rawProp.(map[string]any)
		if !ok {
			t.Fatalf("schema property %q is not an object", name)
		}
		out[name] = schemaPropertyKinds(t, name, prop)
	}
	return out
}

func schemaPropertyKinds(t *testing.T, name string, prop map[string]any) []string {
	t.Helper()
	if raw, ok := prop["type"]; ok {
		switch value := raw.(type) {
		case string:
			return []string{schemaBasicKind(value)}
		case []any:
			kinds := make([]string, 0, len(value))
			for _, item := range value {
				text, ok := item.(string)
				if !ok {
					t.Fatalf("schema property %q has a non-string type entry", name)
				}
				kinds = append(kinds, schemaBasicKind(text))
			}
			return kinds
		default:
			t.Fatalf("schema property %q has an invalid type value", name)
		}
	}
	if value, ok := prop["const"]; ok {
		return []string{jsonKind(value)}
	}
	if values, ok := prop["enum"].([]any); ok && len(values) > 0 {
		kinds := []string{}
		for _, value := range values {
			kind := jsonKind(value)
			if !acceptsJSONKind(kinds, kind) {
				kinds = append(kinds, kind)
			}
		}
		return kinds
	}
	t.Fatalf("schema property %q declares no type, const or enum", name)
	return nil
}

func schemaBasicKind(typeName string) string {
	if typeName == "integer" {
		return "number"
	}
	return typeName
}

func jsonKind(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case float64, json.Number:
		return "number"
	case bool:
		return "boolean"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	default:
		return fmt.Sprintf("unknown(%T)", value)
	}
}

func acceptsJSONKind(kinds []string, want string) bool {
	for _, kind := range kinds {
		if kind == want {
			return true
		}
	}
	return false
}
