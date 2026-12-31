package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

// Stage 2 validation tests: every supported schema keyword and format,
// parameter serialization, body/content-type handling, unsupported keywords
// and every request-time bound. Each case drives the compiled validator
// through a real HTTP request shape and asserts the recorded violation.

func contractCompileDoc(t *testing.T, doc map[string]any) *apiContractValidator {
	t.Helper()
	raw, e := json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	validator, e := compileAPIContract(raw)
	if e != nil {
		t.Fatal(e)
	}
	return validator
}

func contractValueDoc(schema any) map[string]any {
	return map[string]any{
		"openapi": "3.1.0",
		"paths": map[string]any{"/t": map[string]any{"post": map[string]any{
			"requestBody": map[string]any{"required": true, "content": map[string]any{
				"application/json": map[string]any{"schema": map[string]any{
					"type": "object", "required": []any{"v"}, "properties": map[string]any{"v": schema},
				}},
			}},
			"responses": map[string]any{},
		}}},
	}
}

func contractRequestViolations(validator *apiContractValidator, method, target, body string, headers map[string]string) []contractViolation {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://example.test"+target, strings.NewReader(body))
	if body == "" {
		r.Body = nil
		r.ContentLength = 0
	}
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	return validator.observeRequest(r).Violations
}

func contractHasViolation(violations []contractViolation, field, rule string) bool {
	for _, violation := range violations {
		if violation.Field == field && violation.Rule == rule {
			return true
		}
	}
	return false
}

func contractViolationSummary(violations []contractViolation) string {
	parts := make([]string, 0, len(violations))
	for _, violation := range violations {
		parts = append(parts, violation.Endpoint+"|"+violation.Field+"|"+violation.Rule+"|"+violation.Detail)
	}
	return strings.Join(parts, "; ")
}

type contractKeywordCase struct {
	name      string
	schema    map[string]any
	value     any
	wantField string
	wantRule  string
}

func TestContractSchemaKeywords(t *testing.T) {
	t.Parallel()
	cases := []contractKeywordCase{
		{"type integer invalid", map[string]any{"type": "integer"}, "x", "body.v", "type"},
		{"type integer valid", map[string]any{"type": "integer"}, 3, "", ""},
		{"type list invalid", map[string]any{"type": []any{"string", "null"}}, true, "body.v", "type"},
		{"type list null valid", map[string]any{"type": []any{"string", "null"}}, nil, "", ""},
		{"nullable null valid", map[string]any{"type": "string", "nullable": true}, nil, "", ""},
		{"enum invalid", map[string]any{"enum": []any{"a", "b"}}, "c", "body.v", "enum"},
		{"enum valid", map[string]any{"enum": []any{"a", "b"}}, "b", "", ""},
		{"const invalid", map[string]any{"const": "fixed"}, "other", "body.v", "const"},
		{"const valid", map[string]any{"const": "fixed"}, "fixed", "", ""},
		{"minimum invalid", map[string]any{"type": "integer", "minimum": 5}, 4, "body.v", "minimum"},
		{"minimum valid", map[string]any{"type": "integer", "minimum": 5}, 5, "", ""},
		{"maximum invalid", map[string]any{"type": "integer", "maximum": 5}, 6, "body.v", "maximum"},
		{"exclusiveMinimum numeric", map[string]any{"type": "number", "exclusiveMinimum": 5}, 5, "body.v", "exclusiveMinimum"},
		{"exclusiveMinimum boolean", map[string]any{"type": "number", "minimum": 5, "exclusiveMinimum": true}, 5, "body.v", "exclusiveMinimum"},
		{"exclusiveMaximum numeric", map[string]any{"type": "number", "exclusiveMaximum": 5}, 5, "body.v", "exclusiveMaximum"},
		{"exclusiveMaximum boolean", map[string]any{"type": "number", "maximum": 5, "exclusiveMaximum": true}, 5, "body.v", "exclusiveMaximum"},
		{"multipleOf invalid", map[string]any{"type": "number", "multipleOf": 0.5}, 1.3, "body.v", "multipleOf"},
		{"multipleOf valid", map[string]any{"type": "number", "multipleOf": 0.5}, 1.5, "", ""},
		{"minLength invalid", map[string]any{"type": "string", "minLength": 3}, "ab", "body.v", "minLength"},
		{"maxLength invalid", map[string]any{"type": "string", "maxLength": 3}, "abcd", "body.v", "maxLength"},
		{"pattern invalid", map[string]any{"type": "string", "pattern": "^[a-z]+$"}, "ABC", "body.v", "pattern"},
		{"pattern valid", map[string]any{"type": "string", "pattern": "^[a-z]+$"}, "abc", "", ""},
		{"items invalid", map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, []any{"x"}, "body.v[0]", "type"},
		{"minItems invalid", map[string]any{"type": "array", "minItems": 2}, []any{1}, "body.v", "minItems"},
		{"maxItems invalid", map[string]any{"type": "array", "maxItems": 1}, []any{1, 2}, "body.v", "maxItems"},
		{"uniqueItems invalid", map[string]any{"type": "array", "uniqueItems": true}, []any{1, 1}, "body.v", "uniqueItems"},
		{"prefixItems item type", map[string]any{"type": "array", "prefixItems": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}, "items": false}, []any{1}, "body.v[0]", "type"},
		{"prefixItems extra rejected", map[string]any{"type": "array", "prefixItems": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}, "items": false}, []any{"a", 2, 3}, "body.v[2]", "items"},
		{"prefixItems valid tuple", map[string]any{"type": "array", "prefixItems": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}, "items": false}, []any{"a", 2}, "", ""},
		{"nested property type", map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "integer"}}}, map[string]any{"a": "x"}, "body.v.a", "type"},
		{"required nested", map[string]any{"type": "object", "required": []any{"a"}, "properties": map[string]any{"a": map[string]any{"type": "integer"}}}, map[string]any{}, "body.v.a", "required"},
		{"additionalProperties false", map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "integer"}}, "additionalProperties": false}, map[string]any{"a": 1, "b": 2}, "body.v.b", "additionalProperties"},
		{"additionalProperties schema", map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "integer"}}, map[string]any{"y": "z"}, "body.v.y", "type"},
		{"minProperties invalid", map[string]any{"type": "object", "minProperties": 1}, map[string]any{}, "body.v", "minProperties"},
		{"maxProperties invalid", map[string]any{"type": "object", "maxProperties": 1}, map[string]any{"a": 1, "b": 2}, "body.v", "maxProperties"},
		{"allOf invalid", map[string]any{"allOf": []any{map[string]any{"type": "integer"}, map[string]any{"minimum": 10}}}, 5, "body.v", "minimum"},
		{"anyOf invalid", map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}}, true, "body.v", "anyOf"},
		{"anyOf valid", map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}}, "x", "", ""},
		{"oneOf none", map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}}, true, "body.v", "oneOf"},
		{"oneOf two", map[string]any{"oneOf": []any{map[string]any{"type": "integer"}, map[string]any{"minimum": 0}}}, 5, "body.v", "oneOf"},
		{"oneOf valid", map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}}, 5, "", ""},
		{"not invalid", map[string]any{"not": map[string]any{"type": "string"}}, "x", "body.v", "not"},
		{"not valid", map[string]any{"not": map[string]any{"type": "string"}}, 1, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			validator := contractCompileDoc(t, contractValueDoc(c.schema))
			body, e := json.Marshal(map[string]any{"v": c.value})
			if e != nil {
				t.Fatal(e)
			}
			violations := contractRequestViolations(validator, "POST", "/t", string(body), map[string]string{"Content-Type": "application/json"})
			if c.wantRule == "" {
				if len(violations) != 0 {
					t.Fatalf("unexpected violations: %s", contractViolationSummary(violations))
				}
				return
			}
			if !contractHasViolation(violations, c.wantField, c.wantRule) {
				t.Fatalf("missing %s/%s: %s", c.wantField, c.wantRule, contractViolationSummary(violations))
			}
		})
	}
}

func TestContractSchemaFormats(t *testing.T) {
	t.Parallel()
	cases := []contractKeywordCase{
		{"date-time invalid", map[string]any{"type": "string", "format": "date-time"}, "not-a-date", "body.v", "format"},
		{"date-time valid", map[string]any{"type": "string", "format": "date-time"}, "2024-01-02T03:04:05Z", "", ""},
		{"date invalid", map[string]any{"type": "string", "format": "date"}, "2024-13-02", "body.v", "format"},
		{"date valid", map[string]any{"type": "string", "format": "date"}, "2024-01-02", "", ""},
		{"time invalid", map[string]any{"type": "string", "format": "time"}, "25:00:00Z", "body.v", "format"},
		{"time valid", map[string]any{"type": "string", "format": "time"}, "12:30:00Z", "", ""},
		{"email invalid", map[string]any{"type": "string", "format": "email"}, "not-an-email", "body.v", "format"},
		{"email valid", map[string]any{"type": "string", "format": "email"}, "user@example.com", "", ""},
		{"uuid invalid", map[string]any{"type": "string", "format": "uuid"}, "not-a-uuid", "body.v", "format"},
		{"uuid valid", map[string]any{"type": "string", "format": "uuid"}, "123e4567-e89b-12d3-a456-426614174000", "", ""},
		{"ipv4 invalid", map[string]any{"type": "string", "format": "ipv4"}, "::1", "body.v", "format"},
		{"ipv4 valid", map[string]any{"type": "string", "format": "ipv4"}, "192.0.2.10", "", ""},
		{"ipv6 invalid", map[string]any{"type": "string", "format": "ipv6"}, "192.0.2.10", "body.v", "format"},
		{"ipv6 valid", map[string]any{"type": "string", "format": "ipv6"}, "2001:db8::1", "", ""},
		{"hostname invalid", map[string]any{"type": "string", "format": "hostname"}, "-bad.example", "body.v", "format"},
		{"hostname valid", map[string]any{"type": "string", "format": "hostname"}, "api.example.com", "", ""},
		{"uri invalid", map[string]any{"type": "string", "format": "uri"}, "relative/path", "body.v", "format"},
		{"uri valid", map[string]any{"type": "string", "format": "uri"}, "https://example.com/a", "", ""},
		{"byte invalid", map[string]any{"type": "string", "format": "byte"}, "%%%", "body.v", "format"},
		{"byte valid", map[string]any{"type": "string", "format": "byte"}, "aGVsbG8=", "", ""},
		{"int32 invalid", map[string]any{"type": "integer", "format": "int32"}, 3000000000, "body.v", "format"},
		{"int32 valid", map[string]any{"type": "integer", "format": "int32"}, 2147483647, "", ""},
		{"int64 invalid", map[string]any{"type": "integer", "format": "int64"}, json.Number("9223372036854775808"), "body.v", "format"},
		{"int64 valid", map[string]any{"type": "integer", "format": "int64"}, json.Number("9223372036854775807"), "", ""},
		{"float valid", map[string]any{"type": "number", "format": "float"}, 1.5, "", ""},
		{"double valid", map[string]any{"type": "number", "format": "double"}, 1.5, "", ""},
		{"unknown format open", map[string]any{"type": "string", "format": "custom-format"}, "anything", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			validator := contractCompileDoc(t, contractValueDoc(c.schema))
			raw, e := json.Marshal(map[string]any{"v": c.value})
			if e != nil {
				t.Fatal(e)
			}
			if number, ok := c.value.(json.Number); ok {
				raw = []byte(`{"v":` + number.String() + `}`)
			}
			violations := contractRequestViolations(validator, "POST", "/t", string(raw), map[string]string{"Content-Type": "application/json"})
			if c.wantRule == "" {
				if len(violations) != 0 {
					t.Fatalf("unexpected violations: %s", contractViolationSummary(violations))
				}
				return
			}
			if !contractHasViolation(violations, c.wantField, c.wantRule) {
				t.Fatalf("missing %s/%s: %s", c.wantField, c.wantRule, contractViolationSummary(violations))
			}
		})
	}
}

func TestContractRefResolution(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.1.0",
		"paths": map[string]any{"/t": map[string]any{"post": map[string]any{
			"requestBody": map[string]any{"required": true, "content": map[string]any{
				"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/Node"}},
			}},
			"responses": map[string]any{},
		}}},
		"components": map[string]any{"schemas": map[string]any{"Node": map[string]any{
			"type": "object", "required": []any{"value"},
			"properties": map[string]any{
				"value": map[string]any{"type": "integer"},
				"child": map[string]any{"$ref": "#/components/schemas/Node"},
			},
		}}},
	}
	validator := contractCompileDoc(t, doc)
	valid := `{"value":1,"child":{"value":2}}`
	if violations := contractRequestViolations(validator, "POST", "/t", valid, map[string]string{"Content-Type": "application/json"}); len(violations) != 0 {
		t.Fatalf("valid recursive value rejected: %s", contractViolationSummary(violations))
	}
	invalid := `{"value":1,"child":{"value":"x"}}`
	violations := contractRequestViolations(validator, "POST", "/t", invalid, map[string]string{"Content-Type": "application/json"})
	if !contractHasViolation(violations, "body.child.value", "type") {
		t.Fatalf("nested ref violation missing: %s", contractViolationSummary(violations))
	}
	// A recursive value deeper than the schema depth bound fails closed.
	deep := strings.Repeat(`{"value":1,"child":`, contractValidateSchemaDepth+2) + `{"value":1}` + strings.Repeat("}", contractValidateSchemaDepth+2)
	violations = contractRequestViolations(validator, "POST", "/t", deep, map[string]string{"Content-Type": "application/json"})
	if len(violations) == 0 || violations[len(violations)-1].Rule != "anomaly" {
		t.Fatalf("deep ref value must end in an anomaly: %s", contractViolationSummary(violations))
	}
}

func TestContractUnsupportedKeywordFailsClosed(t *testing.T) {
	t.Parallel()
	for name, schema := range map[string]any{
		"patternProperties": map[string]any{"type": "object", "patternProperties": map[string]any{"^x": map[string]any{"type": "string"}}},
		"if/then":           map[string]any{"if": map[string]any{"type": "string"}, "then": map[string]any{"minLength": 2}},
		"unevaluated":       map[string]any{"type": "object", "unevaluatedProperties": false},
	} {
		t.Run(name, func(t *testing.T) {
			validator := contractCompileDoc(t, contractValueDoc(schema))
			violations := contractRequestViolations(validator, "POST", "/t", `{"v":"ok"}`, map[string]string{"Content-Type": "application/json"})
			if len(violations) != 1 || violations[0].Rule != "unsupported_keyword" || violations[0].Field != "body.v" {
				t.Fatalf("unsupported keyword must fail closed: %s", contractViolationSummary(violations))
			}
			if violations[0].Detail == "" {
				t.Fatal("unsupported keyword detail must name the keyword")
			}
		})
	}
	// An invalid or external schema reference is an anomaly, never valid.
	for name, schema := range map[string]any{
		"invalid pattern":    map[string]any{"type": "string", "pattern": "("},
		"external ref":       map[string]any{"$ref": "https://evil.example/schema.json"},
		"missing ref":        map[string]any{"$ref": "#/components/schemas/Missing"},
		"boolean false":      false,
		"unsupported type":   map[string]any{"type": "uuid"},
		"bad exclusive bool": map[string]any{"exclusiveMinimum": "bad"},
	} {
		t.Run(name, func(t *testing.T) {
			validator := contractCompileDoc(t, contractValueDoc(schema))
			violations := contractRequestViolations(validator, "POST", "/t", `{"v":"x"}`, map[string]string{"Content-Type": "application/json"})
			if len(violations) != 1 || violations[0].Rule != "anomaly" {
				t.Fatalf("broken schema must be an anomaly: %s", contractViolationSummary(violations))
			}
		})
	}
}

func TestContractParameterValidation(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{
			"/items/{id}": map[string]any{"get": map[string]any{
				"parameters": []any{
					map[string]any{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1}},
					map[string]any{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 10}},
					map[string]any{"name": "tags", "in": "query", "style": "form", "explode": false, "schema": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}},
					map[string]any{"name": "X-Api-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 3}},
					map[string]any{"name": "session", "in": "cookie", "schema": map[string]any{"type": "string", "pattern": "^[a-z]+$"}},
				},
				"responses": map[string]any{},
			}},
			"/search": map[string]any{"get": map[string]any{
				"parameters": []any{
					map[string]any{"name": "ids", "in": "query", "schema": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}},
				},
				"responses": map[string]any{},
			}},
			"/special":       map[string]any{"get": map[string]any{"responses": map[string]any{}}},
			"/items/special": map[string]any{"get": map[string]any{"responses": map[string]any{}}},
		},
	}
	validator := contractCompileDoc(t, doc)
	goodHeaders := map[string]string{"X-Api-Key": "abc", "Cookie": "session=abc"}
	if violations := contractRequestViolations(validator, "GET", "/items/5?limit=3&tags=a,b", "", goodHeaders); len(violations) != 0 {
		t.Fatalf("valid request rejected: %s", contractViolationSummary(violations))
	}
	badHeaders := map[string]string{"X-Api-Key": "ab", "Cookie": "session=ABC"}
	violations := contractRequestViolations(validator, "GET", "/items/x?limit=99", "", badHeaders)
	for _, want := range []struct{ field, rule string }{
		{"path.id", "type"}, {"query.limit", "maximum"}, {"header.X-Api-Key", "minLength"}, {"cookie.session", "pattern"},
	} {
		if !contractHasViolation(violations, want.field, want.rule) {
			t.Fatalf("missing %s/%s: %s", want.field, want.rule, contractViolationSummary(violations))
		}
	}
	missingHeader := contractRequestViolations(validator, "GET", "/items/5", "", map[string]string{})
	if !contractHasViolation(missingHeader, "header.X-Api-Key", "required") {
		t.Fatalf("required header missing: %s", contractViolationSummary(missingHeader))
	}
	if violations := contractRequestViolations(validator, "GET", "/search?ids=1&ids=2", "", nil); len(violations) != 0 {
		t.Fatalf("exploded query array rejected: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "GET", "/search?ids=1&ids=x", "", nil)
	if !contractHasViolation(violations, "query.ids", "type") {
		t.Fatalf("exploded query array type missing: %s", contractViolationSummary(violations))
	}
	// Literal path wins over the template; an undeclared method reports the
	// matched template and an unknown path reports the observed path.
	if violations := contractRequestViolations(validator, "GET", "/items/special", "", nil); len(violations) != 0 {
		t.Fatalf("literal endpoint rejected: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "DELETE", "/items/5", "", goodHeaders)
	if len(violations) != 1 || violations[0].Endpoint != "DELETE /items/{id}" || violations[0].Rule != "undeclared_endpoint" || violations[0].Field != "" {
		t.Fatalf("undeclared method wrong: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "GET", "/missing/path", "", nil)
	if len(violations) != 1 || violations[0].Endpoint != "GET /missing/path" || violations[0].Rule != "undeclared_endpoint" {
		t.Fatalf("undeclared path wrong: %s", contractViolationSummary(violations))
	}
}

func TestContractParameterUnsupportedShapes(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/p": map[string]any{"get": map[string]any{
			"parameters": []any{
				map[string]any{"name": "filter", "in": "query", "style": "deepObject", "schema": map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string"}}}},
				map[string]any{"name": "nested", "in": "query", "schema": map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string"}}}},
			},
			"responses": map[string]any{},
		}}},
	}
	validator := contractCompileDoc(t, doc)
	violations := contractRequestViolations(validator, "GET", "/p?filter[a]=1", "", nil)
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "style") {
		t.Fatalf("unsupported style must be an anomaly: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "GET", "/p?nested[a]=1", "", nil)
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "object") {
		t.Fatalf("object parameter must be an anomaly: %s", contractViolationSummary(violations))
	}
}

func TestContractBodyAndContentType(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{
			"/b": map[string]any{"post": map[string]any{
				"requestBody": map[string]any{"required": true, "content": map[string]any{
					"application/json": map[string]any{"schema": map[string]any{
						"type": "object", "required": []any{"name"},
						"properties": map[string]any{"name": map[string]any{"type": "string"}},
					}},
				}},
				"responses": map[string]any{},
			}},
			"/wild": map[string]any{"post": map[string]any{
				"requestBody": map[string]any{"content": map[string]any{
					"application/*": map[string]any{"schema": map[string]any{"type": "object", "required": []any{"k"}, "properties": map[string]any{"k": map[string]any{"type": "string"}}}},
				}},
				"responses": map[string]any{},
			}},
			"/f": map[string]any{"put": map[string]any{
				"requestBody": map[string]any{"required": true, "content": map[string]any{
					"application/x-www-form-urlencoded": map[string]any{"schema": map[string]any{
						"type": "object", "required": []any{"count"},
						"properties": map[string]any{"count": map[string]any{"type": "integer", "minimum": 1}, "tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}},
					}},
				}},
				"responses": map[string]any{},
			}},
			"/xml": map[string]any{"post": map[string]any{
				"requestBody": map[string]any{"content": map[string]any{
					"application/xml": map[string]any{"schema": map[string]any{"type": "object"}},
				}},
				"responses": map[string]any{},
			}},
			"/nobody": map[string]any{"get": map[string]any{"responses": map[string]any{}}},
		},
	}
	validator := contractCompileDoc(t, doc)
	jsonHeader := map[string]string{"Content-Type": "application/json"}
	if violations := contractRequestViolations(validator, "POST", "/b", `{"name":"a"}`, jsonHeader); len(violations) != 0 {
		t.Fatalf("valid body rejected: %s", contractViolationSummary(violations))
	}
	if violations := contractRequestViolations(validator, "POST", "/b", `{"name":"a"}`, map[string]string{"Content-Type": "application/json; charset=utf-8"}); len(violations) != 0 {
		t.Fatalf("body with charset rejected: %s", contractViolationSummary(violations))
	}
	violations := contractRequestViolations(validator, "POST", "/b", `{}`, jsonHeader)
	if !contractHasViolation(violations, "body.name", "required") {
		t.Fatalf("required field missing: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "POST", "/b", `{"name":`, jsonHeader)
	if !contractHasViolation(violations, "body", "invalid_json") {
		t.Fatalf("invalid JSON not recorded: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "POST", "/b", `{"name":"a"}`, map[string]string{"Content-Type": "text/plain"})
	if !contractHasViolation(violations, "header.content-type", "content_type") {
		t.Fatalf("wrong content type not recorded: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "POST", "/b", `{"name":"a"}`, nil)
	if !contractHasViolation(violations, "header.content-type", "content_type") {
		t.Fatalf("missing content type not recorded: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "POST", "/b", "", jsonHeader)
	if !contractHasViolation(violations, "body", "required") {
		t.Fatalf("missing required body not recorded: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "POST", "/wild", `{"k":"v"}`, map[string]string{"Content-Type": "application/problem+json"})
	if len(violations) != 0 {
		t.Fatalf("wildcard media rejected: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "PUT", "/f", `count=2&tags=a&tags=b`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if len(violations) != 0 {
		t.Fatalf("valid form body rejected: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "PUT", "/f", `count=zero`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if !contractHasViolation(violations, "body.count", "type") {
		t.Fatalf("form type violation missing: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "POST", "/xml", `<r/>`, map[string]string{"Content-Type": "application/xml"})
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "unsupported media") {
		t.Fatalf("unsupported body media must be an anomaly: %s", contractViolationSummary(violations))
	}
	violations = contractRequestViolations(validator, "GET", "/nobody", `{"x":1}`, jsonHeader)
	if !contractHasViolation(violations, "body", "unexpected_body") {
		t.Fatalf("unexpected body not recorded: %s", contractViolationSummary(violations))
	}
}

func TestContractBodyReplayAndLimits(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{
			"/b": map[string]any{"post": map[string]any{
				"requestBody": map[string]any{"required": true, "content": map[string]any{
					"application/json": map[string]any{"schema": map[string]any{
						"type": "object", "required": []any{"name"},
						"properties": map[string]any{"name": map[string]any{"type": "string"}},
					}},
				}},
				"responses": map[string]any{},
			}},
			"/many": map[string]any{"post": map[string]any{
				"requestBody": map[string]any{"required": true, "content": map[string]any{
					"application/json": map[string]any{"schema": contractRequiredMany(40)},
				}},
				"responses": map[string]any{},
			}},
			"/unique": map[string]any{"post": map[string]any{
				"requestBody": map[string]any{"required": true, "content": map[string]any{
					"application/json": map[string]any{"schema": map[string]any{"type": "array", "uniqueItems": true}},
				}},
				"responses": map[string]any{},
			}},
			"/q": map[string]any{"get": map[string]any{"responses": map[string]any{}}},
		},
	}
	validator := contractCompileDoc(t, doc)
	jsonHeader := map[string]string{"Content-Type": "application/json"}
	body := `{"name":"kept"}`
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://example.test/b", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if violations := validator.observeRequest(r).Violations; len(violations) != 0 {
		t.Fatalf("valid body rejected: %s", contractViolationSummary(violations))
	}
	forwarded, e := io.ReadAll(r.Body)
	if e != nil || string(forwarded) != body {
		t.Fatalf("request body was not replayed intact: %q %v", forwarded, e)
	}
	// Oversized bodies restore every byte and fail closed as an anomaly.
	oversized := `{"name":"` + strings.Repeat("a", contractValidateBodyBytes) + `"}`
	r = httptest.NewRequestWithContext(context.Background(), "POST", "http://example.test/b", strings.NewReader(oversized))
	r.Header.Set("Content-Type", "application/json")
	violations := validator.observeRequest(r).Violations
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "size") {
		t.Fatalf("oversized body not an anomaly: %s", contractViolationSummary(violations))
	}
	forwarded, e = io.ReadAll(r.Body)
	if e != nil || len(forwarded) != len(oversized) {
		t.Fatalf("oversized body replay length %d want %d (%v)", len(forwarded), len(oversized), e)
	}
	// Deep JSON fails closed as an anomaly.
	deep := strings.Repeat("[", contractValidateJSONDepth+2) + "1" + strings.Repeat("]", contractValidateJSONDepth+2)
	violations = contractRequestViolations(validator, "POST", "/b", deep, jsonHeader)
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "depth") {
		t.Fatalf("deep JSON not an anomaly: %s", contractViolationSummary(violations))
	}
	// Too many JSON values fails closed as an anomaly.
	many := "[" + strings.Repeat("1,", contractValidateJSONNodes) + "1]"
	violations = contractRequestViolations(validator, "POST", "/b", many, jsonHeader)
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "value") {
		t.Fatalf("large JSON not an anomaly: %s", contractViolationSummary(violations))
	}
	// The violation cap ends in an anomaly in the last allowed slot.
	violations = contractRequestViolations(validator, "POST", "/many", `{}`, jsonHeader)
	if len(violations) != contractValidateViolations || violations[len(violations)-1].Rule != "anomaly" || !strings.Contains(violations[len(violations)-1].Detail, "violation limit") {
		t.Fatalf("violation cap wrong (%d): %s", len(violations), contractViolationSummary(violations))
	}
	// uniqueItems on an oversized array fails closed instead of quadratic work.
	uniqueItems := make([]int, contractValidateListItems+1)
	for i := range uniqueItems {
		uniqueItems[i] = i
	}
	raw, e := json.Marshal(uniqueItems)
	if e != nil {
		t.Fatal(e)
	}
	violations = contractRequestViolations(validator, "POST", "/unique", string(raw), jsonHeader)
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "uniqueItems") {
		t.Fatalf("uniqueItems limit not an anomaly: %s", contractViolationSummary(violations))
	}
	// Query length and value-count bounds fail closed as anomalies.
	violations = contractRequestViolations(validator, "GET", "/q?x="+strings.Repeat("a", contractValidateQueryBytes), "", nil)
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "query length") {
		t.Fatalf("query length limit not an anomaly: %s", contractViolationSummary(violations))
	}
	parts := make([]string, 0, contractValidateQueryValues+1)
	for i := 0; i < contractValidateQueryValues+1; i++ {
		parts = append(parts, fmt.Sprintf("p%d=1", i))
	}
	violations = contractRequestViolations(validator, "GET", "/q?"+strings.Join(parts, "&"), "", nil)
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "query value") {
		t.Fatalf("query value limit not an anomaly: %s", contractViolationSummary(violations))
	}
}

func contractRequiredMany(count int) map[string]any {
	required := make([]any, 0, count)
	properties := map[string]any{}
	for i := 0; i < count; i++ {
		name := fmt.Sprintf("f%d", i)
		required = append(required, name)
		properties[name] = map[string]any{"type": "string"}
	}
	return map[string]any{"type": "object", "required": required, "properties": properties}
}

func TestContractValidationStepLimit(t *testing.T) {
	t.Parallel()
	// A binary tree of allOf branches validates one small value many times;
	// the shared step budget must stop it as an anomaly.
	leaf := map[string]any{"type": "integer"}
	tree := leaf
	for i := 0; i < 13; i++ {
		tree = map[string]any{"allOf": []any{tree, tree}}
	}
	validator := contractCompileDoc(t, contractValueDoc(tree))
	violations := contractRequestViolations(validator, "POST", "/t", `{"v":1}`, map[string]string{"Content-Type": "application/json"})
	if len(violations) != 1 || violations[0].Rule != "anomaly" || !strings.Contains(violations[0].Detail, "step") {
		t.Fatalf("step limit not an anomaly: %s", contractViolationSummary(violations))
	}
}

func TestContractCleanText(t *testing.T) {
	t.Parallel()
	cleaned := contractCleanText("a\x00b\nc\xff", 64)
	if strings.ContainsAny(cleaned, "\x00\n") || !strings.HasPrefix(cleaned, "a?b?c") {
		t.Fatalf("clean text kept control bytes: %q", cleaned)
	}
	if got := contractCleanText(strings.Repeat("x", 20), 5); got != "xxxxx" {
		t.Fatalf("clean text did not bound length: %q", got)
	}
}
