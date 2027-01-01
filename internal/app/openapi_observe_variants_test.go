package app

import (
	"strings"
	"testing"
)

// Regression tests for the Observe-stage API contract validation variants in
// #785: repeated scalar parameter values, duplicate form body keys and exact
// multipleOf checks for values beyond the float64 range.

func TestContractRepeatedScalarParameterValidatesEveryValue(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/c": map[string]any{"get": map[string]any{
			"parameters": []any{
				map[string]any{"name": "session", "in": "cookie", "schema": map[string]any{"type": "string", "pattern": "^[a-z]+$"}},
				map[string]any{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "maximum": 5}},
			},
			"responses": map[string]any{},
		}}},
	}
	validator := contractCompileDoc(t, doc)
	for _, cookie := range []string{"session=abc; session=ABC", "session=ABC; session=abc"} {
		violations := contractRequestViolations(validator, "GET", "/c?limit=3", "", map[string]string{"Cookie": cookie})
		if !contractHasViolation(violations, "cookie.session", "pattern") {
			t.Fatalf("cookie %q did not record pattern: %s", cookie, contractViolationSummary(violations))
		}
	}
	if violations := contractRequestViolations(validator, "GET", "/c?limit=3", "", map[string]string{"Cookie": "session=abc; session=def"}); len(violations) != 0 {
		t.Fatalf("valid repeated scalar cookie rejected: %s", contractViolationSummary(violations))
	}
	violations := contractRequestViolations(validator, "GET", "/c?limit=3&limit=99", "", map[string]string{"Cookie": "session=abc"})
	if !contractHasViolation(violations, "query.limit", "maximum") {
		t.Fatalf("later repeated scalar query value not validated: %s", contractViolationSummary(violations))
	}
	if violations := contractRequestViolations(validator, "GET", "/c?limit=3&limit=4", "", map[string]string{"Cookie": "session=abc"}); len(violations) != 0 {
		t.Fatalf("valid repeated scalar query rejected: %s", contractViolationSummary(violations))
	}
}

func TestContractDuplicateFormKeysRejected(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/f": map[string]any{"put": map[string]any{
			"requestBody": map[string]any{"required": true, "content": map[string]any{
				"application/x-www-form-urlencoded": map[string]any{"schema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"count": map[string]any{"type": "integer", "maximum": 5},
						"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
				}},
			}},
			"responses": map[string]any{},
		}}},
	}
	validator := contractCompileDoc(t, doc)
	formHeader := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for _, body := range []string{"count=5&count=99", "count=5&count=3"} {
		violations := contractRequestViolations(validator, "PUT", "/f", body, formHeader)
		if !contractHasViolation(violations, "body", "invalid_form") {
			t.Fatalf("duplicate form key %s not rejected: %s", body, contractViolationSummary(violations))
		}
	}
	if violations := contractRequestViolations(validator, "PUT", "/f", "count=2&tags=a&tags=b", formHeader); len(violations) != 0 {
		t.Fatalf("repeated array form key rejected: %s", contractViolationSummary(violations))
	}
}

func TestContractExactMultipleOfBeyondFloat64Range(t *testing.T) {
	t.Parallel()
	jsonHeader := map[string]string{"Content-Type": "application/json"}
	cases := []struct {
		name   string
		schema map[string]any
		body   string
		rule   string
	}{
		{"saturated exponent not multiple", map[string]any{"multipleOf": 3}, `{"v":1e2000000000}`, "multipleOf"},
		{"saturated exponent multiple", map[string]any{"multipleOf": 3}, `{"v":3e2000000000}`, ""},
		{"saturated exponent even multiple", map[string]any{"multipleOf": 2}, `{"v":1e2000000000}`, ""},
		{"positive exponent beyond range not multiple", map[string]any{"multipleOf": 3}, `{"v":2e308}`, "multipleOf"},
		{"fractional beyond range fraction not multiple", map[string]any{"multipleOf": 2}, `{"v":` + bigFraction() + `}`, "multipleOf"},
		{"fractional beyond range half multiple", map[string]any{"multipleOf": 0.5}, `{"v":` + bigFraction() + `}`, ""},
		{"in range multipleOf still checked", map[string]any{"multipleOf": 2}, `{"v":3}`, "multipleOf"},
		{"in range multipleOf valid", map[string]any{"multipleOf": 2}, `{"v":4}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			validator := contractCompileDoc(t, contractValueDoc(tc.schema))
			violations := contractRequestViolations(validator, "POST", "/t", tc.body, jsonHeader)
			if tc.rule == "" {
				if len(violations) != 0 {
					t.Fatalf("unexpected violations: %s", contractViolationSummary(violations))
				}
				return
			}
			if !contractHasViolation(violations, "body.v", tc.rule) {
				t.Fatalf("%s did not record %s: %s", tc.body, tc.rule, contractViolationSummary(violations))
			}
		})
	}
}

// bigFraction is an exact decimal beyond the float64 range with a fractional
// part: 2 * 10^308 + 0.5.
func bigFraction() string {
	return "2" + strings.Repeat("0", 308) + ".5"
}
