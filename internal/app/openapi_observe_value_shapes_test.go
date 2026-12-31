package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// Regression tests for Observe-stage API contract validation value shapes:
// number values that convert to zero under float64 are judged on their exact
// decimal, across body, parameter and form values, and every repeated scalar
// header line is validated on its own, as query and cookie values already are.

func TestContractExtremeNumberValuesValidatedExactly(t *testing.T) {
	t.Parallel()
	jsonHeader := map[string]string{"Content-Type": "application/json"}
	cases := []struct {
		name     string
		schema   map[string]any
		body     string
		wantRule string
	}{
		{"maximum violated by tiny positive", map[string]any{"type": "number", "maximum": 0}, `{"v":1e-400}`, "maximum"},
		{"exclusiveMinimum satisfied by tiny positive", map[string]any{"type": "number", "exclusiveMinimum": 0}, `{"v":1e-400}`, ""},
		{"minimum violated by tiny negative", map[string]any{"type": "number", "minimum": 0}, `{"v":-1e-400}`, "minimum"},
		{"maximum satisfied by tiny negative", map[string]any{"type": "number", "maximum": 0}, `{"v":-1e-400}`, ""},
		{"multipleOf violated typeless", map[string]any{"multipleOf": 0.5}, `{"v":1e-400}`, "multipleOf"},
		{"multipleOf violated typed", map[string]any{"type": "number", "multipleOf": 0.5}, `{"v":1e-400}`, "multipleOf"},
		{"multipleOf violated at saturated exponent", map[string]any{"multipleOf": 3}, `{"v":1e-2000000000}`, "multipleOf"},
		{"enum mismatch", map[string]any{"enum": []any{0, 1}}, `{"v":1e-400}`, "enum"},
		{"const mismatch", map[string]any{"const": 0}, `{"v":1e-400}`, "const"},
		{"uniqueItems keeps distinct values", map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "number"}}, `{"v":[0,1e-400]}`, ""},
		{"uniqueItems keeps distinct tiny values", map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "number"}}, `{"v":[1e-400,2e-400]}`, ""},
		{"zero still satisfies maximum", map[string]any{"type": "number", "maximum": 0}, `{"v":0}`, ""},
		{"enum zero still matches", map[string]any{"enum": []any{0, 1}}, `{"v":0}`, ""},
		{"enum exact tiny value matches", map[string]any{"enum": []any{json.Number("1e-400"), 1}}, `{"v":1e-400}`, ""},
		{"type number still matches tiny value", map[string]any{"type": "number"}, `{"v":1e-400}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			validator := contractCompileDoc(t, contractValueDoc(tc.schema))
			violations := contractRequestViolations(validator, "POST", "/t", tc.body, jsonHeader)
			if tc.wantRule == "" {
				if len(violations) != 0 {
					t.Fatalf("unexpected violations: %s", contractViolationSummary(violations))
				}
				return
			}
			if !contractHasViolation(violations, "body.v", tc.wantRule) {
				t.Fatalf("%s did not record %s: %s", tc.body, tc.wantRule, contractViolationSummary(violations))
			}
		})
	}
}

func TestContractExtremeParameterNumbersValidatedExactly(t *testing.T) {
	t.Parallel()
	queryDoc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/q": map[string]any{"get": map[string]any{
			"parameters": []any{
				map[string]any{"name": "v", "in": "query", "schema": map[string]any{"type": "number", "maximum": 0}},
			},
			"responses": map[string]any{},
		}}},
	}
	validator := contractCompileDoc(t, queryDoc)
	violations := contractRequestViolations(validator, "GET", "/q?v=1e-400", "", nil)
	if !contractHasViolation(violations, "query.v", "maximum") {
		t.Fatalf("query tiny value not validated: %s", contractViolationSummary(violations))
	}
	if violations := contractRequestViolations(validator, "GET", "/q?v=0", "", nil); len(violations) != 0 {
		t.Fatalf("query zero rejected: %s", contractViolationSummary(violations))
	}

	formDoc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/f": map[string]any{"put": map[string]any{
			"requestBody": map[string]any{"required": true, "content": map[string]any{
				"application/x-www-form-urlencoded": map[string]any{"schema": map[string]any{
					"type":       "object",
					"properties": map[string]any{"v": map[string]any{"type": "number", "exclusiveMinimum": 0}},
				}},
			}},
			"responses": map[string]any{},
		}}},
	}
	formValidator := contractCompileDoc(t, formDoc)
	formHeader := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if violations := contractRequestViolations(formValidator, "PUT", "/f", "v=1e-400", formHeader); len(violations) != 0 {
		t.Fatalf("form tiny value rejected: %s", contractViolationSummary(violations))
	}
	if violations := contractRequestViolations(formValidator, "PUT", "/f", "v=5", formHeader); len(violations) != 0 {
		t.Fatalf("form valid value rejected: %s", contractViolationSummary(violations))
	}
}

func TestContractRepeatedScalarHeaderValidatedEveryValue(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/h": map[string]any{"get": map[string]any{
			"parameters": []any{
				map[string]any{"name": "X-Token", "in": "header", "schema": map[string]any{"type": "string", "pattern": "^[a-z]+$"}},
				map[string]any{"name": "X-Code", "in": "header", "schema": map[string]any{"type": "string", "minLength": 2}},
				map[string]any{"name": "X-Ratio", "in": "header", "schema": map[string]any{"type": "number", "maximum": 0}},
			},
			"responses": map[string]any{},
		}}},
	}
	validator := contractCompileDoc(t, doc)
	request := func(set func(header map[string][]string)) []contractViolation {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://example.test/h", nil)
		set(r.Header)
		return validator.observeRequest(r).Violations
	}
	if violations := request(func(header map[string][]string) {
		header["X-Token"] = []string{"abc", "def"}
	}); len(violations) != 0 {
		t.Fatalf("individually valid header values rejected: %s", contractViolationSummary(violations))
	}
	if violations := request(func(header map[string][]string) {
		header["X-Token"] = []string{"abc", "DEF"}
	}); !contractHasViolation(violations, "header.X-Token", "pattern") {
		t.Fatalf("later header value not validated: %s", contractViolationSummary(violations))
	}
	if violations := request(func(header map[string][]string) {
		header["X-Token"] = []string{"abc,def"}
	}); !contractHasViolation(violations, "header.X-Token", "pattern") {
		t.Fatalf("single joined header line not judged as written: %s", contractViolationSummary(violations))
	}
	if violations := request(func(header map[string][]string) {
		header["X-Code"] = []string{"ab", "c"}
	}); !contractHasViolation(violations, "header.X-Code", "minLength") {
		t.Fatalf("later header value escaping comma-tolerant schema: %s", contractViolationSummary(violations))
	}
	if violations := request(func(header map[string][]string) {
		header["X-Code"] = []string{"ab", "cd"}
	}); len(violations) != 0 {
		t.Fatalf("valid repeated header rejected: %s", contractViolationSummary(violations))
	}
	if violations := request(func(header map[string][]string) {
		header["X-Ratio"] = []string{"1e-400"}
	}); !contractHasViolation(violations, "header.X-Ratio", "maximum") {
		t.Fatalf("header number not judged on exact value: %s", contractViolationSummary(violations))
	}
	if violations := request(func(header map[string][]string) {
		header["X-Ratio"] = []string{"0"}
	}); len(violations) != 0 {
		t.Fatalf("valid header number rejected: %s", contractViolationSummary(violations))
	}
}
