package app

import "testing"

// Regression tests for the Observe-stage API contract validation variants in
// #495: a request shape the application may read differently from the
// validator must record its violation instead of passing as conforming.

func TestContractDuplicateJSONKeysRejected(t *testing.T) {
	t.Parallel()
	validator := contractCompileDoc(t, contractValueDoc(map[string]any{"type": "integer", "maximum": 5}))
	jsonHeader := map[string]string{"Content-Type": "application/json"}
	for _, body := range []string{
		`{"v":99,"v":5}`,
		`{"v":5,"v":99}`,
		`{"v":5,"nested":{"a":1,"a":2}}`,
	} {
		violations := contractRequestViolations(validator, "POST", "/t", body, jsonHeader)
		if !contractHasViolation(violations, "body", "invalid_json") {
			t.Fatalf("duplicate-key body %s not rejected: %s", body, contractViolationSummary(violations))
		}
	}
	for _, body := range []string{`{"v":5}`, `{"v":5,"other":1}`} {
		if violations := contractRequestViolations(validator, "POST", "/t", body, jsonHeader); len(violations) != 0 {
			t.Fatalf("unique-key body %s rejected: %s", body, contractViolationSummary(violations))
		}
	}
}

func TestContractBracketDotQueryFormsNotPresence(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/flags": map[string]any{"get": map[string]any{
			"parameters": []any{
				map[string]any{"name": "flag", "in": "query", "required": true, "schema": map[string]any{"type": "string"}},
				map[string]any{"name": "opt", "in": "query", "schema": map[string]any{"type": "string"}},
				map[string]any{"name": "count", "in": "query", "schema": map[string]any{"type": "integer"}},
			},
			"responses": map[string]any{},
		}}},
	}
	validator := contractCompileDoc(t, doc)
	for _, target := range []string{"/flags?flag[x]=1", "/flags?flag.a=1"} {
		violations := contractRequestViolations(validator, "GET", target, "", nil)
		if !contractHasViolation(violations, "query.flag", "required") {
			t.Fatalf("%s did not leave the required parameter missing: %s", target, contractViolationSummary(violations))
		}
	}
	for _, target := range []string{"/flags?flag=ok&opt[x]=1&count[y]=1", "/flags?flag=ok&opt.a=1&count.b=1"} {
		if violations := contractRequestViolations(validator, "GET", target, "", nil); len(violations) != 0 {
			t.Fatalf("%s recorded a violation for an absent optional parameter: %s", target, contractViolationSummary(violations))
		}
	}
	if violations := contractRequestViolations(validator, "GET", "/flags?flag=ok", "", nil); len(violations) != 0 {
		t.Fatalf("plain required parameter rejected: %s", contractViolationSummary(violations))
	}
}

func TestContractPathTemplateRejectsEmptySegments(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{
			"/users/{userId}": map[string]any{"get": map[string]any{
				"parameters": []any{map[string]any{"name": "userId", "in": "path", "required": true, "schema": map[string]any{"type": "integer"}}},
				"responses":  map[string]any{},
			}},
			"/trail/": map[string]any{"get": map[string]any{"responses": map[string]any{}}},
		},
	}
	validator := contractCompileDoc(t, doc)
	for _, target := range []string{"/users/", "/users//"} {
		violations := contractRequestViolations(validator, "GET", target, "", nil)
		if !contractHasViolation(violations, "", "undeclared_endpoint") {
			t.Fatalf("%s matched a template with an empty segment: %s", target, contractViolationSummary(violations))
		}
	}
	if violations := contractRequestViolations(validator, "GET", "/users/42", "", nil); len(violations) != 0 {
		t.Fatalf("valid path parameter rejected: %s", contractViolationSummary(violations))
	}
	if violations := contractRequestViolations(validator, "GET", "/trail/", "", nil); len(violations) != 0 {
		t.Fatalf("declared trailing-slash path rejected: %s", contractViolationSummary(violations))
	}
}

func TestContractCookieArrayValidatesEveryValue(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{"/c": map[string]any{"get": map[string]any{
			"parameters": []any{
				map[string]any{"name": "ids", "in": "cookie", "schema": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}},
				map[string]any{"name": "session", "in": "cookie", "schema": map[string]any{"type": "string", "pattern": "^[a-z]+$"}},
			},
			"responses": map[string]any{},
		}}},
	}
	validator := contractCompileDoc(t, doc)
	if violations := contractRequestViolations(validator, "GET", "/c", "", map[string]string{"Cookie": "ids=1; ids=2; session=abc"}); len(violations) != 0 {
		t.Fatalf("valid repeated cookie rejected: %s", contractViolationSummary(violations))
	}
	violations := contractRequestViolations(validator, "GET", "/c", "", map[string]string{"Cookie": "ids=1; ids=bad; session=abc"})
	if !contractHasViolation(violations, "cookie.ids", "type") {
		t.Fatalf("later cookie array value not validated: %s", contractViolationSummary(violations))
	}
}

func TestContractIntegerRangeWithoutFormat(t *testing.T) {
	t.Parallel()
	validator := contractCompileDoc(t, contractValueDoc(map[string]any{"type": "integer"}))
	jsonHeader := map[string]string{"Content-Type": "application/json"}
	for _, body := range []string{`{"v":9223372036854775808}`, `{"v":-9223372036854775809}`} {
		violations := contractRequestViolations(validator, "POST", "/t", body, jsonHeader)
		if !contractHasViolation(violations, "body.v", "type") {
			t.Fatalf("%s treated as an integer: %s", body, contractViolationSummary(violations))
		}
	}
	for _, body := range []string{`{"v":9223372036854775807}`, `{"v":-9223372036854775808}`, `{"v":1.0}`, `{"v":1e2}`} {
		if violations := contractRequestViolations(validator, "POST", "/t", body, jsonHeader); len(violations) != 0 {
			t.Fatalf("%s rejected as an integer: %s", body, contractViolationSummary(violations))
		}
	}
}

func TestContractIntegerBeyondFloat64Range(t *testing.T) {
	t.Parallel()
	jsonHeader := map[string]string{"Content-Type": "application/json"}
	cases := []struct {
		name   string
		schema map[string]any
		body   string
		rule   string
	}{
		{"int64 overflow", map[string]any{"type": "integer", "format": "int64"}, `{"v":1e400}`, "format"},
		{"int64 negative overflow", map[string]any{"type": "integer", "format": "int64"}, `{"v":-1e400}`, "format"},
		{"int32 overflow", map[string]any{"type": "integer", "format": "int32"}, `{"v":1e400}`, "format"},
		{"int64 overflow with maximum", map[string]any{"type": "integer", "format": "int64", "maximum": 5}, `{"v":1e400}`, "maximum"},
		{"int32 overflow with maximum", map[string]any{"type": "integer", "format": "int32", "maximum": 5}, `{"v":1e400}`, "maximum"},
		{"int64 negative overflow with minimum", map[string]any{"type": "integer", "format": "int64", "minimum": 0}, `{"v":-1e400}`, "minimum"},
		{"int64 extreme exponent", map[string]any{"type": "integer", "format": "int64"}, `{"v":1e1000000000}`, "format"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			validator := contractCompileDoc(t, contractValueDoc(tc.schema))
			violations := contractRequestViolations(validator, "POST", "/t", tc.body, jsonHeader)
			if !contractHasViolation(violations, "body.v", tc.rule) {
				t.Fatalf("%s did not record %s: %s", tc.body, tc.rule, contractViolationSummary(violations))
			}
		})
	}
}

func TestContractExactIntegerSpellings(t *testing.T) {
	t.Parallel()
	jsonHeader := map[string]string{"Content-Type": "application/json"}
	int64Validator := contractCompileDoc(t, contractValueDoc(map[string]any{"type": "integer", "format": "int64"}))
	for _, body := range []string{
		`{"v":9223372036854775807.0}`,
		`{"v":-9223372036854775808.0}`,
		`{"v":9.223372036854775807e18}`,
		`{"v":1.0}`,
		`{"v":1e2}`,
	} {
		if violations := contractRequestViolations(int64Validator, "POST", "/t", body, jsonHeader); len(violations) != 0 {
			t.Fatalf("exact int64 spelling %s rejected: %s", body, contractViolationSummary(violations))
		}
	}
	for _, body := range []string{`{"v":9223372036854775808.0}`, `{"v":-9223372036854775809.0}`} {
		violations := contractRequestViolations(int64Validator, "POST", "/t", body, jsonHeader)
		if !contractHasViolation(violations, "body.v", "format") {
			t.Fatalf("out-of-range int64 spelling %s not refused: %s", body, contractViolationSummary(violations))
		}
	}
	int32Validator := contractCompileDoc(t, contractValueDoc(map[string]any{"type": "integer", "format": "int32"}))
	for _, body := range []string{`{"v":2147483647.0}`, `{"v":-2147483648.0}`} {
		if violations := contractRequestViolations(int32Validator, "POST", "/t", body, jsonHeader); len(violations) != 0 {
			t.Fatalf("exact int32 spelling %s rejected: %s", body, contractViolationSummary(violations))
		}
	}
	for _, body := range []string{`{"v":2147483648.0}`, `{"v":-2147483649.0}`} {
		violations := contractRequestViolations(int32Validator, "POST", "/t", body, jsonHeader)
		if !contractHasViolation(violations, "body.v", "format") {
			t.Fatalf("out-of-range int32 spelling %s not refused: %s", body, contractViolationSummary(violations))
		}
	}
}
