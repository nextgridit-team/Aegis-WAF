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
