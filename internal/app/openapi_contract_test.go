package app

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Parser unit tests for the API-contract import (#237 stage 1). They exercise
// parseContractDocument directly: the same strict, bounded parse the import
// route applies, without a database.

func contractFixtureJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, e := os.ReadFile("testdata/" + name)
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if e = json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	return doc
}

func TestParseContractDocument30(t *testing.T) {
	t.Parallel()

	_, endpoints, e := parseContractDocument(contractFixtureJSON(t, "contract-openapi30.json"))
	if e != nil {
		t.Fatal(e)
	}
	want := []contractEndpoint{
		{Method: "GET", Path: "/pets", Parameters: []contractParam{
			{Name: "limit", In: "query", Required: false},
			{Name: "tag", In: "query", Required: false},
		}},
		{Method: "POST", Path: "/pets", ContentTypes: []string{"application/json", "application/xml"}},
		{Method: "DELETE", Path: "/pets/{petId}", Parameters: []contractParam{
			{Name: "petId", In: "path", Required: true},
		}},
		{Method: "GET", Path: "/pets/{petId}", Parameters: []contractParam{
			{Name: "petId", In: "path", Required: true},
		}},
		{Method: "GET", Path: "/users/{userId}/orders", Parameters: []contractParam{
			{Name: "since", In: "query", Required: false},
			{Name: "userId", In: "path", Required: true},
		}},
	}
	if len(endpoints) != len(want) {
		t.Fatalf("got %d endpoints want %d: %+v", len(endpoints), len(want), endpoints)
	}
	for i, e := range endpoints {
		if !reflect.DeepEqual(e, want[i]) {
			t.Fatalf("endpoint %d: got %+v want %+v", i, e, want[i])
		}
	}
}

func TestParseContractDocument31YAML(t *testing.T) {
	t.Parallel()

	raw, e := os.ReadFile("testdata/contract-openapi31.yaml")
	if e != nil {
		t.Fatal(e)
	}
	_, endpoints, e := parseContractDocument(string(raw))
	if e != nil {
		t.Fatal(e)
	}
	want := []contractEndpoint{
		{Method: "GET", Path: "/orders", Parameters: []contractParam{
			{Name: "sort", In: "query", Required: false},
		}},
		{Method: "POST", Path: "/orders", ContentTypes: []string{"application/json"}},
		{Method: "GET", Path: "/orders/{id}", Parameters: []contractParam{
			{Name: "id", In: "path", Required: true},
		}},
		{Method: "PATCH", Path: "/orders/{id}", Parameters: []contractParam{
			{Name: "id", In: "path", Required: true},
		}},
		{Method: "GET", Path: "/status"},
	}
	if len(endpoints) != len(want) {
		t.Fatalf("got %d endpoints want %d: %+v", len(endpoints), len(want), endpoints)
	}
	for i, e := range endpoints {
		if !reflect.DeepEqual(e, want[i]) {
			t.Fatalf("endpoint %d: got %+v want %+v", i, e, want[i])
		}
	}
}

func TestParseContractDocumentRefusals(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  any
		want string
	}{
		{"nil document", nil, "document is required"},
		{"number document", 42, "must be an OpenAPI object"},
		{"array document", []any{1}, "must be an OpenAPI object"},
		{"yaml scalar", "just a string", "must be an object"},
		{"malformed yaml", "openapi: [unclosed", "valid YAML"},
		{"missing version", map[string]any{"paths": map[string]any{}}, "openapi field"},
		{"non-string version", map[string]any{"openapi": 3.1, "paths": map[string]any{}}, "openapi field"},
		{"swagger 2", map[string]any{"swagger": "2.0", "paths": map[string]any{}}, "only OpenAPI 3.0 and 3.1"},
		{"missing paths", map[string]any{"openapi": "3.0.0"}, "paths object is required"},
		{"paths not object", map[string]any{"openapi": "3.0.0", "paths": []any{}}, "paths object is required"},
		{"path without slash", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"pets": map[string]any{"get": map[string]any{}},
		}}, "must start with a slash"},
		{"path item not object", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": "nope",
		}}, "path item must be an object"},
		{"operation not object", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": map[string]any{"get": "nope"},
		}}, "operation must be an object"},
		{"parameters not array", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": map[string]any{"get": map[string]any{"parameters": "nope"}},
		}}, "parameters must be an array"},
		{"parameter not object", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": map[string]any{"get": map[string]any{"parameters": []any{"nope"}}},
		}}, "parameter must be an object"},
		{"bad parameter location", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": map[string]any{"get": map[string]any{"parameters": []any{
				map[string]any{"name": "x", "in": "body"},
			}}},
		}}, "parameter location"},
		{"empty parameter name", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": map[string]any{"get": map[string]any{"parameters": []any{
				map[string]any{"name": "", "in": "query"},
			}}},
		}}, "parameter name"},
		{"external url ref", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": map[string]any{"get": map[string]any{"parameters": []any{
				map[string]any{"$ref": "https://evil.test/x.yaml#/P"},
			}}},
		}}, "external references are not allowed"},
		{"external file ref", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": map[string]any{"get": map[string]any{"parameters": []any{
				map[string]any{"$ref": "other.yaml#/P"},
			}}},
		}}, "external references are not allowed"},
		{"missing ref target", map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/pets": map[string]any{"get": map[string]any{"parameters": []any{
				map[string]any{"$ref": "#/components/parameters/nope"},
			}}},
		}}, "reference target"},
		{"cyclic ref", func() map[string]any {
			doc := map[string]any{"openapi": "3.0.0", "paths": map[string]any{}}
			doc["components"] = map[string]any{"parameters": map[string]any{
				"A": map[string]any{"$ref": "#/components/parameters/B"},
				"B": map[string]any{"$ref": "#/components/parameters/A"},
			}}
			paths, ok := doc["paths"].(map[string]any)
			if !ok {
				t.Fatal("paths must be an object")
			}
			paths["/pets"] = map[string]any{"get": map[string]any{"parameters": []any{
				map[string]any{"$ref": "#/components/parameters/A"},
			}}}
			return doc
		}(), "nested too deeply or cyclic"},
		{"too many parameters", func() map[string]any {
			params := []any{}
			for i := 0; i < contractMaxParameters+1; i++ {
				params = append(params, map[string]any{"name": fmt.Sprintf("p%d", i), "in": "query"})
			}
			return map[string]any{"openapi": "3.0.0", "paths": map[string]any{
				"/pets": map[string]any{"get": map[string]any{"parameters": params}},
			}}
		}(), "too many parameters"},
		{"too many paths", func() map[string]any {
			paths := map[string]any{}
			for i := 0; i < contractMaxPaths+1; i++ {
				paths[fmt.Sprintf("/p%d", i)] = map[string]any{"get": map[string]any{}}
			}
			return map[string]any{"openapi": "3.0.0", "paths": paths}
		}(), "too many paths"},
		{"too many content types", func() map[string]any {
			content := map[string]any{}
			for i := 0; i < contractMaxContentTypes+1; i++ {
				content[fmt.Sprintf("type%d/subtype%d", i, i)] = map[string]any{}
			}
			return map[string]any{"openapi": "3.0.0", "paths": map[string]any{
				"/pets": map[string]any{"post": map[string]any{"requestBody": map[string]any{"content": content}}},
			}}
		}(), "too many content types"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, e := parseContractDocument(c.raw)
			if e == nil {
				t.Fatal("expected a refusal")
			}
			if !strings.Contains(e.Error(), c.want) {
				t.Fatalf("error %q does not name %q", e.Error(), c.want)
			}
		})
	}
}

func TestParseContractDocumentNULRejected(t *testing.T) {
	t.Parallel()

	doc := map[string]any{"openapi": "3.0.0", "paths": map[string]any{
		"/pets": map[string]any{"get": map[string]any{"summary": "has \x00 inside"}},
	}}
	_, _, e := parseContractDocument(doc)
	if e == nil {
		t.Fatal("expected a refusal")
	}
	if !strings.Contains(e.Error(), "NUL") {
		t.Fatalf("error %q does not name NUL", e.Error())
	}
}

func TestParseContractDocumentCountsEndsWithoutOperations(t *testing.T) {
	t.Parallel()

	// A paths entry with no HTTP methods contributes no endpoint and is
	// legal (extension-only path items exist in the wild).
	_, endpoints, e := parseContractDocument(map[string]any{
		"openapi": "3.0.0",
		"paths":   map[string]any{"/telemetry": map[string]any{"x-internal": true}},
	})
	if e != nil {
		t.Fatal(e)
	}
	if len(endpoints) != 0 {
		t.Fatalf("got %d endpoints want 0", len(endpoints))
	}
}

func TestParseContractDocumentRejectsYAMLAnchors(t *testing.T) {
	t.Parallel()

	// The nested-anchor shape from the round-1 review: every level
	// references the previous one twice, so storing the document expands
	// the last anchor 2^10 times. The whole text fits in a kilobyte.
	var bomb strings.Builder
	bomb.WriteString("openapi: 3.0.0\npaths: {}\n")
	bomb.WriteString("x-level-0: &a0\n  blob: \"0123456789abcdef0123456789abcdef\"\n")
	for level := 1; level <= 10; level++ {
		fmt.Fprintf(&bomb, "x-level-%d: &a%d\n  left: *a%d\n  right: *a%d\n",
			level, level, level-1, level-1)
	}

	// Anchored scalars amplify the same way: one large string referenced
	// from many alias positions. A value-tree check cannot see string
	// sharing, so this is the shape the syntax-level refusal must catch.
	var scalar strings.Builder
	scalar.WriteString("openapi: 3.0.0\npaths: {}\n")
	fmt.Fprintf(&scalar, "x-big: &big \"%s\"\n", strings.Repeat("s", 4096))
	for ref := 0; ref < 100; ref++ {
		fmt.Fprintf(&scalar, "x-ref-%03d: *big\n", ref)
	}

	cases := []struct {
		name string
		text string
	}{
		{"nested anchor bomb", bomb.String()},
		{"anchored scalar referenced many times", scalar.String()},
		{"anchor without any alias", "openapi: 3.0.0\npaths: {}\nx-unused: &unused\n  k: v\n"},
		{"merge key", "x-base: &base\n  shared: value\nx-merged:\n  <<: *base\n  own: true\n"},
	}
	for _, c := range cases {
		_, _, e := parseContractDocument(c.text)
		if e == nil {
			t.Fatalf("%s: expected a refusal", c.name)
		}
		if !strings.Contains(e.Error(), "anchors or aliases") {
			t.Fatalf("%s: error %q does not name anchors or aliases", c.name, e.Error())
		}
	}
}

func TestParseContractDocumentStoredSizeCap(t *testing.T) {
	t.Parallel()

	// The stored-document cap backs the parser up against any decode path
	// that lets small inputs expand at storage time. This document is
	// larger than the cap but uses no aliases, so only the cap can refuse
	// it.
	pad := make([]any, 0, 2200)
	for i := 0; i < 2200; i++ {
		pad = append(pad, strings.Repeat("x", 8192))
	}
	_, _, e := parseContractDocument(map[string]any{
		"openapi": "3.0.0",
		"paths":   map[string]any{},
		"x-pad":   pad,
	})
	if e == nil {
		t.Fatal("expected a refusal")
	}
	if !strings.Contains(e.Error(), "too large") {
		t.Fatalf("error %q does not name the size cap", e.Error())
	}
}
