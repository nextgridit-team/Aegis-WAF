package app

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Handler tests for the API-contract import (#237 stage 1): an application's
// OpenAPI document is stored versioned and audited on import, the derived
// endpoint inventory replaces wholesale, and the routes reuse the
// per-application scoping (#142) and agent-scope classification.

func contractSite(t *testing.T, c testAPI, name string) int64 {
	t.Helper()
	host := strings.ReplaceAll(strings.ToLower(name), " ", "-")
	return mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0,
		"name": name, "hostnames": []string{host + ".test"}, "upstream": "http://127.0.0.1:9", "enabled": true,
	}, 200))
}

func contractImport(t *testing.T, c testAPI, site int64, document any) map[string]any {
	t.Helper()
	var res map[string]any
	contractDecode(t, c.call("POST", fmt.Sprintf("/api/sites/%d/api-contract", site), map[string]any{"document": document}, 201), &res)
	return res
}

// contractDecode decodes a management API response, failing the test on a
// malformed body.
func contractDecode(t *testing.T, data []byte, v any) {
	t.Helper()
	if e := json.Unmarshal(data, v); e != nil {
		t.Fatal(e)
	}
}

// contractFloat reads a numeric response field, failing the test when the
// field is missing.
func contractFloat(t *testing.T, m map[string]any, key string) float64 {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("response missing numeric %q: %v", key, m)
	}
	return v
}

func TestAPIContractImportRoundTrip(t *testing.T) {
	t.Parallel()

	cfg, a, s := adminFixture(t)
	_ = cfg
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	site := contractSite(t, owner, "Contract app")

	res := contractImport(t, owner, site, contractFixtureJSON(t, "contract-openapi30.json"))
	if contractFloat(t, res, "id") == 0 {
		t.Fatalf("import returned no id: %v", res)
	}
	if int(contractFloat(t, res, "endpoints")) != 5 {
		t.Fatalf("import counted %v endpoints want 5", res["endpoints"])
	}

	// The inventory reads back exactly, ordered by path then method, with
	// parameters merged across path and operation levels.
	var list struct{ Endpoints []contractEndpoint }
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/endpoints", site), nil, 200), &list)
	want := []contractEndpoint{
		{Method: "GET", Path: "/pets", Parameters: []contractParam{
			{Name: "limit", In: "query", Required: false},
			{Name: "tag", In: "query", Required: false},
		}},
		{Method: "POST", Path: "/pets", ContentTypes: []string{"application/json", "application/xml"}},
		{Method: "DELETE", Path: "/pets/{petId}", Parameters: []contractParam{{Name: "petId", In: "path", Required: true}}},
		{Method: "GET", Path: "/pets/{petId}", Parameters: []contractParam{{Name: "petId", In: "path", Required: true}}},
		{Method: "GET", Path: "/users/{userId}/orders", Parameters: []contractParam{{Name: "since", In: "query", Required: false}, {Name: "userId", In: "path", Required: true}}},
	}
	if len(list.Endpoints) != len(want) {
		t.Fatalf("inventory has %d endpoints want %d: %+v", len(list.Endpoints), len(want), list.Endpoints)
	}
	for i, e := range list.Endpoints {
		if !reflect.DeepEqual(e, want[i]) {
			t.Fatalf("endpoint %d: got %+v want %+v", i, e, want[i])
		}
	}

	// The current contract summarizes the import.
	var current struct {
		ID        int64  `json:"id"`
		Endpoints int    `json:"endpoints"`
		Actor     string `json:"actor"`
	}
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract", site), nil, 200), &current)
	if current.ID == 0 || current.Endpoints != 5 || current.Actor != "owner-admin" {
		t.Fatalf("current contract summary wrong: %+v", current)
	}

	// The import is audited.
	if data := owner.call("GET", "/api/audit", nil, 200); !strings.Contains(string(data), "api_contract.imported") {
		t.Fatal("no api_contract.imported audit row")
	}

	// A second import replaces the inventory wholesale and versions the
	// document: the new summary id is higher, and only the new endpoints
	// remain.
	replacement := map[string]any{
		"openapi": "3.0.0",
		"paths": map[string]any{
			"/v2/only": map[string]any{"get": map[string]any{}},
		},
	}
	res2 := contractImport(t, owner, site, replacement)
	if int64(contractFloat(t, res2, "id")) <= int64(contractFloat(t, res, "id")) {
		t.Fatalf("second import id %v did not advance past %v", res2["id"], res["id"])
	}
	if int(contractFloat(t, res2, "endpoints")) != 1 {
		t.Fatalf("replacement counted %v endpoints want 1", res2["endpoints"])
	}
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/endpoints", site), nil, 200), &list)
	if len(list.Endpoints) != 1 || list.Endpoints[0].Path != "/v2/only" {
		t.Fatalf("inventory after replacement: %+v", list.Endpoints)
	}
	_ = a
}

func TestAPIContractImportYAML(t *testing.T) {
	t.Parallel()

	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	site := contractSite(t, owner, "Yaml app")

	raw := string(mustReadFile(t, "testdata/contract-openapi31.yaml"))
	res := contractImport(t, owner, site, raw)
	if int(contractFloat(t, res, "endpoints")) != 5 {
		t.Fatalf("yaml import counted %v endpoints want 5", res["endpoints"])
	}
	var list struct{ Endpoints []contractEndpoint }
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/endpoints", site), nil, 200), &list)
	if len(list.Endpoints) != 5 {
		t.Fatalf("yaml inventory has %d endpoints want 5", len(list.Endpoints))
	}
	found := false
	for _, e := range list.Endpoints {
		if e.Method == "GET" && e.Path == "/orders" && len(e.Parameters) == 1 && e.Parameters[0].Name == "sort" {
			found = true
		}
	}
	if !found {
		t.Fatalf("referenced query parameter not in inventory: %+v", list.Endpoints)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func TestAPIContractRefusals(t *testing.T) {
	t.Parallel()

	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	site := contractSite(t, owner, "Refusal app")

	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"missing document", map[string]any{}, "document is required"},
		{"null document", map[string]any{"document": nil}, "document is required"},
		{"scalar document", map[string]any{"document": 42}, "must be an OpenAPI object"},
		{"wrong version", map[string]any{"document": map[string]any{"openapi": "2.0", "paths": map[string]any{}}}, "only OpenAPI 3.0 and 3.1"},
		{"external ref", map[string]any{"document": map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/x": map[string]any{"get": map[string]any{"parameters": []any{map[string]any{"$ref": "https://evil.test/p.yaml#/P"}}}},
		}}}, "external references are not allowed"},
		{"too many parameters", map[string]any{"document": func() map[string]any {
			params := []any{}
			for i := 0; i < contractMaxParameters+1; i++ {
				params = append(params, map[string]any{"name": fmt.Sprintf("p%d", i), "in": "query"})
			}
			return map[string]any{"openapi": "3.0.0", "paths": map[string]any{
				"/x": map[string]any{"get": map[string]any{"parameters": params}},
			}}
		}()}, "too many parameters"},
		{"malformed yaml", map[string]any{"document": "openapi: [unclosed"}, "valid YAML"},
		{"NUL in document", map[string]any{"document": map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/x": map[string]any{"get": map[string]any{"summary": "bad\x00"}},
		}}}, "NUL"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := owner.call("POST", fmt.Sprintf("/api/sites/%d/api-contract", site), c.body, 400)
			if !strings.Contains(string(data), c.want) {
				t.Fatalf("error %q does not name %q", data, c.want)
			}
		})
	}

	// An unknown site 404s before the document is parsed.
	owner.call("POST", "/api/sites/999999/api-contract", map[string]any{"document": map[string]any{"openapi": "3.0.0", "paths": map[string]any{}}}, 404)
	// No contract yet on a fresh site means a clear 404, not an empty 200.
	fresh := contractSite(t, owner, "Empty app")
	owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract", fresh), nil, 404)
	owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/endpoints", fresh), nil, 404)
}

func TestAPIContractScopedAdministrator(t *testing.T) {
	t.Parallel()

	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	siteA := contractSite(t, owner, "In scope")
	siteB := contractSite(t, owner, "Out of scope")

	owner.call("POST", "/api/administrators", map[string]any{"username": "scoped", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteA}}, 201)
	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "scoped", adminOperatorPW))

	doc := map[string]any{"openapi": "3.0.0", "paths": map[string]any{"/scoped": map[string]any{"get": map[string]any{}}}}
	contractImport(t, scoped, siteA, doc)

	// The scoped administrator cannot touch another application's contract.
	data := scoped.call("POST", fmt.Sprintf("/api/sites/%d/api-contract", siteB), map[string]any{"document": doc}, 403)
	if !strings.Contains(string(data), "scope") {
		t.Fatalf("refusal does not name the scope: %s", data)
	}
	scoped.call("GET", fmt.Sprintf("/api/sites/%d/api-contract", siteB), nil, 403)
	scoped.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/endpoints", siteB), nil, 403)
}

func TestAPIContractAgentCatalog(t *testing.T) {
	t.Parallel()

	found := map[string]string{}
	for _, op := range agentOperations() {
		found[op.Pattern] = agentScopeFor(op.Pattern)
	}
	want := map[string]string{
		"GET /api/sites/{id}/api-contract":             "read",
		"GET /api/sites/{id}/api-contract/endpoints":   "read",
		"GET /api/sites/{id}/api-contract/enforcement": "read",
		"POST /api/sites/{id}/api-contract":            "configuration",
		"PUT /api/sites/{id}/api-contract/enforcement": "configuration",
	}
	for pattern, scope := range want {
		if found[pattern] != scope {
			t.Fatalf("%s in catalog as %q want %q", pattern, found[pattern], scope)
		}
	}
}
