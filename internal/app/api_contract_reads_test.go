package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// API contract agent read tests (#593 stage 3): compact inventory summary,
// top violations by endpoint and undeclared endpoints, with the same bounds,
// application scope and MCP discovery as the other agent reads.

func contractReadProbeBatch(t *testing.T, a *App, received chan string, probes []contractProbeRequest) []accessEvent {
	t.Helper()
	events := make([]accessEvent, 0, len(probes))
	for _, probe := range probes {
		events = append(events, inventoryProbe(t, a, probe))
		select {
		case <-received:
		case <-time.After(2 * time.Second):
			t.Fatal("allowed request did not reach the upstream")
		}
	}
	return events
}

func contractReadViolationEndpoint(endpoints []contractTopViolationEndpoint, endpoint string) (contractTopViolationEndpoint, bool) {
	for _, entry := range endpoints {
		if entry.Endpoint == endpoint {
			return entry, true
		}
	}
	return contractTopViolationEndpoint{}, false
}

func contractReadRuleCount(entry contractTopViolationEndpoint, rule, field string) int64 {
	for _, item := range entry.Rules {
		if item.Rule == rule && item.Field == field {
			return item.Count
		}
	}
	return 0
}

func TestAPIContractReadsAPI(t *testing.T) {
	t.Parallel()
	a, owner, site, received := contractValidationFixture(t)
	imported := contractImport(t, owner, site, contractSpecDocument(t))
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	var empty contractSummaryResponse
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/summary", site), nil, 200), &empty)
	if empty.Declared != int64(contractFloat(t, imported, "endpoints")) || empty.DeclaredSeen != 0 || empty.Undeclared != 0 || empty.Requests != 0 || empty.LastSeen != nil {
		t.Fatalf("fresh contract summary wrong: %+v", empty)
	}
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	headers := map[string]string{"X-Request-ID": uuid}
	probes := []contractProbeRequest{
		{method: "GET", target: "/users?role=admin&limit=25", headers: headers},
		{method: "GET", target: "/users?role=superuser&limit=25", headers: headers},
		{method: "GET", target: "/users?role=admin&limit=25"},
		{method: "POST", target: "/users", body: `{"email":"ada@example.com","name":"Ada Lovelace"}`, headers: map[string]string{"Content-Type": "application/json", "X-Request-ID": uuid}},
		{method: "POST", target: "/users", body: `{"email":"not-an-email"}`, headers: map[string]string{"Content-Type": "application/json", "X-Request-ID": uuid}},
		{method: "DELETE", target: "/users/42", headers: headers},
		{method: "GET", target: "/internal/keys"},
		{method: "GET", target: "/internal/keys"},
	}
	events := contractReadProbeBatch(t, a, received, probes)
	if e := a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(t.Context(), `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,api_contract_violations)
		VALUES(now()-interval '2 hours',$1,'GET',200,0,'198.51.100.20','[{"endpoint":"GET /search","field":"query.q","rule":"required"}]'::jsonb)`, site); e != nil {
		t.Fatal(e)
	}

	var summary contractSummaryResponse
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/summary", site), nil, 200), &summary)
	declared := int64(contractFloat(t, imported, "endpoints"))
	if summary.SiteID != site || summary.Contract.Endpoints != int(declared) || summary.Declared != declared ||
		summary.DeclaredSeen != 2 || summary.DeclaredUnseen != declared-2 || summary.Undeclared != 2 ||
		summary.Requests != 8 || summary.LastSeen == nil {
		t.Fatalf("inventory summary wrong: %+v (declared %d)", summary, declared)
	}
	if summary.Enforcement.Revision != 0 || summary.Enforcement.SchemaViolations != contractEnforcementObserve ||
		summary.Enforcement.UndeclaredEndpoints != contractEnforcementObserve || summary.Enforcement.Exceptions != 0 {
		t.Fatalf("summary enforcement defaults wrong: %+v", summary.Enforcement)
	}
	enforcementPut(t, owner, site, 0, enforcementSettings(contractEnforcementBlock, contractEnforcementObserve,
		contractEnforcementException{Method: "POST", Path: "/users", Action: contractEnforcementObserve}))
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/summary", site), nil, 200), &summary)
	if summary.Enforcement.Revision != 1 || summary.Enforcement.SchemaViolations != contractEnforcementBlock ||
		summary.Enforcement.UndeclaredEndpoints != contractEnforcementObserve || summary.Enforcement.Exceptions != 1 {
		t.Fatalf("summary enforcement update wrong: %+v", summary.Enforcement)
	}

	var violations contractViolationsResponse
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/violations", site), nil, 200), &violations)
	if violations.SiteID != site || violations.Minutes != contractViolationsMinutesDefault || violations.Limit != contractViolationsLimitDefault || len(violations.Endpoints) != 4 {
		t.Fatalf("violations summary wrong: %+v", violations)
	}
	users, ok := contractReadViolationEndpoint(violations.Endpoints, "GET /users")
	if !ok || users.Requests != 2 || users.Violations != 2 || contractReadRuleCount(users, "enum", "query.role") != 1 || contractReadRuleCount(users, "required", "header.X-Request-ID") != 1 {
		t.Fatalf("GET /users violations wrong: %+v", users)
	}
	keys, ok := contractReadViolationEndpoint(violations.Endpoints, "GET /internal/keys")
	if !ok || keys.Requests != 2 || keys.Violations != 2 || contractReadRuleCount(keys, "undeclared_endpoint", "") != 2 {
		t.Fatalf("undeclared path violations wrong: %+v", keys)
	}
	if _, ok := contractReadViolationEndpoint(violations.Endpoints, "GET /search"); ok {
		t.Fatal("violation outside the default window was included")
	}
	if violations.Endpoints[0].Endpoint != "GET /internal/keys" {
		t.Fatalf("violations not ordered by count then endpoint: %+v", violations.Endpoints)
	}
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/violations?minutes=180&limit=2", site), nil, 200), &violations)
	if violations.Minutes != 180 || violations.Limit != 2 || len(violations.Endpoints) != 2 {
		t.Fatalf("bounded violations read wrong: %+v", violations)
	}
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/violations?minutes=180", site), nil, 200), &violations)
	if _, ok := contractReadViolationEndpoint(violations.Endpoints, "GET /search"); !ok {
		t.Fatalf("older violation missing from the 180-minute window: %+v", violations.Endpoints)
	}

	var undeclared contractUndeclaredResponse
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/undeclared", site), nil, 200), &undeclared)
	if undeclared.SiteID != site || undeclared.Limit != contractUndeclaredReadDefault || undeclared.Total != 2 || len(undeclared.Endpoints) != 2 {
		t.Fatalf("undeclared endpoints read wrong: %+v", undeclared)
	}
	if undeclared.Endpoints[0].Method != "GET" || undeclared.Endpoints[0].Path != "/internal/keys" || undeclared.Endpoints[0].RequestCount != 2 {
		t.Fatalf("undeclared endpoints not ordered by count: %+v", undeclared.Endpoints)
	}
	if undeclared.Endpoints[1].Method != "DELETE" || undeclared.Endpoints[1].Path != "/users/{userId}" || undeclared.Endpoints[1].RequestCount != 1 {
		t.Fatalf("undeclared method entry wrong: %+v", undeclared.Endpoints[1])
	}
	contractDecode(t, owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/undeclared?limit=1", site), nil, 200), &undeclared)
	if undeclared.Limit != 1 || undeclared.Total != 2 || len(undeclared.Endpoints) != 1 {
		t.Fatalf("bounded undeclared read lost its total or limit: %+v", undeclared)
	}

	bad := []string{
		"violations?minutes=0", "violations?minutes=1441", "violations?minutes=x",
		"violations?limit=0", "violations?limit=51", "violations?extra=1",
		"undeclared?limit=0", "undeclared?limit=257", "undeclared?extra=1",
	}
	for _, query := range bad {
		data := owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/%s", site, query), nil, 400)
		if strings.Contains(query, "extra") && !strings.Contains(string(data), "unknown parameter") {
			t.Fatalf("%s refusal does not name the parameter: %s", query, data)
		}
	}
	fresh := contractSite(t, owner, "No contract reads")
	for _, suffix := range []string{"summary", "violations", "undeclared"} {
		owner.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/%s", fresh, suffix), nil, 404)
		owner.call("GET", fmt.Sprintf("/api/sites/999999/api-contract/%s", suffix), nil, 404)
	}
}

func TestAPIContractReadsScopedVisibility(t *testing.T) {
	t.Parallel()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	siteA := contractSite(t, owner, "Contract reads in scope")
	siteB := contractSite(t, owner, "Contract reads out of scope")
	doc := map[string]any{"openapi": "3.0.3", "paths": map[string]any{"/scoped": map[string]any{"get": map[string]any{}}}}
	contractImport(t, owner, siteA, doc)
	contractImport(t, owner, siteB, doc)
	event := accessEvent{at: time.Now().UTC(), site: siteA, method: "GET", status: http.StatusOK, peer: "198.51.100.20",
		requestID: "contract-read-scoped", host: "contract-reads-in-scope.test", pathClass: "/scoped",
		contractMethod: "GET", contractPath: "/scoped", contractDeclared: true,
		violations: []contractViolation{{Endpoint: "GET /scoped", Field: "query.limit", Rule: "required"}}}
	if e := a.storeAccessBatch(t.Context(), []accessEvent{event}); e != nil {
		t.Fatal(e)
	}

	owner.call("POST", "/api/administrators", map[string]any{"username": "scoped", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteA}}, 201)
	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "scoped", adminOperatorPW))
	for _, suffix := range []string{"summary", "violations", "undeclared"} {
		scoped.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/%s", siteA, suffix), nil, 200)
		if data := scoped.call("GET", fmt.Sprintf("/api/sites/%d/api-contract/%s", siteB, suffix), nil, 403); !strings.Contains(string(data), "scope") {
			t.Fatalf("scoped administrator %s refusal does not name scope: %s", suffix, data)
		}
	}

	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	object := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Contract reads key", "value": "127.0.0.1"}, 200))
	base := map[string]any{"name": "Contract reads key", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}}
	secretA := boundaryKey(t, owner, boundaryInput(base, map[string]any{"scopes": []string{"read"}, "application_scope": []int64{siteA}}))
	secretAB := boundaryKey(t, owner, boundaryInput(base, map[string]any{"scopes": []string{"read"}, "application_scope": []int64{siteA, siteB}}))
	keyA := boundaryKeySession(t, s, secretA)
	keyAB := boundaryKeySession(t, s, secretAB)
	for _, tool := range []string{"get_api_contract_inventory", "get_api_contract_violations", "list_undeclared_endpoints"} {
		keyA.mustCall(tool, map[string]any{"input": map[string]any{"site_id": siteA}})
		keyA.mustRefuse(tool, map[string]any{"input": map[string]any{"site_id": siteB}}, "scope")
		keyA.mustCall(tool, map[string]any{"input": map[string]any{}})
		keyAB.mustRefuse(tool, map[string]any{"input": map[string]any{}}, "name one application")
		keyAB.mustCall(tool, map[string]any{"input": map[string]any{"site_id": siteB}})
		keyA.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/sites/%d/api-contract/summary", siteB)}, "scope")
	}
}

func TestAPIContractReadsMCPTools(t *testing.T) {
	t.Parallel()
	a, owner, site, received := contractValidationFixture(t)
	contractImport(t, owner, site, contractSpecDocument(t))
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	events := contractReadProbeBatch(t, a, received, []contractProbeRequest{
		{method: "GET", target: "/users?role=admin&limit=25", headers: map[string]string{"X-Request-ID": uuid}},
		{method: "GET", target: "/users?role=superuser&limit=25", headers: map[string]string{"X-Request-ID": uuid}},
		{method: "GET", target: "/internal/keys"},
	})
	if e := a.storeAccessBatch(t.Context(), events); e != nil {
		t.Fatal(e)
	}
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	object := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Contract read tool", "value": "127.0.0.1"}, 200))
	secret := boundaryKey(t, owner, map[string]any{"name": "Contract read tool", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}, "scopes": []string{"read"}})
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	bc := boundaryKeySession(t, server, secret)

	var summary contractSummaryResponse
	contractDecode(t, []byte(bc.mustCall("get_api_contract_inventory", map[string]any{"input": map[string]any{"site_id": site}})), &summary)
	if summary.SiteID != site || summary.Declared != 7 || summary.DeclaredSeen != 1 || summary.Undeclared != 1 || summary.Requests != 3 {
		t.Fatalf("inventory tool summary wrong: %+v", summary)
	}
	var violations contractViolationsResponse
	contractDecode(t, []byte(bc.mustCall("get_api_contract_violations", map[string]any{"input": map[string]any{"site_id": site, "minutes": 30, "limit": 1}})), &violations)
	if violations.Minutes != 30 || violations.Limit != 1 || len(violations.Endpoints) != 1 || violations.Endpoints[0].Endpoint != "GET /internal/keys" {
		t.Fatalf("violations tool read wrong: %+v", violations)
	}
	var undeclared contractUndeclaredResponse
	contractDecode(t, []byte(bc.mustCall("list_undeclared_endpoints", map[string]any{"input": map[string]any{"site_id": site, "limit": 1}})), &undeclared)
	if undeclared.Total != 1 || len(undeclared.Endpoints) != 1 || undeclared.Endpoints[0].Path != "/internal/keys" {
		t.Fatalf("undeclared tool read wrong: %+v", undeclared)
	}
	bc.mustRefuse("get_api_contract_inventory", map[string]any{"input": map[string]any{"site_id": site, "extra": true}}, `unknown field "extra"`)
	bc.mustRefuse("get_api_contract_inventory", map[string]any{"input": map[string]any{}}, "input.site_id")
	bc.mustRefuse("get_api_contract_violations", map[string]any{"input": map[string]any{"site_id": site, "minutes": 0}}, "input.minutes")
	bc.mustRefuse("get_api_contract_violations", map[string]any{"input": map[string]any{"site_id": site, "limit": 51}}, "input.limit")
	bc.mustRefuse("list_undeclared_endpoints", map[string]any{"input": map[string]any{"site_id": site, "limit": 257}}, "input.limit")
	if text, isErr := bc.call("get_api_contract_inventory", map[string]any{"input": map[string]any{"site_id": 999999}}); !isErr || !strings.Contains(text, "no API contract imported") && !strings.Contains(text, "not found") {
		t.Fatalf("missing application tool read wrong: %v %q", isErr, text)
	}
}

func TestAPIContractMCPMutationReceipts(t *testing.T) {
	t.Parallel()
	a, owner, site, _ := contractValidationFixture(t)
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	object := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Contract changer", "value": "127.0.0.1"}, 200))
	secret := boundaryKey(t, owner, map[string]any{"name": "Contract changer", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}, "scopes": []string{"read", "configuration"}})
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	bc := boundaryKeySession(t, server, secret)

	uuid := "123e4567-e89b-12d3-a456-426614174000"
	importPath := fmt.Sprintf("/api/sites/%d/api-contract", site)
	importInput := map[string]any{"document": contractSpecDocument(t)}
	bc.mustRefuse("management_operation", map[string]any{"method": "POST", "path": importPath, "input": importInput}, "receipt_required")
	importSummary := contractSimulateReceipt(t, bc, map[string]any{
		"method": "POST", "path": importPath, "input": importInput,
		"test_payloads": []any{map[string]any{"name": "conforming read", "host": "contract.test", "method": "GET", "path": "/users?role=admin&limit=25", "headers": map[string]string{"X-Request-ID": uuid}, "expected": "allow"}},
	})
	bc.mustCall("management_operation", map[string]any{"method": "POST", "path": importPath, "input": importInput, "simulation_id": importSummary.ID})
	if text := bc.mustCall("management_read", map[string]any{"method": "GET", "path": importPath}); !strings.Contains(text, `"endpoints":7`) {
		t.Fatalf("contract import readback wrong: %s", text)
	}

	enforcementPath := importPath + "/enforcement"
	var current contractEnforcementRecord
	if e := json.Unmarshal([]byte(bc.mustCall("management_read", map[string]any{"method": "GET", "path": enforcementPath})), &current); e != nil || current.Revision != 0 {
		t.Fatalf("enforcement read before update wrong: %+v (%v)", current, e)
	}
	settings := map[string]any{"revision": current.Revision, "schema_violations": contractEnforcementBlock, "undeclared_endpoints": contractEnforcementObserve, "exceptions": []any{}}
	bc.mustRefuse("management_operation", map[string]any{"method": "PUT", "path": enforcementPath, "input": settings}, "receipt_required")
	enforcementSummary := contractSimulateReceipt(t, bc, map[string]any{
		"method": "PUT", "path": enforcementPath, "input": settings,
		"test_payloads": []any{map[string]any{"name": "schema violation blocks", "host": "contract.test", "method": "GET", "path": "/users?role=superuser&limit=25", "headers": map[string]string{"X-Request-ID": uuid}, "expected": "block"}},
	})
	bc.mustCall("management_operation", map[string]any{"method": "PUT", "path": enforcementPath, "input": settings, "simulation_id": enforcementSummary.ID})
	if e := json.Unmarshal([]byte(bc.mustCall("management_read", map[string]any{"method": "GET", "path": enforcementPath})), &current); e != nil || current.Revision != 1 || current.SchemaViolations != contractEnforcementBlock {
		t.Fatalf("enforcement update readback wrong: %+v (%v)", current, e)
	}
}

// contractSimulateReceipt runs one simulation and returns its issued receipt
// summary, failing when the harness withheld it.
func contractSimulateReceipt(t *testing.T, bc boundaryClient, arguments map[string]any) simulationSummary {
	t.Helper()
	var summary simulationSummary
	if e := json.Unmarshal([]byte(bc.mustCall("simulate_rule_impact", arguments)), &summary); e != nil || summary.ID == "" || !summary.Eligible {
		t.Fatalf("simulation issued no receipt: %+v (%v)", summary, e)
	}
	for _, result := range summary.Harness {
		if !result.Passed {
			t.Fatalf("simulation test failed: %+v", result)
		}
	}
	return summary
}
