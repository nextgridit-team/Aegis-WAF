package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type agentTestTransport struct {
	base http.RoundTripper
	key  string
}

func (tr agentTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header = r.Header.Clone()
	r.Header.Set("Authorization", "Bearer "+tr.key)
	return tr.base.RoundTrip(r)
}

// mcpCallContext returns a fresh context for one MCP client call.
func mcpCallContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), mcpCallTimeout)
}

// mcpListTools lists the tools of one MCP client session under its own call
// budget, so one long call does not consume the time of the later ones.
func mcpListTools(session *mcp.ClientSession) (*mcp.ListToolsResult, error) {
	ctx, cancel := mcpCallContext()
	defer cancel()
	return session.ListTools(ctx, nil)
}

// mcpCallTool invokes one MCP tool under its own call budget.
func mcpCallTool(session *mcp.ClientSession, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	ctx, cancel := mcpCallContext()
	defer cancel()
	return session.CallTool(ctx, params)
}

func TestAgentIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	c.call("GET", "/api/agent-access/skill", nil, 401)
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "agent access long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "agent access long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	c.call("GET", "/mcp", nil, 404)
	c.call("GET", "/api/agent-access/skill", nil, 200)
	obj := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Agent peer", "value": "127.0.0.1"}, 200))
	keyInput := map[string]any{"name": "Review agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read"}}
	var key struct {
		ID     int64  `json:"id"`
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(c.call("POST", "/api/agent-keys", keyInput, 201), &key); e != nil {
		t.Fatal(e)
	}
	if key.Secret == "" {
		t.Fatal("missing one-time key")
	}
	if strings.Contains(string(c.call("GET", "/api/agent-keys", nil, 200)), key.Secret) {
		t.Fatal("key leaked through read API")
	}
	c.call("POST", "/api/agent-keys", map[string]any{"name": "No sources"}, 400)
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	c.call("GET", "/mcp", nil, 401)
	connect := func(secret string) *mcp.ClientSession {
		t.Helper()
		ctx, cancel := mcpCallContext()
		defer cancel()
		mc := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1"}, nil)
		session, e := mc.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{srv.Client().Transport, secret}}}, nil)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { session.Close() })
		return session
	}
	session := connect(key.Secret)
	list, e := mcpListTools(session)
	if e != nil {
		t.Fatal(e)
	}
	names := map[string]bool{}
	for _, tool := range list.Tools {
		names[tool.Name] = true
	}
	if !names["list_rules"] || names["activate_rule"] || names["get_request_details"] || names["propose_rule"] {
		t.Fatalf("bad read-only tools: %v", names)
	}

	skill, e := mcpCallTool(session, &mcp.CallToolParams{Name: "get_agent_skill", Arguments: map[string]any{}})
	if e != nil || skill.IsError {
		t.Fatalf("skill retrieval %v %s", e, temporaryToolError(skill))
	}
	result, e := mcpCallTool(session, &mcp.CallToolParams{Name: "list_applications", Arguments: map[string]any{}})
	if e != nil || result.IsError {
		t.Fatalf("read failed: %v %s", e, temporaryToolError(result))
	}
	result, e = mcpCallTool(session, &mcp.CallToolParams{Name: "activate_rule", Arguments: map[string]any{"id": 1, "input": map[string]any{"action": "block", "ttl_seconds": 60}}})
	if e == nil && (result == nil || !result.IsError) {
		t.Fatal("read key activated rule")
	}
	c.call("DELETE", fmt.Sprintf("/api/address-objects/%d", obj), nil, 409)
	// Address restrictions use the socket peer; group edits take effect immediately.
	c.call("PUT", fmt.Sprintf("/api/address-objects/%d", obj), map[string]string{"name": "Agent peer", "value": "192.0.2.1"}, 200)
	if _, e = mcpListTools(session); e == nil {
		t.Fatal("address update did not revoke source access")
	}
	c.call("PUT", fmt.Sprintf("/api/address-objects/%d", obj), map[string]string{"name": "Agent peer", "value": "127.0.0.1"}, 200)
	session = connect(key.Secret) // A denied request closes the SDK client session.
	// Wrong Origin is rejected even with a valid key.
	req, e := http.NewRequestWithContext(context.Background(), "POST", srv.URL+"/mcp", strings.NewReader(`{}`))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Authorization", "Bearer "+key.Secret)
	req.Header.Set("Origin", "https://evil.test")
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	if e := res.Body.Close(); e != nil {
		t.Fatal(e)
	}
	if res.StatusCode != 403 {
		t.Fatalf("origin status %d", res.StatusCode)
	}

	result, e = mcpCallTool(session, &mcp.CallToolParams{Name: "management_operation", Arguments: map[string]any{"method": "POST", "path": "/api/sites", "input": map[string]any{}}})
	if e != nil || !result.IsError {
		t.Fatalf("read-only generic mutation %v %s", e, temporaryToolError(result))
	}
	result, e = mcpCallTool(session, &mcp.CallToolParams{Name: "management_operation", Arguments: map[string]any{"method": "GET", "path": "/api/policies"}})
	if e != nil || result.IsError {
		t.Fatalf("generic read %v %s", e, temporaryToolError(result))
	}
	// The contract tool returns the full text unfiltered and one documented
	// entry when an operation pattern is supplied.
	textContent := func(r *mcp.CallToolResult) string {
		t.Helper()
		content, ok := r.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatalf("tool returned %T instead of text content", r.Content[0])
		}
		return content.Text
	}
	result, e = mcpCallTool(session, &mcp.CallToolParams{Name: "get_management_contract", Arguments: map[string]any{}})
	if e != nil || result.IsError {
		t.Fatalf("contract read %v %s", e, temporaryToolError(result))
	}
	full := textContent(result)
	if !strings.Contains(full, "POST /api/policies/{id}/rollback") {
		t.Fatal("contract is missing the policy rollback route")
	}
	result, e = mcpCallTool(session, &mcp.CallToolParams{Name: "get_management_contract", Arguments: map[string]any{"operation": "POST /api/policies/{id}/rollback"}})
	if e != nil || result.IsError {
		t.Fatalf("filtered contract %v %s", e, temporaryToolError(result))
	}
	entry := textContent(result)
	if !strings.Contains(entry, "required MCP scope: enforce") || !strings.Contains(entry, "target_revision") {
		t.Fatalf("filtered contract is not the rollback entry: %.200s", entry)
	}
	if strings.Contains(entry, "## Global log retention") || len(entry) >= len(full) {
		t.Fatal("filtered contract did not shrink to the documented entry")
	}
	if unknown, e := mcpCallTool(session, &mcp.CallToolParams{Name: "get_management_contract", Arguments: map[string]any{"operation": "POST /api/not-a-route"}}); e != nil || !unknown.IsError {
		t.Fatalf("unknown operation accepted %v %s", e, temporaryToolError(unknown))
	}
	keyInput["scopes"] = []string{"read", "evidence", "draft", "enforce", "configuration", "certificates", "agent_admin"}
	var fullKey struct {
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(c.call("POST", "/api/agent-keys", keyInput, 201), &fullKey); e != nil {
		t.Fatal(e)
	}
	fullSession := connect(fullKey.Secret)
	result, e = mcpCallTool(fullSession, &mcp.CallToolParams{Name: "management_operation", Arguments: map[string]any{"method": "POST", "path": "/api/address-objects", "input": map[string]any{"name": "Agent-created subnet", "value": "10.20.30.45/24"}}})
	if e != nil || result.IsError {
		t.Fatalf("full management creation %v %s", e, temporaryToolError(result))
	}
	for _, path := range []string{"/api/setup", "/api/login", "/api/acme/accounts", "/api/agent-keys", "/api/%61gent-keys", "/mcp", "https://example.com/api/sites"} {
		result, e = mcpCallTool(fullSession, &mcp.CallToolParams{Name: "management_operation", Arguments: map[string]any{"method": "POST", "path": path, "input": map[string]any{}}})
		if e != nil || !result.IsError {
			t.Fatalf("forbidden management route %s %v %s", path, e, temporaryToolError(result))
		}
	}
	// A draft-capable key can create a proposal, but it remains disabled.
	keyInput["scopes"] = []string{"read", "draft"}
	var draftKey struct {
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(c.call("POST", "/api/agent-keys", keyInput, 201), &draftKey); e != nil {
		t.Fatal(e)
	}
	site := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Agent test", "hostnames": []string{"agent.test"}, "upstream": "http://127.0.0.1:18080", "enabled": true}, 200))
	rule := probeRule("path", "", "equals", "/.env")
	rule.Scope.SiteID = site
	draftSession := connect(draftKey.Secret)
	result, e = mcpCallTool(draftSession, &mcp.CallToolParams{Name: "propose_rule", Arguments: map[string]any{"input": rule}})
	if e != nil || result.IsError {
		t.Fatalf("proposal failed %v %s", e, temporaryToolError(result))
	}
	var enabled bool
	if e = a.db.QueryRow(t.Context(), "SELECT enabled FROM rules ORDER BY id DESC LIMIT 1").Scan(&enabled); e != nil || enabled {
		t.Fatalf("draft enabled %v %v", enabled, e)
	}

	keyInput["scopes"] = []string{"read", "enforce"}
	var enforceKey struct {
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(c.call("POST", "/api/agent-keys", keyInput, 201), &enforceKey); e != nil {
		t.Fatal(e)
	}
	enforceSession := connect(enforceKey.Secret)
	var ruleID int64
	if e = a.db.QueryRow(t.Context(), "SELECT id FROM rules ORDER BY id DESC LIMIT 1").Scan(&ruleID); e != nil {
		t.Fatal(e)
	}
	activation := map[string]any{"action": "observe", "ttl_seconds": 60}
	result, e = mcpCallTool(enforceSession, &mcp.CallToolParams{Name: "activate_rule", Arguments: map[string]any{"id": ruleID, "input": activation}})
	if e != nil || !result.IsError {
		t.Fatalf("unsimulated activation accepted: %v %s", e, temporaryToolError(result))
	}
	simulate := func(path string, input map[string]any) string {
		t.Helper()
		result, err := mcpCallTool(enforceSession, &mcp.CallToolParams{Name: "simulate_rule_impact", Arguments: map[string]any{"method": "POST", "path": path, "input": input, "test_payloads": []any{map[string]any{"host": "agent.test", "path": "/.env", "expected": "allow"}}}})
		if err != nil || result.IsError {
			t.Fatalf("simulation: %v %s", err, temporaryToolError(result))
		}
		content, ok := result.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatalf("simulation returned %T instead of text content", result.Content[0])
		}
		var summary simulationSummary
		if err = json.Unmarshal([]byte(content.Text), &summary); err != nil || summary.ID == "" {
			t.Fatalf("simulation receipt: %v %+v", err, summary)
		}
		return summary.ID
	}
	receipt := simulate(fmt.Sprintf("/api/rules/%d/activate", ruleID), activation)
	result, e = mcpCallTool(enforceSession, &mcp.CallToolParams{Name: "activate_rule", Arguments: map[string]any{"id": ruleID, "input": activation, "simulation_id": receipt}})
	if e != nil || result.IsError {
		t.Fatalf("activation %v %s", e, temporaryToolError(result))
	}
	receipt = simulate(fmt.Sprintf("/api/rules/%d/disable", ruleID), map[string]any{})
	result, e = mcpCallTool(enforceSession, &mcp.CallToolParams{Name: "disable_rule", Arguments: map[string]any{"id": ruleID, "simulation_id": receipt}})
	if e != nil || result.IsError {
		t.Fatalf("disable %v %s", e, temporaryToolError(result))
	}
	var calls int
	if e = a.db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE actor LIKE 'agent-key:%' AND action='agent.tool_called'").Scan(&calls); e != nil || calls < 4 {
		t.Fatalf("missing agent audit %d %v", calls, e)
	}
	c.call("DELETE", fmt.Sprintf("/api/agent-keys/%d", key.ID), nil, 200)
	if _, e = mcpListTools(session); e == nil {
		t.Fatal("revoked key accepted")
	}
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": false}, 200)
	if _, e = mcpListTools(draftSession); e == nil {
		t.Fatal("disabled endpoint accepted")
	}
}
