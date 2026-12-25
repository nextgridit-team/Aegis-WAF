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
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Issue #114: investigation responses are dominated by the frozen policy
// snapshot. The default get-request-details response must omit it (the event
// still identifies the policy and matched custom rules keep their recorded
// definitions), and an explicit option must return it.

func TestResponseTrimmingRequestDetailsOptIn(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "trim response password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "trim response password 123"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Trim app", "hostnames": []string{"trim.test"}, "upstream": "http://127.0.0.1:9999", "enabled": true}, 200))
	spec := probeRule("path", "", "prefix", "/admin")
	spec.Scope.SiteID = site
	spec.Name = "Trim signature"
	rule := mustID(t, api.call("POST", "/api/rules", spec, 200))
	policy := mustID(t, api.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "Trim policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Admin routes", RuleIDs: []int64{rule}}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}, 200))
	result, e := json.Marshal([]RuleResult{{RuleID: rule, Action: "observe", Result: "matched", PolicyID: policy, PolicyRevision: 1, Group: "Admin routes"}})
	if e != nil {
		t.Fatal(e)
	}
	var id int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,policy_id,policy_revision,policy_name,event_id,rule_results,managed_signatures,blocked) VALUES(now(),$1,'GET',200,1,'198.51.100.3',$2,1,'Trim policy','',$3,'{}'::jsonb,false) RETURNING id`, site, policy, result).Scan(&id); e != nil {
		t.Fatal(e)
	}
	var detail map[string]json.RawMessage
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/access-logs/%d", id), nil, 200), &detail); e != nil {
		t.Fatal(e)
	}
	if _, present := detail["policy_snapshot"]; present {
		t.Fatal("policy_snapshot returned by default; the snapshot must require an explicit option")
	}
	var event struct {
		PolicyName     string `json:"policy_name"`
		PolicyRevision int64  `json:"policy_revision"`
	}
	if e := json.Unmarshal(detail["event"], &event); e != nil {
		t.Fatal(e)
	}
	if event.PolicyName != "Trim policy" || event.PolicyRevision != 1 {
		t.Fatalf("policy identity lost from the trimmed response: %+v", event)
	}
	var custom []detailedCustomRule
	if e := json.Unmarshal(detail["custom_rules"], &custom); e != nil {
		t.Fatal(e)
	}
	if len(custom) != 1 || custom[0].Name != "Trim signature" || custom[0].DefinitionSource != "policy_snapshot" || custom[0].Definition == nil {
		t.Fatalf("recorded custom-rule definitions lost from the trimmed response: %+v", custom)
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/access-logs/%d?include_policy_snapshot=true", id), nil, 200), &detail); e != nil {
		t.Fatal(e)
	}
	if raw, present := detail["policy_snapshot"]; !present || !strings.Contains(string(raw), "Trim policy") {
		t.Fatal("include_policy_snapshot=true did not return the snapshot")
	}
}

// Issue #114: policy and rule history must offer a summary form without full
// specs, plus a bounded limit.

func TestResponseTrimmingHistorySummaryAndLimit(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "history trim password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "history trim password 123"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "History app", "hostnames": []string{"history.test"}, "upstream": "http://127.0.0.1:9999", "enabled": true}, 200))
	spec := probeRule("path", "", "prefix", "/admin")
	spec.Scope.SiteID = site
	spec.Name = "History signature"
	rule := mustID(t, api.call("POST", "/api/rules", spec, 200))
	edited, e := json.Marshal("/staff")
	if e != nil {
		t.Fatal(e)
	}
	spec.All[0].Value = edited
	api.call("PUT", fmt.Sprintf("/api/rules/%d", rule), spec, 200)
	spec.Name = "Renamed signature"
	api.call("PUT", fmt.Sprintf("/api/rules/%d", rule), spec, 200)
	type summaryRow struct {
		ID      int64           `json:"id"`
		Actor   string          `json:"actor"`
		Spec    json.RawMessage `json:"spec"`
		Changed []string        `json:"changed"`
	}
	var ruleRows []summaryRow
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/rules/%d/history?summary=true", rule), nil, 200), &ruleRows); e != nil {
		t.Fatal(e)
	}
	if len(ruleRows) < 2 {
		t.Fatalf("expected the recorded rule revisions, got %d rows", len(ruleRows))
	}
	for _, row := range ruleRows {
		if row.Spec != nil {
			t.Fatal("summary form still returns full specs")
		}
	}
	if len(ruleRows[0].Changed) != 1 || ruleRows[0].Changed[0] != "spec" {
		t.Fatalf("expected [spec] as the changed field for the edited rule, got %v", ruleRows[0].Changed)
	}
	if row := ruleRows[len(ruleRows)-1]; row.Changed != nil {
		t.Fatalf("the oldest revision has no previous state to compare: %v", row.Changed)
	}
	if len(ruleRows) != 1 {
		if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/rules/%d/history?summary=true&limit=1", rule), nil, 200), &ruleRows); e != nil {
			t.Fatal(e)
		}
		if len(ruleRows) != 1 {
			t.Fatalf("limit=1 ignored: %d rows", len(ruleRows))
		}
	}
	api.call("GET", fmt.Sprintf("/api/rules/%d/history?limit=0", rule), nil, 400)
	api.call("GET", fmt.Sprintf("/api/rules/%d/history?limit=101", rule), nil, 400)
	api.call("GET", fmt.Sprintf("/api/rules/%d/history?limit=many", rule), nil, 400)
	policy := mustID(t, api.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "History policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Admin routes", RuleIDs: []int64{rule}}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}, 200))
	edit := policyInput{Revision: 1, Spec: policySpecInput{Name: "History policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Admin routes", RuleIDs: []int64{rule}}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), edit, 200)
	type policySummaryRow struct {
		Revision int64           `json:"revision"`
		Actor    string          `json:"actor"`
		Spec     json.RawMessage `json:"spec"`
		Changed  []string        `json:"changed"`
	}
	var policyRows []policySummaryRow
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/history?summary=true", policy), nil, 200), &policyRows); e != nil {
		t.Fatal(e)
	}
	if len(policyRows) < 1 {
		t.Fatalf("expected the recorded policy revision, got %d rows", len(policyRows))
	}
	for _, row := range policyRows {
		if row.Spec != nil {
			t.Fatal("summary form still returns full specs")
		}
	}
	if len(policyRows[0].Changed) != 1 || policyRows[0].Changed[0] != "mode" {
		t.Fatalf("expected [mode] as the changed field for the edited policy, got %v", policyRows[0].Changed)
	}
	api.call("GET", fmt.Sprintf("/api/policies/%d/history?limit=0", policy), nil, 400)
	api.call("GET", fmt.Sprintf("/api/policies/%d/history?limit=101", policy), nil, 400)
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/history", policy), nil, 200), &policyRows); e != nil {
		t.Fatal(e)
	}
	if len(policyRows) == 0 || policyRows[0].Spec == nil {
		t.Fatal("default history form no longer returns full specs")
	}
}

// Issue #114: the MCP tool takes include_policy_snapshot as an input and is
// trimmed by default.

func TestResponseTrimmingMCPOptIn(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "mcp trim password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "mcp trim password 123"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	site := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "MCP trim app", "hostnames": []string{"mcptrim.test"}, "upstream": "http://127.0.0.1:9999", "enabled": true}, 200))
	spec := probeRule("path", "", "prefix", "/admin")
	spec.Scope.SiteID = site
	spec.Name = "MCP trim signature"
	rule := mustID(t, c.call("POST", "/api/rules", spec, 200))
	policy := mustID(t, c.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "MCP trim policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Admin routes", RuleIDs: []int64{rule}}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}, 200))
	result, e := json.Marshal([]RuleResult{{RuleID: rule, Action: "observe", Result: "matched", PolicyID: policy, PolicyRevision: 1, Group: "Admin routes"}})
	if e != nil {
		t.Fatal(e)
	}
	var id int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,policy_id,policy_revision,policy_name,event_id,rule_results,managed_signatures,blocked) VALUES(now(),$1,'GET',200,1,'198.51.100.3',$2,1,'MCP trim policy','',$3,'{}'::jsonb,false) RETURNING id`, site, policy, result).Scan(&id); e != nil {
		t.Fatal(e)
	}
	obj := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "MCP trim peer", "value": "127.0.0.1"}, 200))
	var key struct {
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(c.call("POST", "/api/agent-keys", map[string]any{"name": "Trim agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read", "evidence"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	mctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	mc := mcp.NewClient(&mcp.Implementation{Name: "trim-test-agent", Version: "1"}, nil)
	session, e := mc.Connect(mctx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{srv.Client().Transport, key.Secret}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	list, e := session.ListTools(mctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	advertised := false
	for _, tool := range list.Tools {
		if tool.Name == "get_request_details" {
			if schema, ok := tool.InputSchema.(map[string]any); ok {
				if props, ok := schema["properties"].(map[string]any); ok {
					_, advertised = props["include_policy_snapshot"]
				}
			}
		}
	}
	if !advertised {
		t.Fatal("get_request_details does not advertise include_policy_snapshot")
	}
	trimmed, e := session.CallTool(mctx, &mcp.CallToolParams{Name: "get_request_details", Arguments: map[string]any{"id": id}})
	if e != nil {
		t.Fatal(e)
	}
	for _, content := range trimmed.Content {
		if text, ok := content.(*mcp.TextContent); ok && strings.Contains(text.Text, `"policy_snapshot":`) {
			t.Fatal("MCP get_request_details returned the snapshot by default")
		}
	}
	full, e := session.CallTool(mctx, &mcp.CallToolParams{Name: "get_request_details", Arguments: map[string]any{"id": id, "include_policy_snapshot": true}})
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, content := range full.Content {
		if text, ok := content.(*mcp.TextContent); ok && strings.Contains(text.Text, `"policy_snapshot":`) {
			found = true
		}
	}
	if !found {
		t.Fatal("MCP include_policy_snapshot input ignored")
	}
}
