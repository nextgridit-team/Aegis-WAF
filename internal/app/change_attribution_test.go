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

// attributionPolicy is the minimal policy read shape used to round-trip a save.
type attributionPolicy struct {
	ID           int64              `json:"id"`
	Revision     int64              `json:"revision"`
	Spec         json.RawMessage    `json:"spec"`
	Applications []policyAssignment `json:"applications"`
	CreatedBy    string             `json:"created_by"`
	UpdatedBy    string             `json:"updated_by"`
}

type attributionRule struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Revision  int64  `json:"revision"`
	CreatedBy string `json:"created_by"`
	UpdatedBy string `json:"updated_by"`
}

type attributionAuditRow struct {
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Resource string `json:"resource"`
}

func attributionClient(t *testing.T, srv *httptest.Server) testAPI {
	t.Helper()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	return testAPI{t, &http.Client{Transport: srv.Client().Transport, Jar: jar, Timeout: 60 * time.Second}, srv.URL, ""}
}

func attributionCSRF(t *testing.T, login map[string]any) string {
	t.Helper()
	csrf, ok := login["csrf"].(string)
	if !ok || csrf == "" {
		t.Fatalf("login response missing csrf: %+v", login)
	}
	return csrf
}

func attributionRules(t *testing.T, c testAPI, query string) map[int64]attributionRule {
	t.Helper()
	var rows []attributionRule
	if e := json.Unmarshal(c.call("GET", "/api/rules"+query, nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	out := map[int64]attributionRule{}
	for _, row := range rows {
		out[row.ID] = row
	}
	return out
}

func attributionPolicies(t *testing.T, c testAPI) map[int64]attributionPolicy {
	t.Helper()
	var rows []attributionPolicy
	if e := json.Unmarshal(c.call("GET", "/api/policies?summary=true", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	out := map[int64]attributionPolicy{}
	for _, row := range rows {
		out[row.ID] = row
	}
	return out
}

func attributionAudit(t *testing.T, c testAPI, query string) []attributionAuditRow {
	t.Helper()
	var page struct {
		Rows []attributionAuditRow `json:"rows"`
	}
	if e := json.Unmarshal(c.call("GET", "/api/audit?"+query, nil, 200), &page); e != nil {
		t.Fatal(e)
	}
	return page.Rows
}

func attributionMCPText(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if e != nil || result.IsError {
		t.Fatalf("%s failed: %v %+v", tool, e, result)
	}
	content, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("%s returned %T", tool, result.Content[0])
	}
	return content.Text
}

func TestChangeAttributionReads(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	owner := attributionClient(t, srv)
	const ownerPW = "attribution owner workspace password"
	const operatorPW = "attribution operator workspace password"
	owner.call("POST", "/api/setup", map[string]string{"username": "attribution-owner", "password": ownerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = attributionCSRF(t, adminLogin(t, owner, "attribution-owner", ownerPW))
	owner.call("POST", "/api/administrators", map[string]string{"username": "attribution-operator", "password": operatorPW, "role": "operator"}, 201)
	operator := attributionClient(t, srv)
	operator.csrf = attributionCSRF(t, adminLogin(t, operator, "attribution-operator", operatorPW))

	site := mustID(t, owner.call("POST", "/api/sites", map[string]any{"name": "Attribution app", "hostnames": []string{"attribution.example.test"}, "upstream": "http://127.0.0.1:9", "redirect_https": false, "enabled": true, "initial_policy_id": 0}, 200))
	spec := probeRule("path", "", "prefix", "/attribution")
	spec.Name = "Attribution guard"
	spec.Scope.SiteID = site
	ruleID := mustID(t, owner.call("POST", "/api/rules", spec, 200))
	rule := attributionRules(t, owner, "?summary=true")[ruleID]
	if rule.CreatedBy != "attribution-owner" || rule.UpdatedBy != "attribution-owner" || rule.Revision != 1 {
		t.Fatalf("new rule provenance: %+v", rule)
	}
	operator.call("PUT", fmt.Sprintf("/api/rules/%d", ruleID), spec, 200)
	rule = attributionRules(t, owner, "")[ruleID]
	if rule.CreatedBy != "attribution-owner" || rule.UpdatedBy != "attribution-operator" || rule.Revision != 2 {
		t.Fatalf("updated rule provenance: %+v", rule)
	}

	policyID := mustID(t, owner.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "Attribution policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Attribution group", RuleIDs: []int64{ruleID}}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}, 200))
	policy := attributionPolicies(t, owner)[policyID]
	if policy.CreatedBy != "attribution-owner" || policy.UpdatedBy != "attribution-owner" || policy.Revision != 1 {
		t.Fatalf("new policy provenance: %+v", policy)
	}
	var complete attributionPolicy
	if e := json.Unmarshal(owner.call("GET", fmt.Sprintf("/api/policies/%d", policyID), nil, 200), &complete); e != nil {
		t.Fatal(e)
	}
	operator.call("PUT", fmt.Sprintf("/api/policies/%d", policyID), map[string]any{"spec": complete.Spec, "applications": complete.Applications, "revision": complete.Revision}, 200)
	policy = attributionPolicies(t, owner)[policyID]
	if policy.CreatedBy != "attribution-owner" || policy.UpdatedBy != "attribution-operator" || policy.Revision != 2 {
		t.Fatalf("updated policy provenance: %+v", policy)
	}

	// A matched custom rule on a recorded request carries its library
	// provenance beside the definition.
	results, e := json.Marshal([]RuleResult{{RuleID: ruleID, Action: "observe", Result: "matched", PolicyID: policyID, PolicyRevision: 2, Group: "Attribution group"}})
	if e != nil {
		t.Fatal(e)
	}
	var logID int64
	if e := a.db.QueryRow(context.Background(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,policy_id,policy_revision,policy_name,rule_results) VALUES(now(),$1,'GET',200,1,'198.51.100.20',$2,2,'Attribution policy',$3) RETURNING id", site, policyID, results).Scan(&logID); e != nil {
		t.Fatal(e)
	}
	var detail struct {
		Custom []detailedCustomRule `json:"custom_rules"`
	}
	if e := json.Unmarshal(owner.call("GET", fmt.Sprintf("/api/access-logs/%d", logID), nil, 200), &detail); e != nil {
		t.Fatal(e)
	}
	if len(detail.Custom) != 1 || detail.Custom[0].Name != "Attribution guard" || detail.Custom[0].CreatedBy != "attribution-owner" || detail.Custom[0].UpdatedBy != "attribution-operator" || detail.Custom[0].Revision != 2 {
		t.Fatalf("request detail rule provenance: %+v", detail.Custom)
	}

	// Audit object filters return only that object's change rows.
	ruleRows := attributionAudit(t, owner, fmt.Sprintf("rule_id=%d", ruleID))
	if len(ruleRows) < 2 {
		t.Fatalf("rule audit rows: %+v", ruleRows)
	}
	for _, row := range ruleRows {
		if row.Resource != fmt.Sprintf("%d", ruleID) || !strings.HasPrefix(row.Action, "rule.") {
			t.Fatalf("rule filter leaked row: %+v", row)
		}
	}
	policyRows := attributionAudit(t, owner, fmt.Sprintf("policy_id=%d", policyID))
	if len(policyRows) < 2 {
		t.Fatalf("policy audit rows: %+v", policyRows)
	}
	for _, row := range policyRows {
		if row.Resource != fmt.Sprintf("%d", policyID) || !strings.HasPrefix(row.Action, "policy.") {
			t.Fatalf("policy filter leaked row: %+v", row)
		}
	}
	owner.call("GET", fmt.Sprintf("/api/audit?resource=%d&action=policy.saved", policyID), nil, 200)
	owner.call("GET", "/api/audit?rule_id=0", nil, 400)
	owner.call("GET", "/api/audit?policy_id=not-a-number", nil, 400)

	// Rollback stays revision-checked and its audit row is reachable by policy id.
	owner.call("POST", fmt.Sprintf("/api/policies/%d/rollback", policyID), map[string]any{"revision": 1, "target_revision": 1}, 409)
	owner.call("POST", fmt.Sprintf("/api/policies/%d/rollback", policyID), map[string]any{"revision": 2, "target_revision": 1}, 200)
	rolled := attributionAudit(t, owner, fmt.Sprintf("policy_id=%d&action=policy.rolled_back", policyID))
	if len(rolled) != 1 || rolled[0].Actor != "attribution-owner" {
		t.Fatalf("rollback audit row: %+v", rolled)
	}
}

func TestChangeAttributionSchemaUpgrade(t *testing.T) {
	cfg := emptyTestDB(t)
	a, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	ctx := context.Background()
	legacy := strings.Split(schema, "-- Version 59:")[0]
	if _, e = a.db.Exec(ctx, legacy); e != nil {
		t.Fatal(e)
	}
	var site, rule int64
	if e = a.db.QueryRow(ctx, "INSERT INTO sites(name,hostnames,upstream) VALUES('Legacy app','{legacy.example.test}','http://127.0.0.1:9') RETURNING id").Scan(&site); e != nil {
		t.Fatal(e)
	}
	if e = a.db.QueryRow(ctx, "INSERT INTO rules(site_id,spec) VALUES($1,'{}') RETURNING id", site).Scan(&rule); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES('legacy-owner','rule.created',$1),('legacy-operator','rule.updated',$1)", fmt.Sprintf("%d", rule)); e != nil {
		t.Fatal(e)
	}
	if e = a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if e = a.initialize(ctx); e != nil {
		t.Fatal("migration is not idempotent", e)
	}
	var createdBy, updatedBy string
	if e = a.db.QueryRow(ctx, "SELECT created_by,updated_by FROM rules WHERE id=$1", rule).Scan(&createdBy, &updatedBy); e != nil {
		t.Fatal(e)
	}
	if createdBy != "legacy-owner" || updatedBy != "legacy-operator" {
		t.Fatalf("rule provenance backfill: created_by=%q updated_by=%q", createdBy, updatedBy)
	}
}

func TestAgentIdentityAndAttribution(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	api := attributionClient(t, srv)
	api.call("POST", "/api/setup", map[string]string{"username": "identity-owner", "password": "identity owner workspace password", "secret": cfg.BootstrapSecret}, 201)
	api.csrf = attributionCSRF(t, adminLogin(t, api, "identity-owner", "identity owner workspace password"))
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"name": "Identity app", "hostnames": []string{"identity.example.test"}, "upstream": "http://127.0.0.1:9", "redirect_https": false, "enabled": true, "initial_policy_id": 0}, 200))
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Identity agent", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	var key struct {
		ID     int64  `json:"id"`
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(api.call("POST", "/api/agent-keys", map[string]any{"name": "Attribution agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}, "scopes": []string{"read", "draft"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	session, e := mcp.NewClient(&mcp.Implementation{Name: "attribution-agent", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{srv.Client().Transport, key.Secret}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = session.Close() })
	var identity struct {
		ID     int64    `json:"id"`
		Name   string   `json:"name"`
		Actor  string   `json:"actor"`
		Scopes []string `json:"scopes"`
	}
	if e := json.Unmarshal([]byte(attributionMCPText(t, session, "get_agent_identity", map[string]any{})), &identity); e != nil {
		t.Fatal(e)
	}
	if identity.ID != key.ID || identity.Name != "Attribution agent" || identity.Actor != fmt.Sprintf("agent-key:%d", key.ID) {
		t.Fatalf("agent identity: %+v", identity)
	}
	rule := probeRule("path", "", "prefix", "/identity-guard")
	rule.Name = "Identity guard"
	rule.Scope.SiteID = site
	var created struct {
		ID int64 `json:"id"`
	}
	if e := json.Unmarshal([]byte(attributionMCPText(t, session, "propose_rule", map[string]any{"input": rule})), &created); e != nil || created.ID == 0 {
		t.Fatalf("propose_rule: %+v %v", created, e)
	}
	rows := attributionRules(t, api, "?summary=true")
	if rows[created.ID].CreatedBy != identity.Actor || rows[created.ID].UpdatedBy != identity.Actor {
		t.Fatalf("agent-created rule provenance: %+v", rows[created.ID])
	}
	auditText := attributionMCPText(t, session, "management_read", map[string]any{"method": "GET", "path": "/api/audit?actor=" + identity.Actor + "&action=rule.created"})
	var page struct {
		Rows []attributionAuditRow `json:"rows"`
	}
	if e := json.Unmarshal([]byte(auditText), &page); e != nil {
		t.Fatal(e)
	}
	if len(page.Rows) != 1 || page.Rows[0].Actor != identity.Actor || page.Rows[0].Resource != fmt.Sprintf("%d", created.ID) {
		t.Fatalf("agent actor audit filter: %+v", page.Rows)
	}
}
