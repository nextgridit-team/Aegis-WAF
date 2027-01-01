package app

// List summaries and the recommended start budget (#610). The MCP list tools
// return compact summaries by default (policy rows carry counts instead of
// rule snapshots), the complete forms stay available on request, and the
// recommended start sequence stays below 40 KB on a stack with 6 policies.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type summaryPolicyView struct {
	ID           int64              `json:"id"`
	Revision     int64              `json:"revision"`
	Spec         json.RawMessage    `json:"spec"`
	BuiltIn      bool               `json:"built_in"`
	BuiltInKey   *string            `json:"built_in_key"`
	Applications []policyAssignment `json:"applications"`
}

type summaryFixture struct {
	app              *App
	api              testAPI
	session          *mcp.ClientSession
	key              string
	ctx              context.Context
	siteID           int64
	observeID        int64
	blockID          int64
	customIDs        []int64
	ruleID           int64
	ruleCatalog      []int64
	recommendedCount int
}

func readSummaryPolicies(t *testing.T, api testAPI, path string) []summaryPolicyView {
	t.Helper()
	var rows []summaryPolicyView
	if e := json.Unmarshal(api.call("GET", path, nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	return rows
}

// buildSixPolicySummaryFixture seeds the standard fixture, creates four custom
// policies copied from the bundled baseline (so each carries the full rule
// snapshots) and adds one group and two exclusions to the block baseline.
// Together with the two bundled baselines that gives a 6-policy stack.
func buildSixPolicySummaryFixture(t *testing.T) summaryFixture {
	t.Helper()
	a, _, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	fixture := summaryFixture{app: a, api: api, ctx: ctx}
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id int64
		if e := rows.Scan(&id); e != nil {
			t.Fatal(e)
		}
		fixture.ruleCatalog = append(fixture.ruleCatalog, id)
	}
	rows.Close()
	if len(fixture.ruleCatalog) < 2 {
		t.Fatal("bundled catalogue unavailable", len(fixture.ruleCatalog))
	}
	var groupRuleID int64
	if e := a.db.QueryRow(ctx, "SELECT c.id FROM rule_catalog c JOIN rule_feeds f ON f.id=c.feed_id WHERE c.available AND coalesce(c.metadata->>'deprecated_by','')='' AND jsonb_exists(f.selection->'recommended',c.entry_id) ORDER BY c.id LIMIT 1").Scan(&groupRuleID); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM rule_catalog c JOIN rule_feeds f ON f.id=c.feed_id WHERE c.available AND coalesce(c.metadata->>'deprecated_by','')='' AND jsonb_exists(f.selection->'recommended',c.entry_id)").Scan(&fixture.recommendedCount); e != nil {
		t.Fatal(e)
	}
	policies := readSummaryPolicies(t, api, "/api/policies")
	for _, policy := range policies {
		if policy.BuiltInKey == nil {
			continue
		}
		switch *policy.BuiltInKey {
		case baselineObservePolicyKey:
			fixture.observeID = policy.ID
		case baselinePolicyKey:
			fixture.blockID = policy.ID
		}
	}
	if fixture.observeID == 0 || fixture.blockID == 0 {
		t.Fatal("bundled baseline policies missing")
	}
	fixture.siteID = mustID(t, api.call("POST", "/api/sites", map[string]any{"name": "Summary app", "hostnames": []string{"summary.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false, "initial_policy_id": fixture.observeID}, 200))
	fixture.customIDs = createCopiedPolicies(t, api, policies, fixture.blockID)
	addGroupAndExclusions(t, api, policies, fixture.blockID, groupRuleID)
	rule := probeRule("path", "", "equals", "/.env")
	rule.Scope.SiteID = fixture.siteID
	fixture.ruleID = mustID(t, api.call("POST", "/api/rules", rule, 200))
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Summary agent", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	var key struct {
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(api.call("POST", "/api/agent-keys", map[string]any{"name": "Summary agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}, "scopes": []string{"read", "evidence", "draft", "enforce", "configuration"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(a.Management())
	t.Cleanup(server.Close)
	deadline, cancel := context.WithTimeout(ctx, 60*time.Second)
	t.Cleanup(cancel)
	fixture.ctx = deadline
	session, e := mcp.NewClient(&mcp.Implementation{Name: "summary-test", Version: "1"}, nil).Connect(deadline, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{server.Client().Transport, key.Secret}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = session.Close() })
	fixture.session = session
	fixture.key = key.Secret
	return fixture
}

func createCopiedPolicies(t *testing.T, api testAPI, policies []summaryPolicyView, blockID int64) []int64 {
	t.Helper()
	var baseSpec json.RawMessage
	for _, policy := range policies {
		if policy.ID == blockID {
			baseSpec = policy.Spec
		}
	}
	if len(baseSpec) == 0 {
		t.Fatal("block baseline spec missing")
	}
	ids := []int64{}
	for i := 0; i < 4; i++ {
		var spec map[string]any
		if e := json.Unmarshal(baseSpec, &spec); e != nil {
			t.Fatal(e)
		}
		spec["name"] = fmt.Sprintf("Custom policy %d", i+1)
		ids = append(ids, mustID(t, api.call("POST", "/api/policies", map[string]any{"spec": spec, "applications": []any{}}, 200)))
	}
	return ids
}

func addGroupAndExclusions(t *testing.T, api testAPI, policies []summaryPolicyView, blockID, groupRuleID int64) {
	t.Helper()
	var view summaryPolicyView
	for _, policy := range policies {
		if policy.ID == blockID {
			view = policy
		}
	}
	var spec map[string]any
	if e := json.Unmarshal(view.Spec, &spec); e != nil {
		t.Fatal(e)
	}
	spec["groups"] = append(groupsFromSpec(spec), map[string]any{"name": "Summary group", "path_prefix": "/admin", "methods": []string{"GET"}, "rule_ids": []int64{groupRuleID}})
	managed, ok := spec["managed_signatures"].(map[string]any)
	if !ok || managed == nil {
		t.Fatal("baseline has no managed signatures")
	}
	managed["excluded_rule_ids"] = []int{942120}
	managed["scoped_exclusions"] = []map[string]any{{"rule_ids": []int{942100}, "path_prefix": "/search", "parameters": []string{"q"}}}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", blockID), map[string]any{"spec": spec, "revision": view.Revision, "applications": view.Applications}, 200)
}

func groupsFromSpec(spec map[string]any) []map[string]any {
	out := []map[string]any{}
	if groups, ok := spec["groups"].([]any); ok {
		for _, group := range groups {
			if entry, ok := group.(map[string]any); ok {
				out = append(out, entry)
			}
		}
	}
	return out
}

func callText(ctx context.Context, t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) string {
	t.Helper()
	result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if e != nil || result.IsError {
		t.Fatalf("%s failed: %v %+v", tool, e, result)
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("%s returned %T", tool, result.Content[0])
	}
	return text.Text
}

// buildFollowingAllSummaryFixture starts from the six-policy fixture and makes
// every policy follow the official feed with All available and the complete
// shipped rule package, like an installation upgraded from the previous
// release.
func buildFollowingAllSummaryFixture(t *testing.T) summaryFixture {
	t.Helper()
	f := buildSixPolicySummaryFixture(t)
	ctx := context.Background()
	rows, e := f.app.db.Query(ctx, "SELECT c.id FROM rule_catalog c JOIN built_in_rule_feeds b ON b.feed_id=c.feed_id WHERE b.key='aegis-community' AND c.available AND coalesce(c.metadata->>'deprecated_by','')='' ORDER BY c.id")
	if e != nil {
		t.Fatal(e)
	}
	allIDs := []int64{}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			t.Fatal(e)
		}
		allIDs = append(allIDs, id)
	}
	rows.Close()
	if len(allIDs) <= f.recommendedCount {
		t.Fatalf("shipped package has %d rules, recommended %d", len(allIDs), f.recommendedCount)
	}
	for _, view := range readSummaryPolicies(t, f.api, "/api/policies") {
		var spec map[string]any
		if e := json.Unmarshal(view.Spec, &spec); e != nil {
			t.Fatal(e)
		}
		community, ok := spec["community_mitigations"].(map[string]any)
		if !ok || community == nil {
			community = map[string]any{}
			spec["community_mitigations"] = community
		}
		community["enabled"] = true
		community["mode"] = "inherit"
		community["update_mode"] = "follow"
		community["selection"] = "all"
		community["rule_ids"] = allIDs
		spec["groups"] = []any{}
		f.api.call("PUT", fmt.Sprintf("/api/policies/%d", view.ID), map[string]any{
			"spec": spec, "revision": view.Revision, "applications": view.Applications}, 200)
	}
	return f
}

// TestRecommendedStartBudget measures the sequence the bundled skill and the
// server instructions recommend before any work: read the skill, list the
// permitted operations, read the application and policy summaries, and read
// the rule schema. On a stack with 6 policies it must stay below 34 KB, also
// when every following policy carries All available with the complete shipped
// package and the Recommended offer must stay compact (counts only).
func TestRecommendedStartBudget(t *testing.T) {
	t.Parallel()
	scenarios := []struct {
		name  string
		build func(*testing.T) summaryFixture
	}{
		{"recommended installation", buildSixPolicySummaryFixture},
		{"following policies on All available", buildFollowingAllSummaryFixture},
	}
	for _, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			f := scenario.build(t)
			calls := []struct {
				tool string
				args map[string]any
			}{
				{"get_agent_skill", map[string]any{}},
				{"list_management_operations", map[string]any{}},
				{"list_applications", map[string]any{}},
				{"list_policies", map[string]any{}},
				{"get_rule_schema", map[string]any{}},
			}
			total := 0
			for _, call := range calls {
				text := callText(f.ctx, t, f.session, call.tool, call.args)
				total += len(text)
				t.Logf("%s: %d bytes", call.tool, len(text))
			}
			if total >= 34*1024 {
				t.Fatalf("recommended start reads %d bytes on 6 policies; budget is %d", total, 34*1024)
			}
			if len(f.customIDs)+2 != 6 {
				t.Fatalf("fixture has %d policies, want 6", len(f.customIDs)+2)
			}
		})
	}
}

// TestListSummariesAndCompleteReads pins the default summaries, counts, and
// the documented complete reads that keep every field readable on request.
func TestListSummariesAndCompleteReads(t *testing.T) {
	t.Parallel()
	f := buildSixPolicySummaryFixture(t)
	summaryText := callText(f.ctx, t, f.session, "list_policies", map[string]any{})
	if strings.Contains(summaryText, `"spec"`) {
		t.Fatal("list_policies default summary carries a policy spec")
	}
	var summaries []struct {
		ID       int64           `json:"id"`
		Name     string          `json:"name"`
		Mode     string          `json:"mode"`
		Revision int64           `json:"revision"`
		BuiltIn  bool            `json:"built_in"`
		Apps     json.RawMessage `json:"applications"`
		Counts   policyCounts    `json:"counts"`
		Notice   bool            `json:"client_risk_zero_weights_notice"`
	}
	if e := json.Unmarshal([]byte(summaryText), &summaries); e != nil {
		t.Fatal(e)
	}
	if len(summaries) != 6 {
		t.Fatalf("summary policies %d, want 6", len(summaries))
	}
	foundBlock := false
	for _, row := range summaries {
		if row.ID != f.blockID {
			continue
		}
		foundBlock = true
		if row.Name != "Baseline protection" || row.Mode != "block" || row.Revision < 2 {
			t.Fatalf("baseline summary fields: %+v", row)
		}
		if row.Counts.Rules != f.recommendedCount+1 || row.Counts.Exclusions != 2 || row.Counts.Groups != 1 {
			t.Fatalf("baseline summary counts: %+v (recommended %d)", row.Counts, f.recommendedCount)
		}
	}
	if !foundBlock {
		t.Fatal("baseline policy missing from summary")
	}
	fullText := callText(f.ctx, t, f.session, "list_policies", map[string]any{"input": map[string]any{"detail": "full"}})
	if !strings.Contains(fullText, `"spec"`) || len(fullText) <= len(summaryText) {
		t.Fatalf("list_policies detail full is not the complete list: %d bytes", len(fullText))
	}
	oneText := callText(f.ctx, t, f.session, "get_policy", map[string]any{"id": f.blockID})
	if !strings.Contains(oneText, `"spec"`) || !strings.Contains(oneText, `"built_in"`) || !strings.Contains(oneText, `"applications"`) {
		t.Fatalf("get_policy missing complete fields: %.200s", oneText)
	}
	if bad := callTextError(f.ctx, t, f.session, "list_policies", map[string]any{"input": map[string]any{"detail": "everything"}}); !strings.Contains(bad, "detail must be summary or full") {
		t.Fatalf("invalid detail not refused: %q", bad)
	}
	if missing := callTextError(f.ctx, t, f.session, "get_policy", map[string]any{"id": 999999}); !strings.Contains(missing, "policy not found") {
		t.Fatalf("unknown policy error: %q", missing)
	}
	if license := callText(f.ctx, t, f.session, "get_agent_skill", map[string]any{"include_license": true}); !strings.Contains(license, "aegis-waf/LICENSE") || !strings.Contains(license, "aegis-waf/SKILL.md") {
		t.Fatal("get_agent_skill include_license did not return the LICENSE beside the skill")
	}
	startSkill := callText(f.ctx, t, f.session, "get_agent_skill", map[string]any{})
	if !strings.Contains(startSkill, "aegis-waf/SKILL.md") || strings.Contains(startSkill, "aegis-waf/references/") {
		t.Fatal("get_agent_skill default is not only the start text")
	}
	for name, marker := range map[string]string{
		"references/permissions.md": "# Permissions and connection",
		"references/playbooks.md":   "# Playbooks to use or adapt",
	} {
		reference := callText(f.ctx, t, f.session, "get_agent_skill", map[string]any{"file": name})
		if !strings.Contains(reference, marker) || strings.Contains(reference, "aegis-waf/SKILL.md") {
			t.Fatalf("get_agent_skill file %s did not return only that reference", name)
		}
	}
	if bad := callTextError(f.ctx, t, f.session, "get_agent_skill", map[string]any{"file": "references/missing.md"}); !strings.Contains(bad, "unknown skill file") {
		t.Fatalf("unknown skill file error: %q", bad)
	}
	// The REST routes keep their complete defaults and offer the same
	// summaries and single-policy reads.
	if !strings.Contains(string(f.api.call("GET", "/api/policies", nil, 200)), `"spec"`) {
		t.Fatal("GET /api/policies default lost the complete list")
	}
	restSummary := string(f.api.call("GET", "/api/policies?summary=true", nil, 200))
	if strings.Contains(restSummary, `"spec"`) || !strings.Contains(restSummary, `"counts"`) {
		t.Fatal("GET /api/policies?summary=true is not the summary list")
	}
	one := string(f.api.call("GET", fmt.Sprintf("/api/policies/%d", f.blockID), nil, 200))
	if !strings.Contains(one, `"spec"`) || !strings.HasPrefix(one, "{") {
		t.Fatalf("GET /api/policies/{id} is not one complete policy: %.120s", one)
	}
	f.api.call("GET", "/api/policies/999999", nil, 404)

	appsText := callText(f.ctx, t, f.session, "list_applications", map[string]any{})
	if strings.Contains(appsText, `"upstream"`) || strings.Contains(appsText, `"protection":`) {
		t.Fatalf("list_applications summary carries complete settings: %.200s", appsText)
	}
	if !strings.Contains(appsText, `"protection_status"`) || !strings.Contains(appsText, `"hostnames"`) {
		t.Fatalf("list_applications summary missing fields: %.200s", appsText)
	}
	appsFull := callText(f.ctx, t, f.session, "list_applications", map[string]any{"input": map[string]any{"detail": "full"}})
	if !strings.Contains(appsFull, `"upstream"`) {
		t.Fatal("list_applications detail full lost the complete configuration")
	}
	if sitesSummary := string(f.api.call("GET", "/api/sites?summary=true", nil, 200)); strings.Contains(sitesSummary, `"upstream"`) || !strings.Contains(sitesSummary, `"protection_status"`) {
		t.Fatalf("GET /api/sites?summary=true is not the summary list: %.200s", sitesSummary)
	}
	if !strings.Contains(string(f.api.call("GET", "/api/sites", nil, 200)), `"upstream"`) {
		t.Fatal("GET /api/sites default lost the complete list")
	}

	rulesText := callText(f.ctx, t, f.session, "list_rules", map[string]any{})
	if strings.Contains(rulesText, `"spec"`) || !strings.Contains(rulesText, `"name"`) || !strings.Contains(rulesText, `"status"`) {
		t.Fatalf("list_rules summary shape: %.200s", rulesText)
	}
	if !strings.Contains(rulesText, `"effective":false`) || !strings.Contains(rulesText, `"effective_reason":"assigned_policy"`) || !strings.Contains(rulesText, `"effective_policies"`) || !strings.Contains(rulesText, "Baseline protection (Observe)") {
		t.Fatalf("list_rules summary lost the rule effectiveness fields: %.400s", rulesText)
	}
	rulesFull := callText(f.ctx, t, f.session, "list_rules", map[string]any{"input": map[string]any{"detail": "full"}})
	if !strings.Contains(rulesFull, `"spec"`) || !strings.Contains(rulesFull, `"effective_scope"`) {
		t.Fatal("list_rules detail full lost the rule specs or effectiveness fields")
	}
	if rulesSummary := string(f.api.call("GET", "/api/rules?summary=true", nil, 200)); strings.Contains(rulesSummary, `"spec"`) || !strings.Contains(rulesSummary, `"action"`) {
		t.Fatalf("GET /api/rules?summary=true is not the summary list: %.200s", rulesSummary)
	}
	if !strings.Contains(string(f.api.call("GET", "/api/rules", nil, 200)), `"spec"`) {
		t.Fatal("GET /api/rules default lost the complete list")
	}
}

// TestScopedKeySummaryReads proves a key limited to one application still
// gets the summary list filtered to its policies and that get_policy refuses
// a policy assigned only to another application.
func TestScopedKeySummaryReads(t *testing.T) {
	t.Parallel()
	f := buildSixPolicySummaryFixture(t)
	mustID(t, f.api.call("POST", "/api/sites", map[string]any{"name": "Other app", "hostnames": []string{"other-summary.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false, "initial_policy_id": f.customIDs[0]}, 200))
	object := mustID(t, f.api.call("POST", "/api/address-objects", map[string]string{"name": "Scoped summary agent", "value": "127.0.0.1"}, 200))
	var key struct {
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(f.api.call("POST", "/api/agent-keys", map[string]any{"name": "Scoped summary agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}, "scopes": []string{"read"}, "application_scope": []int64{f.siteID}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewTLSServer(f.app.Management())
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	t.Cleanup(cancel)
	session, e := mcp.NewClient(&mcp.Implementation{Name: "scoped-summary", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{server.Client().Transport, key.Secret}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = session.Close() })
	var rows []struct {
		ID    int64           `json:"id"`
		Specs json.RawMessage `json:"spec"`
	}
	if e := json.Unmarshal([]byte(callText(ctx, t, session, "list_policies", map[string]any{})), &rows); e != nil {
		t.Fatal(e)
	}
	if len(rows) != 1 || rows[0].ID != f.observeID || len(rows[0].Specs) != 0 {
		t.Fatalf("scoped list_policies rows: %+v", rows)
	}
	if one := callText(ctx, t, session, "get_policy", map[string]any{"id": f.observeID}); !strings.Contains(one, `"spec"`) {
		t.Fatal("scoped get_policy did not return the in-scope policy")
	}
	if refused := callTextError(ctx, t, session, "get_policy", map[string]any{"id": f.customIDs[0]}); !strings.Contains(refused, "outside this key's application scope") {
		t.Fatalf("out-of-scope get_policy was not refused: %q", refused)
	}
}

func callTextError(ctx context.Context, t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) string {
	t.Helper()
	result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if e != nil || !result.IsError {
		t.Fatalf("%s accepted invalid input: %v %+v", tool, e, result)
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("%s returned %T", tool, result.Content[0])
	}
	return text.Text
}
