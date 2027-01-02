package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// rawCall posts a raw string body through the admin session so decode
// failures can be asserted on exact malformed input.
func rawCall(c testAPI, method, path, body string, want int) string {
	c.t.Helper()
	r, e := http.NewRequestWithContext(context.Background(), method, c.base+path, strings.NewReader(body))
	if e != nil {
		c.t.Fatal(e)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Requested-With", "aegis-waf")
	r.Header.Set("X-CSRF-Token", c.csrf)
	res, e := c.client.Do(r)
	if e != nil {
		c.t.Fatal(e)
	}
	defer res.Body.Close()
	data, e := io.ReadAll(res.Body)
	if e != nil {
		c.t.Fatal(e)
	}
	if res.StatusCode != want {
		c.t.Fatalf("%s %s: got %d want %d: %s", method, path, res.StatusCode, want, data)
	}
	return string(data)
}

type roundTripPolicyView struct {
	ID           int64              `json:"id"`
	Revision     int64              `json:"revision"`
	BuiltIn      bool               `json:"built_in"`
	Spec         json.RawMessage    `json:"spec"`
	Applications []policyAssignment `json:"applications"`
}

func readPolicyList(t *testing.T, api testAPI) []roundTripPolicyView {
	t.Helper()
	var rows []roundTripPolicyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	return rows
}

func findRoundTripPolicy(t *testing.T, rows []roundTripPolicyView, id int64) roundTripPolicyView {
	t.Helper()
	for _, row := range rows {
		if row.ID == id {
			return row
		}
	}
	t.Fatal("policy missing from read view", id)
	return roundTripPolicyView{}
}

// TestPolicySpecRoundTripAPI proves a policy read from GET /api/policies can
// be sent back as the write spec unchanged: the view's expanded
// community_mitigations.rules and groups[].rules arrays are accepted
// verbatim and derive the same rule selection, preserving frozen snapshots.
func TestPolicySpecRoundTripAPI(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	var ids []int64
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id int64
		if e := rows.Scan(&id); e != nil {
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) < 2 {
		t.Fatal("bundled catalogue unavailable before network sync", ids)
	}
	groupRule, otherRule := ids[0], ids[1]
	p := policyInput{Spec: policySpecInput{Name: "Round trip", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Scoped mitigation", RuleIDs: []int64{groupRule}}}, Community: &policyCommunityInput{Enabled: true, RuleIDs: ids}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	id := mustID(t, api.call("POST", "/api/policies", p, 200))
	path := fmt.Sprintf("/api/policies/%d", id)
	row := findRoundTripPolicy(t, readPolicyList(t, api), id)
	var spec policySpec
	if e := json.Unmarshal(row.Spec, &spec); e != nil {
		t.Fatal(e)
	}
	if len(spec.Community.Rules) != len(ids) || len(spec.Groups) != 1 || len(spec.Groups[0].Rules) != 1 || spec.Groups[0].Rules[0].RuleID != groupRule {
		t.Fatal("read view does not carry the saved selection", len(spec.Community.Rules), spec.Groups)
	}
	if spec.Groups[0].Rules[0].Feed == nil || spec.Community.Rules[0].Feed == nil {
		t.Fatal("read view lost catalogue provenance")
	}
	// Send the read spec back unchanged. Before the round-trip fix this
	// failed with 400 unknown field "rules" on both arrays.
	api.call("PUT", path, map[string]any{"spec": row.Spec, "revision": row.Revision, "applications": row.Applications}, 200)
	saved := findRoundTripPolicy(t, readPolicyList(t, api), id)
	if saved.Revision != row.Revision+1 {
		t.Fatal("verbatim round-trip did not create a new revision", saved.Revision)
	}
	var savedSpec policySpec
	if e := json.Unmarshal(saved.Spec, &savedSpec); e != nil {
		t.Fatal(e)
	}
	if len(savedSpec.Community.Rules) != len(ids) || len(savedSpec.Groups) != 1 || len(savedSpec.Groups[0].Rules) != 1 || savedSpec.Groups[0].Rules[0].RuleID != groupRule {
		t.Fatal("round-trip changed the rule selection", len(savedSpec.Community.Rules), savedSpec.Groups)
	}
	if savedSpec.Groups[0].Rules[0].Feed == nil || savedSpec.Community.Rules[0].Feed == nil {
		t.Fatal("round-trip refreshed frozen rule snapshots")
	}
	// Explicit rule_ids still win when a client sends both shapes at once.
	// The body is raw JSON so the wire shape itself is under test.
	groupEcho := mustJSON(t, savedSpec.Groups[0].Rules)
	communityEcho := mustJSON(t, savedSpec.Community.Rules)
	combined := fmt.Sprintf(`{"spec":{"name":"Round trip","mode":"block","requests_per_second":20,"burst":60,"site_requests_per_second":1000,"site_burst":2000,"groups":[{"name":"Scoped mitigation","rule_ids":[%d],"rules":%s}],"community_mitigations":{"enabled":true,"rules":%s}},"revision":%d,"applications":[{"site_id":%d,"source_cidrs":[],"priority":10000}]}`, otherRule, groupEcho, communityEcho, saved.Revision, site)
	rawCall(api, "PUT", path, combined, 200)
	merged := findRoundTripPolicy(t, readPolicyList(t, api), id)
	var mergedSpec policySpec
	if e := json.Unmarshal(merged.Spec, &mergedSpec); e != nil {
		t.Fatal(e)
	}
	if len(mergedSpec.Groups[0].Rules) != 1 || mergedSpec.Groups[0].Rules[0].RuleID != otherRule {
		t.Fatal("rule_ids did not take precedence over echoed rules", mergedSpec.Groups)
	}
	if len(mergedSpec.Community.Rules) != len(ids) {
		t.Fatal("community selection derived from rules changed", len(mergedSpec.Community.Rules))
	}
	// Decode failures name the offending field, path and type, or the
	// malformed JSON offset, without echoing request values.
	if body := rawCall(api, "POST", "/api/policies", `{"spec":{"community_mitigations":{"mystery":true}}}`, 400); !strings.Contains(body, `unknown field \"mystery\"`) {
		t.Fatal("unknown field not named", body)
	}
	if body := rawCall(api, "POST", "/api/policies", `{"spec":{"community_mitigations":{"rule_ids":"nope"}}}`, 400); !strings.Contains(body, "community_mitigations.rule_ids") || !strings.Contains(body, "expected an array, got string") {
		t.Fatal("wrong type without field path", body)
	}
	if body := rawCall(api, "POST", "/api/policies", `{"spec": nope}`, 400); !strings.Contains(body, "malformed JSON at byte offset") {
		t.Fatal("malformed JSON offset missing", body)
	}
	if body := rawCall(api, "POST", "/api/policies", `{"spec":{"name":"trunc`, 400); !strings.Contains(body, "request body is empty or truncated") {
		t.Fatal("truncated body not reported", body)
	}
	if body := rawCall(api, "POST", "/api/policies", ``, 400); !strings.Contains(body, "request body is empty or truncated") {
		t.Fatal("empty body not reported", body)
	}
}

// TestBaselinePolicyRoundTripMCP reads the shipped Baseline policy through
// MCP, modifies one field, simulates the exact write and applies it with the
// simulation receipt: the read → modify → simulate → save loop agents are
// told to follow (#112).
func TestBaselinePolicyRoundTripMCP(t *testing.T) {
	t.Parallel()
	a, _, api, _, _ := captchaFixture(t)
	var baselineID int64
	if e := a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baselineID); e != nil {
		t.Fatal(e)
	}
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Round-trip agent", "value": "127.0.0.1"}, 200))
	var key struct {
		Secret string `json:"api_key"`
	}
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	if e := json.Unmarshal(api.call("POST", "/api/agent-keys", map[string]any{"name": "Round-trip agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}, "scopes": []string{"read", "enforce"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	if key.Secret == "" {
		t.Fatal("missing one-time key")
	}
	server := httptest.NewTLSServer(a.Management())
	defer server.Close()
	connectCtx, cancelConnect := mcpCallContext()
	defer cancelConnect()
	client := mcp.NewClient(&mcp.Implementation{Name: "round-trip-test", Version: "1"}, nil)
	session, e := client.Connect(connectCtx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{server.Client().Transport, key.Secret}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	call := func(tool string, args map[string]any, wantError bool) string {
		t.Helper()
		result, e := mcpCallTool(session, &mcp.CallToolParams{Name: tool, Arguments: args})
		if e != nil || result.IsError != wantError {
			t.Fatalf("%s error=%v result=%+v", tool, e, result)
		}
		content, ok := result.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatalf("%s returned %T instead of text content", tool, result.Content[0])
		}
		return content.Text
	}
	readList := func() (int64, map[string]any) {
		t.Helper()
		var item struct {
			ID       int64           `json:"id"`
			Revision int64           `json:"revision"`
			Spec     json.RawMessage `json:"spec"`
		}
		if e := json.Unmarshal([]byte(call("get_policy", map[string]any{"id": baselineID}, false)), &item); e != nil || item.ID != baselineID {
			t.Fatal(e, item.ID)
		}
		decoder := json.NewDecoder(strings.NewReader(string(item.Spec)))
		decoder.UseNumber()
		var spec map[string]any
		if e := decoder.Decode(&spec); e != nil {
			t.Fatal(e)
		}
		return item.Revision, spec
	}
	revision, spec := readList()
	community, ok := spec["community_mitigations"].(map[string]any)
	if !ok {
		t.Fatal("shipped baseline has no community_mitigations object")
	}
	rules, ok := community["rules"].([]any)
	if !ok {
		t.Fatal("shipped baseline community_mitigations has no rules list")
	}
	if len(rules) == 0 {
		t.Fatal("shipped baseline carries no community mitigations to round-trip")
	}
	// Modify exactly one field.
	spec["description"] = "Baseline protection round-tripped through MCP."
	payload := map[string]any{"spec": spec, "revision": revision, "applications": []any{}}
	policyPath := fmt.Sprintf("/api/policies/%d", baselineID)
	simulate := map[string]any{"method": "PUT", "path": policyPath, "input": payload, "test_payloads": []any{map[string]any{"host": "bot.test", "method": "GET", "path": "/", "headers": map[string]string{"User-Agent": "Mozilla/5.0 round-trip", "Accept": "text/html"}, "expected": "allow"}}}
	var receipt struct {
		ID       string `json:"simulation_id"`
		Eligible bool   `json:"eligible_for_enforcement"`
	}
	if e := json.Unmarshal([]byte(call("simulate_rule_impact", simulate, false)), &receipt); e != nil {
		t.Fatal(e)
	}
	if !receipt.Eligible || receipt.ID == "" {
		t.Fatal("baseline round-trip simulation not eligible", receipt)
	}
	call("save_policy", map[string]any{"id": baselineID, "input": payload, "simulation_id": receipt.ID}, false)
	nextRevision, nextSpec := readList()
	if nextRevision != revision+1 {
		t.Fatal("MCP round-trip did not create a new revision", nextRevision)
	}
	if nextSpec["description"] != spec["description"] {
		t.Fatal("modified field not saved", nextSpec["description"])
	}
	nextCommunity, ok := nextSpec["community_mitigations"].(map[string]any)
	if !ok {
		t.Fatal("round-tripped baseline has no community_mitigations object")
	}
	nextRules, ok := nextCommunity["rules"].([]any)
	if !ok {
		t.Fatal("round-tripped baseline community_mitigations has no rules list")
	}
	if len(nextRules) != len(rules) {
		t.Fatal("round-trip changed the community selection", len(nextRules), len(rules))
	}
	// The same failure mode that motivated #112 now names the field through
	// the MCP surface too, instead of a bare "invalid JSON request".
	broken := map[string]any{"spec": map[string]any{"name": "Broken", "mode": "block", "mystery_field": true}, "revision": nextRevision, "applications": []any{}}
	if text := call("simulate_rule_impact", map[string]any{"method": "PUT", "path": policyPath, "input": broken}, true); !strings.Contains(text, `unknown field \"mystery_field\"`) {
		t.Fatal("MCP decode failure does not name the field", text)
	}
}
