package app

// TestListPoliciesFieldsMCP pins the list_policies MCP response shape: the
// default response is a summary carrying id, name, mode, revision, built_in
// and applications assignments without rule specs (#610), so an agent learns
// the basics from one list call instead of per-policy callbacks. Mirrors GET
// /api/policies. The complete list stays readable with detail full and one
// policy with get_policy.
import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestListPoliciesFieldsMCP(t *testing.T) {
	a, _, api, _, _ := captchaFixture(t)
	var baselineID int64
	if e := a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baselineID); e != nil {
		t.Fatal(e)
	}
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"name": "Assigned app", "hostnames": []string{"assigned.test"}, "upstream": "http://127.0.0.1:9", "enabled": true, "redirect_https": false, "initial_policy_id": baselineID}, 200))
	custom := mustID(t, api.call("POST", "/api/policies", adminTestPolicy("Unassigned"), 200))
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Fields agent", "value": "127.0.0.1"}, 200))
	var key struct {
		Secret string `json:"api_key"`
	}
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	if e := json.Unmarshal(api.call("POST", "/api/agent-keys", map[string]any{"name": "Fields agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}}, "scopes": []string{"read"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	if key.Secret == "" {
		t.Fatal("missing one-time key")
	}
	server := httptest.NewTLSServer(a.Management())
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	session, e := mcp.NewClient(&mcp.Implementation{Name: "fields-test", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{server.Client().Transport, key.Secret}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_policies", Arguments: map[string]any{}})
	if e != nil || result.IsError {
		t.Fatalf("list_policies %v %+v", e, result)
	}
	var list []struct {
		ID       int64           `json:"id"`
		Name     string          `json:"name"`
		Mode     string          `json:"mode"`
		BuiltIn  *bool           `json:"built_in"`
		Apps     *[]assignment   `json:"applications"`
		Spec     json.RawMessage `json:"spec"`
		Revision int64           `json:"revision"`
		Counts   *policyCounts   `json:"counts"`
	}
	content, ok := result.Content[0].(*mcp.TextContent)
	if !ok || content.Text == "" {
		t.Fatalf("unexpected list_policies content: %+v", result.Content[0])
	}
	if e := json.Unmarshal([]byte(content.Text), &list); e != nil {
		t.Fatal(e)
	}
	entries := map[int64]int{}
	for i, item := range list {
		entries[item.ID] = i
	}
	for _, want := range []struct {
		id       int64
		builtIn  bool
		assigned bool
	}{
		{baselineID, true, true},
		{custom, false, false},
	} {
		i, ok := entries[want.id]
		if !ok {
			t.Fatalf("policy %d missing from list_policies", want.id)
		}
		if list[i].BuiltIn == nil || *list[i].BuiltIn != want.builtIn {
			t.Fatalf("policy %d built_in: got %v want %v", want.id, list[i].BuiltIn, want.builtIn)
		}
		if list[i].Apps == nil {
			t.Fatalf("policy %d: applications missing from list_policies", want.id)
		}
		if list[i].Spec != nil || list[i].Counts == nil {
			t.Fatalf("policy %d: list_policies default is not a summary: spec=%s counts=%v", want.id, list[i].Spec, list[i].Counts)
		}
		if list[i].Name == "" || list[i].Mode == "" {
			t.Fatalf("policy %d: summary missing name or mode: %+v", want.id, list[i])
		}
		if want.assigned {
			found := false
			for _, as := range *list[i].Apps {
				if as.SiteID == site {
					found = true
				}
			}
			if !found {
				t.Fatalf("policy %d: assignment to site %d missing from %v", want.id, site, *list[i].Apps)
			}
		} else if len(*list[i].Apps) != 0 {
			t.Fatalf("policy %d: unexpected applications %v", want.id, *list[i].Apps)
		}
	}
	fullResult, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_policies", Arguments: map[string]any{"input": map[string]any{"detail": "full"}}})
	if e != nil || fullResult.IsError {
		t.Fatalf("list_policies detail full %v %+v", e, fullResult)
	}
	var fullList []struct {
		ID   int64           `json:"id"`
		Spec json.RawMessage `json:"spec"`
	}
	fullContent, ok := fullResult.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("list_policies detail full returned %T", fullResult.Content[0])
	}
	if e := json.Unmarshal([]byte(fullContent.Text), &fullList); e != nil {
		t.Fatal(e)
	}
	for _, want := range []int64{baselineID, custom} {
		found := false
		for _, item := range fullList {
			if item.ID == want && len(item.Spec) > 0 {
				found = true
			}
		}
		if !found {
			t.Fatalf("policy %d missing its spec from list_policies detail full", want)
		}
	}
	oneResult, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_policy", Arguments: map[string]any{"id": custom}})
	if e != nil || oneResult.IsError {
		t.Fatalf("get_policy %v %+v", e, oneResult)
	}
	var one struct {
		ID   int64           `json:"id"`
		Spec json.RawMessage `json:"spec"`
	}
	oneContent, ok := oneResult.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("get_policy returned %T", oneResult.Content[0])
	}
	if e := json.Unmarshal([]byte(oneContent.Text), &one); e != nil || one.ID != custom || len(one.Spec) == 0 {
		t.Fatalf("get_policy returned %s err=%v", oneContent.Text, e)
	}
}

type assignment struct {
	SiteID      int64    `json:"site_id"`
	SourceCIDRs []string `json:"source_cidrs"`
	Priority    int      `json:"priority"`
}
