package app

// TestListPoliciesFieldsMCP pins the list_policies MCP response shape: each
// policy entry carries its built_in flag and applications assignments, so an
// agent learns the basics from one list call instead of per-policy callbacks
// (#137). Mirrors GET /api/policies.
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
		BuiltIn  *bool           `json:"built_in"`
		Apps     *[]assignment   `json:"applications"`
		Spec     json.RawMessage `json:"spec"`
		Revision int64           `json:"revision"`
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
}

type assignment struct {
	SiteID      int64    `json:"site_id"`
	SourceCIDRs []string `json:"source_cidrs"`
	Priority    int      `json:"priority"`
}
