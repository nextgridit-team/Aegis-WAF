package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestAgentSkillClientRiskPlaybook pins the client-risk investigation and
// forgiveness section of the bundled playbooks reference: the MCP-only routes,
// the permissions each route needs, the evidence fields and the other controls
// it must be separated from, the boundaries and audit of a forgive, and the
// expiry and backend-failure handling. The skill drift test checks the
// section's tool, route and scope claims against the live catalog; the subtest
// here pins the simulation, tighten-only and proposal boundaries the section
// states against the same live functions.
func TestAgentSkillClientRiskPlaybook(t *testing.T) {
	t.Parallel()
	files, e := agentSkillFiles()
	if e != nil {
		t.Fatal(e)
	}
	var playbooks string
	for _, file := range files {
		if file.Path == "aegis-waf/references/playbooks.md" {
			playbooks = file.Content
		}
	}
	section := agentSkillSection(playbooks, "## Investigate a client-risk record and decide whether to forgive")
	if section == "" {
		t.Fatal("bundled playbooks reference has no client-risk investigation and forgiveness section")
	}
	cases := []struct {
		name    string
		markers []string
	}{
		{"uses the MCP routes", []string{"management_read", "management_operation", "get_management_contract", "GET /api/client-risk?site_id=", "GET /api/client-risk/{id}", "POST /api/client-risk/{id}/forgive", `{"method":"GET","path":"/api/client-risk?site_id=1&limit=50"}`}},
		{"names each permission", []string{"(Evidence)", "(Read)", "(Enforce)"}},
		{"reads the record evidence", []string{"identity_kind", "client_ip", "half_life_s", "tier", "expires_at", "blocked_until", "contributions", "robots_ignored", "honeypot_fields", "bot_reputation"}},
		{"separates other controls", []string{"rule match", "temporary block", "CIDR allow", "risk_elevated", "risk_challenge", "risk_block", "risk_long_block"}},
		{"states the uncertainty", []string{"aggregate counts", "NAT", "unknown", "never quote request paths"}},
		{"states the forgiveness semantics and boundaries", []string{"not an exemption", "can accumulate again", "risk.client_forgiven", "grant", "no simulation receipt", "simulation_id", "propose_change", "application_scope", "tighten_only", "404", "503", "risk state unavailable"}},
		{"describes readback and benign verification", []string{"Read back", "benign", "cannot be undone"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, marker := range tc.markers {
				if !strings.Contains(section, marker) {
					t.Errorf("client-risk playbook is missing %q", marker)
				}
			}
		})
	}
	t.Run("matches the live catalog and boundary", func(t *testing.T) {
		catalog := agentOperationCatalog()
		for pattern, scope := range map[string]string{
			"GET /api/client-risk":               "evidence",
			"GET /api/client-risk/{id}":          "evidence",
			"POST /api/client-risk/{id}/forgive": "enforce",
		} {
			if !strings.Contains(section, pattern) {
				t.Errorf("client-risk playbook does not name %q", pattern)
			}
			if catalog[pattern] != scope {
				t.Errorf("catalog scope for %q = %q, want %q", pattern, catalog[pattern], scope)
			}
		}
		if requiresRuleSimulation("POST /api/client-risk/{id}/forgive") {
			t.Fatal("the playbook says forgive needs no simulation receipt, but the gate requires one")
		}
		if agentTightenWriteRoutes["POST /api/client-risk/{id}/forgive"] {
			t.Fatal("the playbook says a tighten-only key may not forgive, but the tighten allowlist admits it")
		}
		if proposalRouteAllowed("POST /api/client-risk/{id}/forgive") {
			t.Fatal("the playbook says a Propose key cannot stage a forgive, but the route is proposable")
		}
	})
}

// clientRiskMCPClient opens an MCP client session against the fixture server
// for one key secret, mirroring boundaryKeySession without holding the server
// value.
func clientRiskMCPClient(t *testing.T, api testAPI, secret string) boundaryClient {
	t.Helper()
	ctx, cancel := mcpCallContext()
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "client-risk-test", Version: "1"}, nil)
	session, e := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: api.base + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{api.client.Transport, secret}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := session.Close(); e != nil {
			t.Log(e)
		}
	})
	return boundaryClient{t: t, session: session}
}

// clientRiskPeerObject returns the fixture's loopback address object id so a
// test-created key passes the connecting-address restriction.
func clientRiskPeerObject(t *testing.T, api testAPI) int64 {
	t.Helper()
	var objects []struct {
		ID    int64  `json:"id"`
		Value string `json:"value"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/address-objects", nil, 200), &objects); e != nil {
		t.Fatal(e)
	}
	for _, object := range objects {
		if object.Value == "127.0.0.1" {
			return object.ID
		}
	}
	t.Fatal("fixture has no loopback address object")
	return 0
}

// TestClientRiskAgentScopesAndForgive drives the client-risk route scopes and
// boundaries through the generic MCP tools: the evidence reads, the enforce
// forgive, the refusal of read-only, application-scoped and tighten-only keys,
// the refusal of simulate_rule_impact with no receipt needed, and the audited
// readback that ends with the record gone and a repeat forgive as a 404.
func TestClientRiskAgentScopesAndForgive(t *testing.T) {
	f := newManagementReadFixture(t)
	key := strings.Repeat("ab", 32)
	// Seed the score in the middle of the log band (thresholds 10, 25, 50,
	// 100) with a long half-life: the score decays lazily at read time, so a
	// score on the threshold, or one with a short half-life, can fall below
	// threshold-riskEpsilon between the contribution and the forgive call
	// under the race detector, and the tier then reads none while the rounded
	// score still equals the threshold.
	var counts [riskSignalCount]int
	counts[riskSignalScannerPaths] = 20
	f.a.riskScores.contribute(time.Now(), riskOperation{
		site: f.siteA, ip: "198.51.100.7", halfLife: 24 * time.Hour, thresholds: [4]int{10, 25, 50, 100},
		weights: defaultClientRiskWeights().array(), writes: []riskWrite{{key: key, kind: "ip", counts: counts}},
	})
	id := base64.RawURLEncoding.EncodeToString([]byte(key))
	listPath := fmt.Sprintf("/api/client-risk?site_id=%d&limit=50", f.siteA)
	explainPath := "/api/client-risk/" + id
	forgivePath := explainPath + "/forgive"

	f.read.mustRefuse("management_read", map[string]any{"method": "GET", "path": listPath}, "additional permission")
	f.full.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/client-risk"}, "site_id")
	listed := f.full.mustCall("management_read", map[string]any{"method": "GET", "path": listPath})
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal([]byte(listed), &listing); e != nil || len(listing.Clients) != 1 || listing.Clients[0].ID != id || listing.Clients[0].Score != 20 || listing.Clients[0].Tier != "log" {
		t.Fatalf("management_read client risk listing = %v %s", e, listed)
	}
	explained := f.full.mustCall("management_read", map[string]any{"method": "GET", "path": explainPath})
	var evidence riskEvidence
	if e := json.Unmarshal([]byte(explained), &evidence); e != nil || evidence.IdentityKind != "ip" || evidence.ClientIP != "198.51.100.7" || evidence.Contributions["scanner_paths"].Count != 20 || evidence.Contributions["scanner_paths"].Points != 20 || evidence.ExpiresAt.IsZero() || evidence.BlockedUntil != nil {
		t.Fatalf("management_read client risk explain = %v %s", e, explained)
	}

	// The playbook's simulation claim: the route needs no receipt and the
	// simulation tool refuses it with that explanation.
	simText, isErr := f.full.call("simulate_rule_impact", map[string]any{"method": "POST", "path": forgivePath, "input": map[string]any{}})
	if !isErr || !strings.Contains(simText, "needs no simulation receipt") {
		t.Fatalf("simulate_rule_impact on forgive = %q isErr=%v", simText, isErr)
	}

	peer := clientRiskPeerObject(t, f.api)
	base := map[string]any{"allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}}
	scopedSecret := boundaryKey(t, f.api, boundaryInput(base, map[string]any{"name": "Client risk scoped", "scopes": []string{"read", "evidence", "enforce"}, "application_scope": []int64{f.siteA}}))
	tightenSecret := boundaryKey(t, f.api, boundaryInput(base, map[string]any{"name": "Client risk tighten", "scopes": []string{"read", "evidence", "enforce"}, "tighten_only": true}))
	scoped := clientRiskMCPClient(t, f.api, scopedSecret)
	tighten := clientRiskMCPClient(t, f.api, tightenSecret)

	scoped.mustRefuse("management_read", map[string]any{"method": "GET", "path": listPath}, "outside this key's application scope")
	scoped.mustRefuse("management_operation", map[string]any{"method": "POST", "path": forgivePath, "input": map[string]any{}}, "outside this key's application scope")
	tighten.mustCall("management_read", map[string]any{"method": "GET", "path": listPath})
	tighten.mustRefuse("management_operation", map[string]any{"method": "POST", "path": forgivePath, "input": map[string]any{}}, "tighten-only keys cannot perform this operation")
	f.read.mustRefuse("management_operation", map[string]any{"method": "POST", "path": forgivePath, "input": map[string]any{}}, "additional permission")
	f.full.mustCall("management_read", map[string]any{"method": "GET", "path": explainPath})

	forgiven := f.full.mustCall("management_operation", map[string]any{"method": "POST", "path": forgivePath})
	var response struct {
		Forgiven   bool   `json:"forgiven"`
		PriorScore int    `json:"prior_score"`
		PriorTier  string `json:"prior_tier"`
	}
	if e := json.Unmarshal([]byte(forgiven), &response); e != nil || !response.Forgiven || response.PriorScore != 20 || response.PriorTier != "log" {
		t.Fatalf("management_operation forgive = %v %s", e, forgiven)
	}
	f.full.mustRefuse("management_read", map[string]any{"method": "GET", "path": explainPath}, "no such client risk record")
	listed = f.full.mustCall("management_read", map[string]any{"method": "GET", "path": listPath})
	if e := json.Unmarshal([]byte(listed), &listing); e != nil || len(listing.Clients) != 0 {
		t.Fatalf("forgiven record must leave the listing: %v %s", e, listed)
	}
	var actor, resource string
	if e := f.a.db.QueryRow(context.Background(), "SELECT actor, resource FROM audit_events WHERE action='risk.client_forgiven'").Scan(&actor, &resource); e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(actor, "agent-key:") || !strings.Contains(resource, id) || !strings.Contains(resource, "prior_score=20") || !strings.Contains(resource, "prior_tier=log") {
		t.Fatalf("forgive audit row = actor %q resource %q", actor, resource)
	}
	f.full.mustRefuse("management_operation", map[string]any{"method": "POST", "path": forgivePath, "input": map[string]any{}}, "no such client risk record")
	var audits int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action='risk.client_forgiven'").Scan(&audits); e != nil || audits != 1 {
		t.Fatalf("forgive audit rows = %d %v", audits, e)
	}
}
