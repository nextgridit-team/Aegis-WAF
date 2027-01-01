package app

import (
	"encoding/json"
	"fmt"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
)

// discoveryResponse is the list_management_operations answer as an agent
// reads it: operations visible to the key's scopes, the key boundary, and the
// compact restriction tags mapped to zero-based positions in operations.
type discoveryResponse struct {
	Operations       []agentOperation  `json:"operations"`
	Boundary         map[string]any    `json:"boundary"`
	RestrictionIndex map[string][]int  `json:"restriction_index"`
	RestrictionHelp  map[string]string `json:"restriction_help"`
}

// discovery reads and validates one key's operation discovery answer.
func (c boundaryClient) discovery() discoveryResponse {
	c.t.Helper()
	text := c.mustCall("list_management_operations", map[string]any{})
	var out discoveryResponse
	if e := json.Unmarshal([]byte(text), &out); e != nil {
		c.t.Fatalf("discovery answer is not JSON: %v %.300s", e, text)
	}
	discoveryIntegrity(c.t, out)
	return out
}

// discoveryIntegrity checks the response's own consistency: every index names
// an operation, every tag has help, and every operation has exactly one
// application-scope restriction.
func discoveryIntegrity(t *testing.T, view discoveryResponse) {
	t.Helper()
	appTags := map[string]bool{
		agentRestrictionWorkspaceOnly: true, agentRestrictionApplicationPath: true,
		agentRestrictionApplicationTarget: true, agentRestrictionApplicationPayload: true,
		agentRestrictionApplicationQuery: true, agentRestrictionApplicationFilter: true,
	}
	perOperation := make([]int, len(view.Operations))
	for tag, indexes := range view.RestrictionIndex {
		if strings.TrimSpace(view.RestrictionHelp[tag]) == "" {
			t.Fatalf("restriction %q has no help entry", tag)
		}
		previous := -1
		for _, index := range indexes {
			if index <= previous || index < 0 || index >= len(view.Operations) {
				t.Fatalf("restriction %q has invalid operation index %d", tag, index)
			}
			previous = index
			if appTags[tag] {
				perOperation[index]++
			}
		}
	}
	for index, count := range perOperation {
		if count != 1 {
			t.Fatalf("operation %q has %d application-scope restrictions, want 1", view.Operations[index].Pattern, count)
		}
	}
}

// restrictionTags returns the restriction tags discovery reports for one
// operation pattern.
func restrictionTags(t *testing.T, view discoveryResponse, pattern string) map[string]bool {
	t.Helper()
	index := -1
	for n, op := range view.Operations {
		if op.Pattern == pattern {
			index = n
			break
		}
	}
	if index < 0 {
		t.Fatalf("operation %q is not listed in discovery", pattern)
	}
	tags := map[string]bool{}
	for tag, indexes := range view.RestrictionIndex {
		for _, at := range indexes {
			if at == index {
				tags[tag] = true
				break
			}
		}
	}
	return tags
}

// requireRestriction asserts that discovery tags one operation with a
// restriction.
func requireRestriction(t *testing.T, view discoveryResponse, pattern, tag string) {
	t.Helper()
	if !restrictionTags(t, view, pattern)[tag] {
		t.Fatalf("%s lacks restriction %q", pattern, tag)
	}
}

// TestOperationDiscoveryClassificationMatchesEnforcement pins the
// classification to the same route tables and tighten-only allowlist the
// request path enforces: every catalog operation gets one application class,
// tighten-only refusal tags match the allowlist, simulation tags match the
// receipt gate and every emitted tag is explained.
func TestOperationDiscoveryClassificationMatchesEnforcement(t *testing.T) {
	applications := map[string]bool{
		agentRestrictionWorkspaceOnly: true, agentRestrictionApplicationPath: true,
		agentRestrictionApplicationTarget: true, agentRestrictionApplicationPayload: true,
		agentRestrictionApplicationQuery: true, agentRestrictionApplicationFilter: true,
	}
	used := map[string]bool{}
	catalog := agentOperationCatalog()
	for _, op := range agentOperations() {
		tags := agentOperationRestrictions(op.Pattern)
		if len(tags) == 0 || !applications[tags[0]] {
			t.Fatalf("%s has no application classification: %v", op.Pattern, tags)
		}
		set := map[string]bool{}
		for _, tag := range tags {
			if strings.TrimSpace(agentRestrictionHelp[tag]) == "" {
				t.Fatalf("%s emits unexplained restriction %q", op.Pattern, tag)
			}
			set[tag] = true
			used[tag] = true
		}
		method, _, _ := strings.Cut(op.Pattern, " ")
		write := method != "GET" && method != "HEAD"
		refused := set[agentRestrictionTightenRefused]
		wantRefused := write && (!agentTightenWriteRoutes[op.Pattern] || op.Pattern == "POST /api/emergency-rules/{id}/make-permanent")
		if refused != wantRefused {
			t.Fatalf("%s tighten_only_refused=%t, want %t", op.Pattern, refused, wantRefused)
		}
		if got := set[agentRestrictionSimulationReceipt]; got != requiresRuleSimulation(op.Pattern) {
			t.Fatalf("%s simulation_receipt=%t, want %t", op.Pattern, got, requiresRuleSimulation(op.Pattern))
		}
		if got := set[agentRestrictionManagementReadExcluded]; got != agentReadExclusions[op.Pattern] {
			t.Fatalf("%s management_read_excluded=%t, want %t", op.Pattern, got, agentReadExclusions[op.Pattern])
		}
	}
	for pattern := range agentTightenWriteRoutes {
		if _, ok := catalog[pattern]; !ok {
			t.Fatalf("tighten-only allowlist names %q outside the catalog", pattern)
		}
		if _, ok := agentTightenHandlerRestrictions[pattern]; !ok {
			t.Fatalf("tighten-only allowlist route %q has no handler restriction entry", pattern)
		}
	}
	for pattern := range agentTightenHandlerRestrictions {
		if !agentTightenWriteRoutes[pattern] {
			t.Fatalf("handler restriction entry %q is not a tighten-only allowed write", pattern)
		}
	}
	for tag := range agentRestrictionHelp {
		if !used[tag] {
			t.Fatalf("restriction help entry %q is never emitted", tag)
		}
	}
	// The classes follow scopeTargets' own lookup order.
	samples := map[string]string{
		"GET /api/sites": agentRestrictionWorkspaceOnly,
		"GET /api/live-traffic/applications/{id}": agentRestrictionApplicationPath,
		"GET /api/policies/{id}":                  agentRestrictionApplicationTarget,
		"POST /api/request-explanations":          agentRestrictionApplicationTarget,
		"POST /api/rules":                         agentRestrictionApplicationPayload,
		"GET /api/access-logs":                    agentRestrictionApplicationQuery,
		"GET /api/protection-settings":            agentRestrictionApplicationFilter,
	}
	for pattern, want := range samples {
		if got := agentOperationApplicationRestriction(pattern); got != want {
			t.Fatalf("%s application restriction = %q, want %q", pattern, got, want)
		}
	}
}

// discoveryPolicy creates one policy assigned to the given applications.
func discoveryPolicy(t *testing.T, api testAPI, name string, sites ...int64) int64 {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	applications := make([]policyAssignment, 0, len(sites))
	for _, site := range sites {
		applications = append(applications, policyAssignment{SiteID: site, SourceCIDRs: []string{}})
	}
	input := policyInput{
		Spec: policySpecInput{
			Name: name, Mode: "off", RequestsPerSecond: 20, Burst: 60,
			SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "off"},
			Groups:            []policyGroupInput{},
		},
		Applications: applications,
	}
	return mustID(t, api.call("POST", "/api/policies", input, 200))
}

// TestMCPOperationDiscoveryMatchesKeyBoundaries drives discovery and
// representative reads and writes with workspace-wide, single-application,
// multi-application and tighten-only keys. Every advertised restriction must
// match the enforcement's fail-closed answer, and allowed calls must pass.
func TestMCPOperationDiscoveryMatchesKeyBoundaries(t *testing.T) {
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
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "discovery boundary long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "discovery boundary long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	peer := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Discovery peer", "value": "127.0.0.1"}, 200))
	siteA := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Discovery app A", "hostnames": []string{"discovery-a.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Discovery app B", "hostnames": []string{"discovery-b.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	policyA := discoveryPolicy(t, c, "Discovery policy A", siteA)
	policyShared := discoveryPolicy(t, c, "Discovery shared policy", siteA, siteB)
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)

	scopes := []string{"read", "evidence", "draft", "enforce", "configuration"}
	base := map[string]any{"name": "Discovery key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}}
	workspace := boundaryKeySession(t, srv, boundaryKey(t, c, boundaryInput(base, map[string]any{"name": "Discovery workspace", "scopes": scopes})))
	single := boundaryKeySession(t, srv, boundaryKey(t, c, boundaryInput(base, map[string]any{"name": "Discovery single", "scopes": scopes, "application_scope": []int64{siteA}})))
	multi := boundaryKeySession(t, srv, boundaryKey(t, c, boundaryInput(base, map[string]any{"name": "Discovery multi", "scopes": scopes, "application_scope": []int64{siteA, siteB}})))
	tighten := boundaryKeySession(t, srv, boundaryKey(t, c, boundaryInput(base, map[string]any{"name": "Discovery tighten", "scopes": scopes, "application_scope": []int64{siteA}, "tighten_only": true, "caps": map[string]any{"max_active_blocks": 1, "max_exclusion_seconds": 600}})))

	// Workspace-wide key: discovery explains the boundary, and routes the
	// metadata marks workspace-only or receipt-gated behave as explained.
	wsView := workspace.discovery()
	if wsView.Boundary["applications"] != "all" || wsView.Boundary["tighten_only"] != false {
		t.Fatalf("workspace boundary = %+v", wsView.Boundary)
	}
	requireRestriction(t, wsView, "GET /api/sites", agentRestrictionWorkspaceOnly)
	requireRestriction(t, wsView, "PUT /api/sites/{id}", agentRestrictionSimulationReceipt)
	requireRestriction(t, wsView, "PUT /api/sites/{id}", agentRestrictionTightenRefused)
	workspace.mustCall("management_read", map[string]any{"method": "GET", "path": "/api/sites"})
	workspace.mustCall("management_operation", map[string]any{"method": "POST", "path": "/api/address-objects", "input": map[string]any{"name": "Workspace discovery object", "value": "192.0.2.50"}})
	workspace.mustRefuse("management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", policyA), "input": map[string]any{}}, "run simulate_rule_impact")

	// Single-application key: workspace-only routes are advertised with their
	// restriction and refused; every application-targeted category stays
	// inside its scope.
	singleView := single.discovery()
	if fmt.Sprint(singleView.Boundary["applications"]) != fmt.Sprint([]any{float64(siteA)}) {
		t.Fatalf("single boundary = %+v", singleView.Boundary)
	}
	requireRestriction(t, singleView, "GET /api/sites", agentRestrictionWorkspaceOnly)
	requireRestriction(t, singleView, "GET /api/live-traffic/applications/{id}", agentRestrictionApplicationPath)
	requireRestriction(t, singleView, "GET /api/policies/{id}", agentRestrictionApplicationTarget)
	requireRestriction(t, singleView, "POST /api/rules", agentRestrictionApplicationPayload)
	requireRestriction(t, singleView, "GET /api/access-logs", agentRestrictionApplicationQuery)
	requireRestriction(t, singleView, "GET /api/protection-settings", agentRestrictionApplicationFilter)
	single.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/sites"}, "outside this key's application scope")
	single.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/live-traffic/applications/%d", siteA)})
	single.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/live-traffic/applications/%d", siteB)}, "outside this key's application scope")
	single.mustCall("management_operation", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/policies/%d", policyA)})
	single.mustRefuse("management_operation", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/policies/%d", policyShared)}, "outside this key's application scope")
	ruleA := probeRule("path", "", "equals", "/discovery-a")
	ruleA.Scope.SiteID = siteA
	ruleB := probeRule("path", "", "equals", "/discovery-b")
	ruleB.Scope.SiteID = siteB
	single.mustCall("management_operation", map[string]any{"method": "POST", "path": "/api/rules", "input": ruleA})
	single.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/rules", "input": ruleB}, "outside this key's application scope")
	single.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/access-logs"}, "outside this key's application scope")
	single.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/access-logs?site_id=%d", siteA)})
	single.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/access-logs?site_id=%d", siteB)}, "outside this key's application scope")
	rows := protectionSettingsRows(single, "/api/protection-settings")
	if len(rows) != 1 || rows[0] != siteA {
		t.Fatalf("single protection-settings rows = %v, want [%d]", rows, siteA)
	}
	single.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/protection-settings?site_id=%d", siteB)}, "outside this key's application scope")
	// A shared policy is listed when one assigned application is in scope,
	// but reading it requires every assigned application in scope.
	single.mustCall("list_policies", map[string]any{})
	single.mustRefuse("get_policy", map[string]any{"id": policyShared}, "outside this key's application scope")

	// Multi-application key: query-filtered reads require one in-scope
	// application and shared policies are readable only when all their
	// applications are in scope.
	multiView := multi.discovery()
	if fmt.Sprint(multiView.Boundary["applications"]) != fmt.Sprint([]any{float64(siteA), float64(siteB)}) {
		t.Fatalf("multi boundary = %+v", multiView.Boundary)
	}
	multi.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/sites"}, "outside this key's application scope")
	multi.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/access-logs"}, "outside this key's application scope")
	multi.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/access-logs?site_id=%d", siteA)})
	multi.mustCall("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/access-logs?site_id=%d", siteB)})
	if rows := protectionSettingsRows(multi, "/api/protection-settings"); len(rows) != 2 {
		t.Fatalf("multi protection-settings rows = %v, want two applications", rows)
	}
	multi.mustCall("get_policy", map[string]any{"id": policyShared})

	// Tighten-only key: refused writes are tagged before the call, and
	// payload, receipt and tightening restrictions enforce as advertised.
	tightView := tighten.discovery()
	if tightView.Boundary["tighten_only"] != true {
		t.Fatalf("tighten boundary = %+v", tightView.Boundary)
	}
	requireRestriction(t, tightView, "PUT /api/sites/{id}", agentRestrictionTightenRefused)
	requireRestriction(t, tightView, "POST /api/temporary-blocks", agentRestrictionApplicationPayload)
	requireRestriction(t, tightView, "POST /api/temporary-blocks", agentRestrictionSimulationReceipt)
	requireRestriction(t, tightView, "POST /api/temporary-blocks", agentRestrictionTightenBounded)
	requireRestriction(t, tightView, "POST /api/temporary-blocks", agentRestrictionTightenCaps)
	requireRestriction(t, tightView, "PUT /api/rules/{id}", agentRestrictionTightenOwnership)
	requireRestriction(t, tightView, "PUT /api/rules/{id}", agentRestrictionTightenNonLoosening)
	requireRestriction(t, tightView, "POST /api/emergency-rules/{id}/make-permanent", agentRestrictionTightenRefused)
	tighten.mustRefuse("management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/sites/%d", siteA), "input": map[string]any{}}, "tighten-only keys cannot perform this operation")
	tighten.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/temporary-blocks", "input": map[string]any{"site_id": siteB, "source_cidrs": []string{"192.0.2.0/24"}, "ttl_seconds": 300, "reason": "discovery probe"}}, "outside this key's application scope")
	tighten.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/temporary-blocks", "input": map[string]any{"site_id": siteA, "source_cidrs": []string{"192.0.2.0/24"}, "ttl_seconds": 300, "reason": "discovery probe"}}, "run simulate_rule_impact")
}

// protectionSettingsRows returns the application ids in one scoped
// protection-settings answer.
func protectionSettingsRows(client boundaryClient, path string) []int64 {
	client.t.Helper()
	text := client.mustCall("management_read", map[string]any{"method": "GET", "path": path})
	var rows []struct {
		SiteID int64 `json:"site_id"`
	}
	if e := json.Unmarshal([]byte(text), &rows); e != nil {
		client.t.Fatalf("protection-settings answer is not JSON: %v %.300s", e, text)
	}
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.SiteID)
	}
	return ids
}
