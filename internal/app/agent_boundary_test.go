package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Agent-key boundaries (#224): application scope, tighten-only capability
// and hard caps, enforced on the key's own invocation path. The tests are
// written red-first: on the pre-change tree application_scope, tighten_only
// and caps are rejected as unknown key-creation fields, and the out-of-scope
// and loosening probes they pin to refusals would succeed.

// boundaryClient is one MCP client session speaking with one key secret.
type boundaryClient struct {
	t       *testing.T
	session *mcp.ClientSession
}

// boundaryKeySession starts an MCP client session for one key secret. The
// connect gets its own budget and every call afterwards gets its own again
// (see mcpCallContext), so a long workflow of engine-compiling calls under
// the race detector on a loaded host is not bounded by one deadline for the
// whole test.
func boundaryKeySession(t *testing.T, srv *httptest.Server, secret string) boundaryClient {
	t.Helper()
	ctx, cancel := mcpCallContext()
	defer cancel()
	mc := mcp.NewClient(&mcp.Implementation{Name: "boundary-test", Version: "1"}, nil)
	session, e := mc.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: agentTestTransport{srv.Client().Transport, secret}}}, nil)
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

// callContext returns a fresh context for one MCP call, bounded on its own.
func (c boundaryClient) callContext() (context.Context, context.CancelFunc) {
	return mcpCallContext()
}

// call invokes a tool and returns its text, failing on transport errors.
// Tool-level refusals are the caller's business.
func (c boundaryClient) call(name string, arguments map[string]any) (string, bool) {
	c.t.Helper()
	ctx, cancel := c.callContext()
	defer cancel()
	result, e := c.session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
	if e != nil {
		c.t.Fatalf("%s transport: %v", name, e)
	}
	content, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		c.t.Fatalf("%s returned %T instead of text", name, result.Content[0])
	}
	return content.Text, result.IsError
}

// mustCall invokes a tool and fails the test on any refusal.
func (c boundaryClient) mustCall(name string, arguments map[string]any) string {
	c.t.Helper()
	text, isErr := c.call(name, arguments)
	if isErr {
		c.t.Fatalf("%s refused: %s", name, text)
	}
	return text
}

// refusalSentence returns the human sentence inside a structured MCP refusal
// (#873), or the text unchanged when it is not the JSON refusal object.
func refusalSentence(text string) string {
	var body struct {
		Error string `json:"error"`
	}
	if e := json.Unmarshal([]byte(text), &body); e == nil && body.Error != "" {
		return body.Error
	}
	return text
}

// mustRefuse invokes a tool and fails unless it was refused with at least
// one of the expected message fragments.
func (c boundaryClient) mustRefuse(name string, arguments map[string]any, want ...string) {
	c.t.Helper()
	text, isErr := c.call(name, arguments)
	if !isErr {
		c.t.Fatalf("%s accepted, want refusal %q: %.200s", name, want, text)
	}
	sentence := refusalSentence(text)
	for _, fragment := range want {
		if strings.Contains(text, fragment) || strings.Contains(sentence, fragment) {
			return
		}
	}
	c.t.Fatalf("%s refusal %q lacks all of %q", name, text, want)
}

// boundaryKey creates one key through the management API and returns its
// secret.
func boundaryKey(t *testing.T, c testAPI, input map[string]any) string {
	t.Helper()
	var key struct {
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(c.call("POST", "/api/agent-keys", input, 201), &key); e != nil || key.Secret == "" {
		t.Fatalf("key creation %v %q", e, key.Secret)
	}
	return key.Secret
}

func TestAgentKeyApplicationScope(t *testing.T) {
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
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "agent boundary long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "agent boundary long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	boundaryPeer := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Boundary peer", "value": "127.0.0.1"}, 200))

	siteA := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Scoped app", "hostnames": []string{"scoped.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Other app", "hostnames": []string{"other.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	adminRule := probeRule("path", "", "equals", "/admin-only")
	adminRule.Scope.SiteID = siteB
	mustID(t, c.call("POST", "/api/rules", adminRule, 200))
	scopedRule := probeRule("path", "", "equals", "/scoped-only")
	scopedRule.Scope.SiteID = siteA
	scopedRuleID := mustID(t, c.call("POST", "/api/rules", scopedRule, 200))

	// Key creation validates the boundary fields.
	base := map[string]any{"name": "Boundary key", "allowed_addresses": addressSelection{ObjectIDs: []int64{boundaryPeer}}}
	c.call("POST", "/api/agent-keys", boundaryInput(base, map[string]any{"application_scope": []int64{siteB + 1000}}), 400)
	c.call("POST", "/api/agent-keys", boundaryInput(base, map[string]any{"application_scope": []int64{}}), 400)
	c.call("POST", "/api/agent-keys", boundaryInput(base, map[string]any{"caps": map[string]any{"max_active_blocks": 5000}}), 400)
	c.call("POST", "/api/agent-keys", boundaryInput(base, map[string]any{"caps": map[string]any{"max_exclusion_seconds": 99999999}}), 400)

	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	scoped := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"read", "evidence", "draft", "configuration"}, "application_scope": []int64{siteA}}))
	bc := boundaryKeySession(t, srv, scoped)

	// List reads are filtered to the key's applications.
	var rows []map[string]any
	if e := json.Unmarshal([]byte(bc.mustCall("list_applications", nil)), &rows); e != nil {
		t.Fatal(e)
	}
	if len(rows) != 1 || fmt.Sprint(rows[0]["id"]) != fmt.Sprint(siteA) {
		t.Fatalf("list_applications returned %d rows, want only %d", len(rows), siteA)
	}
	if _, leaked := rows[0]["recovery_enable"]; leaked {
		t.Fatal("list_applications exposed internal recovery_enable")
	}
	if e := json.Unmarshal([]byte(bc.mustCall("list_rules", nil)), &rows); e != nil {
		t.Fatal(e)
	}
	if len(rows) != 1 || fmt.Sprint(rows[0]["id"]) != fmt.Sprint(scopedRuleID) {
		t.Fatalf("list_rules returned %d rows, want only rule %d", len(rows), scopedRuleID)
	}

	// The single-application dashboard read carries the site filter.
	bc.mustCall("get_dashboard", nil)

	// Access-log reads stay inside the scope.
	var logA, logB int64
	if e := a.db.QueryRow(context.Background(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer) VALUES(now(),$1,'GET',200,1,'192.0.2.1') RETURNING id", siteA).Scan(&logA); e != nil {
		t.Fatal(e)
	}
	if e := a.db.QueryRow(context.Background(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer) VALUES(now(),$1,'GET',200,1,'192.0.2.2') RETURNING id", siteB).Scan(&logB); e != nil {
		t.Fatal(e)
	}
	var logs struct {
		Rows []map[string]any `json:"rows"`
	}
	if e := json.Unmarshal([]byte(bc.mustCall("list_access_logs", map[string]any{"input": map[string]any{}})), &logs); e != nil {
		t.Fatal(e)
	}
	if len(logs.Rows) != 1 || fmt.Sprint(logs.Rows[0]["site_id"]) != fmt.Sprint(siteA) {
		t.Fatalf("list_access_logs returned %d rows, want only site %d", len(logs.Rows), siteA)
	}
	bc.mustRefuse("list_access_logs", map[string]any{"input": map[string]any{"site_id": siteB}}, "outside this key's application scope")
	bc.mustRefuse("get_request_details", map[string]any{"id": logB}, "outside this key's application scope")
	bc.mustCall("get_request_details", map[string]any{"id": logA})

	// Generic management operations follow the same boundary: filtered
	// reads pass, unfiltered reads and workspace-wide writes are refused.
	bc.mustCall("management_operation", map[string]any{"method": "GET", "path": "/api/dashboard?site_id=" + fmt.Sprint(siteA)})
	bc.mustRefuse("management_operation", map[string]any{"method": "GET", "path": "/api/dashboard?site_id=" + fmt.Sprint(siteB)}, "outside this key's application scope")
	bc.mustRefuse("management_operation", map[string]any{"method": "GET", "path": "/api/sites"}, "outside this key's application scope", "operation is unavailable")
	bc.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/sites", "input": map[string]any{}}, "outside this key's application scope")
	bc.mustRefuse("management_operation", map[string]any{"method": "GET", "path": "/api/agent-keys"}, "outside this key's application scope", "operation is unavailable")

	// Out-of-scope drafts and activations are refused before any handler.
	foreign := probeRule("path", "", "equals", "/foreign")
	foreign.Scope.SiteID = siteB
	bc.mustRefuse("propose_rule", map[string]any{"input": foreign}, "outside this key's application scope")

	// The operation catalog shows the key its own boundary.
	catalog := bc.mustCall("list_management_operations", nil)
	if !strings.Contains(catalog, `"applications":[`+fmt.Sprint(siteA)+`]`) {
		t.Fatalf("catalog does not report the application scope: %.200s", catalog)
	}

	// Refusals are audited and surface on the key list.
	listing := string(c.call("GET", "/api/agent-keys", nil, 200))
	if !strings.Contains(listing, "agent.scope_refused") {
		t.Fatalf("key listing does not surface refused attempts: %.200s", listing)
	}
	var refusals int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action='agent.scope_refused'").Scan(&refusals); e != nil || refusals < 6 {
		t.Fatalf("scope refusal audits = %d %v, want at least 6", refusals, e)
	}
}

func TestAgentKeyTightenOnlyAndCaps(t *testing.T) {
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
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "tighten boundary long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "tighten boundary long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	boundaryPeer := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Tighten peer", "value": "127.0.0.1"}, 200))

	siteA := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Tightened app", "hostnames": []string{"tight.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Untouched app", "hostnames": []string{"untouched.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	// An administrator's own block on the same application: the
	// tighten-only key must not be able to retire it.
	adminBlock := probeRule("path", "", "equals", "/admin-block")
	adminBlock.Scope.SiteID = siteA
	adminBlockID := mustID(t, c.call("POST", "/api/rules", adminBlock, 200))
	c.call("POST", fmt.Sprintf("/api/rules/%d/activate", adminBlockID), map[string]any{"action": "block", "ttl_seconds": 3600}, 200)

	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Tighten key", "allowed_addresses": addressSelection{ObjectIDs: []int64{boundaryPeer}}}
	secret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"read", "draft", "enforce", "configuration"}, "tighten_only": true, "application_scope": []int64{siteA}, "caps": map[string]any{"max_active_blocks": 1, "max_exclusion_seconds": 600}}))
	bc := boundaryKeySession(t, srv, secret)

	// Drafts stay inside the key's applications.
	foreign := probeRule("path", "", "equals", "/foreign")
	foreign.Scope.SiteID = siteB
	bc.mustRefuse("propose_rule", map[string]any{"input": foreign}, "outside this key's application scope")
	own := probeRule("path", "", "equals", "/.env")
	own.Scope.SiteID = siteA
	bc.mustCall("propose_rule", map[string]any{"input": own})
	var ruleID int64
	if e := a.db.QueryRow(context.Background(), "SELECT id FROM rules ORDER BY id DESC LIMIT 1").Scan(&ruleID); e != nil {
		t.Fatal(e)
	}

	// Blocks must be temporary: the TTL bound fails candidate validation,
	// so no receipt can exist for a mistimed block and the unsimulated
	// live call is refused as well.
	refusedActivation := func(ttl int, want string) {
		t.Helper()
		input := map[string]any{"action": "block", "ttl_seconds": ttl}
		path := fmt.Sprintf("/api/rules/%d/activate", ruleID)
		text, isErr := bc.call("simulate_rule_impact", map[string]any{"method": "POST", "path": path, "input": input, "test_payloads": []any{map[string]any{"host": "tight.test", "path": "/.env", "expected": "block"}}})
		if !isErr || !strings.Contains(text, want) {
			t.Fatalf("simulation of ttl %d lacks %q: %.300s", ttl, want, text)
		}
		bc.mustRefuse("activate_rule", map[string]any{"id": ruleID, "input": input}, "simulation_id")
	}
	refusedActivation(30, "60–3600 seconds")
	refusedActivation(7200, "60–3600 seconds")

	// A simulated, temporary block activation is allowed.
	simulate := func(method, path string, input map[string]any, probePath, expected string) string {
		t.Helper()
		text, isErr := bc.call("simulate_rule_impact", map[string]any{"method": method, "path": path, "input": input, "test_payloads": []any{map[string]any{"host": "tight.test", "path": probePath, "expected": expected}}})
		if isErr {
			t.Fatalf("simulation refused: %s", text)
		}
		var summary simulationSummary
		if e := json.Unmarshal([]byte(text), &summary); e != nil || summary.ID == "" {
			t.Fatalf("simulation receipt: %v %s", e, text)
		}
		return summary.ID
	}
	activation := map[string]any{"action": "block", "ttl_seconds": 300}
	receipt := simulate("POST", fmt.Sprintf("/api/rules/%d/activate", ruleID), activation, "/.env", "block")
	bc.mustCall("activate_rule", map[string]any{"id": ruleID, "input": activation, "simulation_id": receipt})

	// The active-block cap holds: a second block exceeds it. The cap
	// check fails candidate validation for the same reason, so both the
	// simulation and the unsimulated live call are refused.
	second := probeRule("path", "", "equals", "/wp-admin")
	second.Scope.SiteID = siteA
	bc.mustCall("propose_rule", map[string]any{"input": second})
	var secondID int64
	if e := a.db.QueryRow(context.Background(), "SELECT id FROM rules ORDER BY id DESC LIMIT 1").Scan(&secondID); e != nil {
		t.Fatal(e)
	}
	secondActivation := map[string]any{"action": "block", "ttl_seconds": 300}
	text, isErr := bc.call("simulate_rule_impact", map[string]any{"method": "POST", "path": fmt.Sprintf("/api/rules/%d/activate", secondID), "input": secondActivation, "test_payloads": []any{map[string]any{"host": "tight.test", "path": "/wp-admin", "expected": "block"}}})
	if !isErr || !strings.Contains(text, "at most 1 active blocking rules") {
		t.Fatalf("second block simulation lacks the cap refusal: %.300s", text)
	}
	bc.mustRefuse("activate_rule", map[string]any{"id": secondID, "input": secondActivation}, "simulation_id")

	// Ownership: the key cannot retire or rewrite the administrator's
	// block. The ownership check fails candidate validation, so the
	// simulation is refused with the same message the live call would
	// return, and the unsimulated live call is refused as well.
	ownershipRefusal := func(method, path string, input map[string]any, want string) {
		t.Helper()
		arguments := map[string]any{"method": method, "path": path, "input": input, "test_payloads": []any{map[string]any{"host": "tight.test", "path": "/x", "expected": "allow"}}}
		text, isErr := bc.call("simulate_rule_impact", arguments)
		if !isErr || !strings.Contains(text, want) {
			t.Fatalf("ownership simulation lacks %q: %.300s", want, text)
		}
	}
	ownershipRefusal("POST", fmt.Sprintf("/api/rules/%d/disable", adminBlockID), map[string]any{}, "only change their own rules")
	bc.mustRefuse("disable_rule", map[string]any{"id": adminBlockID}, "simulation_id")
	edited := probeRule("path", "", "equals", "/admin-block")
	edited.Scope.SiteID = siteA
	ownershipRefusal("PUT", fmt.Sprintf("/api/rules/%d", adminBlockID), map[string]any{"schema_version": 1, "name": "Probe", "scope": map[string]any{"site_id": siteA}, "all": []any{map[string]any{"field": "path", "key": "", "op": "equals", "value": "/admin-block"}}, "action": "block", "ttl_seconds": 60}, "only change their own rules")
	ownershipRefusal("DELETE", fmt.Sprintf("/api/rules/%d", adminBlockID), map[string]any{}, "only change their own rules")
	bc.mustRefuse("management_operation", map[string]any{"method": "DELETE", "path": fmt.Sprintf("/api/rules/%d", adminBlockID), "input": map[string]any{}}, "simulation_id")
	// The key's own draft stays removable.
	ownDelete := fmt.Sprintf("/api/rules/%d", secondID)
	bc.mustCall("management_operation", map[string]any{"method": "DELETE", "path": ownDelete, "input": map[string]any{}, "simulation_id": simulate("DELETE", ownDelete, map[string]any{}, "/wp-admin", "allow")})

	// Reactivating the administrator's active block may not weaken it: a
	// weaker action or an earlier end is refused before a receipt can
	// exist, exactly like the edit above.
	activationRefusal := func(id int64, input map[string]any, want string) {
		t.Helper()
		path := fmt.Sprintf("/api/rules/%d/activate", id)
		text, isErr := bc.call("simulate_rule_impact", map[string]any{"method": "POST", "path": path, "input": input, "test_payloads": []any{map[string]any{"host": "tight.test", "path": "/x", "expected": "allow"}}})
		if !isErr || !strings.Contains(text, want) {
			t.Fatalf("activation simulation lacks %q: %.300s", want, text)
		}
		bc.mustRefuse("activate_rule", map[string]any{"id": id, "input": input}, "simulation_id")
	}
	activationRefusal(adminBlockID, map[string]any{"action": "observe", "ttl_seconds": 60}, "weaker action")
	activationRefusal(adminBlockID, map[string]any{"action": "block", "ttl_seconds": 60}, "earlier end")

	// Activating a rule that protects nothing now only adds protection,
	// whoever created it: an administrator's draft activates, a later end
	// on the now-active rule passes, and an earlier end is refused.
	adminDraft := probeRule("path", "", "equals", "/admin-draft")
	adminDraft.Scope.SiteID = siteA
	adminDraftID := mustID(t, c.call("POST", "/api/rules", adminDraft, 200))
	draftActivation := map[string]any{"action": "observe", "ttl_seconds": 300}
	bc.mustCall("activate_rule", map[string]any{"id": adminDraftID, "input": draftActivation, "simulation_id": simulate("POST", fmt.Sprintf("/api/rules/%d/activate", adminDraftID), draftActivation, "/admin-draft", "allow")})
	activationRefusal(adminDraftID, map[string]any{"action": "observe", "ttl_seconds": 60}, "earlier end")

	// A rule protecting traffic through an active emergency entry may not
	// be weakened by activation either, whoever created the rule or the
	// entry: the entry enforces the rule's stored specification, so the
	// weaker-action refusal covers it before a receipt can exist.
	held := emergencyPathRule(siteA, "Held protection", "/guarded", "block")
	heldID := mustID(t, c.call("POST", "/api/rules", held, 200))
	attachEmergencyRule(t, c, siteA, heldID, 3600)
	activationRefusal(heldID, map[string]any{"action": "observe", "ttl_seconds": 300}, "weaker action")

	// The key's own rule is covered once another actor attached it: the
	// protection in force is not the key's to weaken.
	ownHeld := probeRule("path", "", "equals", "/own-held")
	ownHeld.Scope.SiteID = siteA
	bc.mustCall("propose_rule", map[string]any{"input": ownHeld})
	var ownHeldID int64
	if e := a.db.QueryRow(context.Background(), "SELECT id FROM rules ORDER BY id DESC LIMIT 1").Scan(&ownHeldID); e != nil {
		t.Fatal(e)
	}
	attachEmergencyRule(t, c, siteA, ownHeldID, 3600)
	activationRefusal(ownHeldID, map[string]any{"action": "observe", "ttl_seconds": 300}, "weaker action")

	// Controls: the held rule keeps its stored blocking action, and an
	// attached rule that is not weakened still activates — an entry carries
	// its own end, so only the rule's own activation bounds the request.
	// The activation may not change the stored specification while another
	// actor's entry is in force, so the control repeats the stored action
	// and lifetime and a different lifetime is refused.
	var heldAction string
	if e := a.db.QueryRow(context.Background(), "SELECT spec->>'action' FROM rules WHERE id=$1", heldID).Scan(&heldAction); e != nil || heldAction != "block" {
		t.Fatalf("held rule action = %q %v, want block", heldAction, e)
	}
	heldObserve := probeRule("path", "", "equals", "/observed")
	heldObserve.Scope.SiteID = siteA
	heldObserve.Action = "observe"
	heldObserveID := mustID(t, c.call("POST", "/api/rules", heldObserve, 200))
	attachEmergencyRule(t, c, siteA, heldObserveID, 3600)
	heldActivation := map[string]any{"action": "observe", "ttl_seconds": 60}
	bc.mustCall("activate_rule", map[string]any{"id": heldObserveID, "input": heldActivation, "simulation_id": simulate("POST", fmt.Sprintf("/api/rules/%d/activate", heldObserveID), heldActivation, "/observed", "allow")})
	activationRefusal(heldObserveID, map[string]any{"action": "observe", "ttl_seconds": 300}, "may not change a rule another actor attached")

	// Writes outside the tightening allowlist are refused before handlers.
	bc.mustRefuse("management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/sites/%d", siteA), "input": map[string]any{"name": "Renamed app", "hostnames": []string{"tight.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}}, "tighten-only keys cannot perform this operation")

	// A policy the key may tighten but not loosen. The saved specs below
	// reuse the exact creation shape so the tighten diff sees only the
	// intended change.
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policyShape := func(threshold int, exclusions []any, revision int64) map[string]any {
		return map[string]any{"spec": map[string]any{"name": "Tighten target", "mode": "observe", "requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000, "groups": []any{}, "managed_signatures": map[string]any{"set_id": set.ID, "mode": "observe", "paranoia_level": 1, "inbound_threshold": threshold, "outbound_threshold": 4, "body_limit_bytes": 1048576, "response_body_limit_bytes": 4096, "scoped_exclusions": exclusions}}, "applications": []any{map[string]any{"site_id": siteA, "source_cidrs": []string{}, "priority": 0}}, "revision": revision}
	}
	policyID := mustID(t, c.call("POST", "/api/policies", policyShape(5, nil, 0), 200))

	// Policy saves are diffed: loosening is refused, tightening passes.
	// A refused candidate cannot even earn a simulation receipt, so each
	// refusal is asserted on the simulation itself and on the unsimulated
	// live call.
	policyBody := func(threshold int, exclusions []any) map[string]any {
		return policyShape(threshold, exclusions, policyRevision(t, a, policyID))
	}
	refusedCandidate := func(input map[string]any, want string) {
		t.Helper()
		text, isErr := bc.call("simulate_rule_impact", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", policyID), "input": input, "test_payloads": []any{map[string]any{"host": "tight.test", "path": "/x", "expected": "allow"}}})
		if !isErr || !strings.Contains(text, want) {
			t.Fatalf("simulation of refused candidate %q lacks %q: %.300s", want, want, text)
		}
		bc.mustRefuse("management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", policyID), "input": input}, "simulation_id")
	}
	refusedCandidate(policyBody(10, nil), "cannot loosen the inbound threshold")

	// Scoped exclusions must carry an expiry inside the key's cap.
	refusedCandidate(policyBody(5, []any{map[string]any{"rule_ids": []int{920100}, "path_prefix": "/upload"}}), "must give every added scoped exclusion an expiry")
	refusedCandidate(policyBody(5, []any{map[string]any{"rule_ids": []int{920100}, "path_prefix": "/upload", "expires_at": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}}), "at most 600 seconds")

	// A tightening save with a bounded, expiring exclusion lands. The
	// exclusion's expiry is reused verbatim by the saves below so the
	// tighten diff sees only the intended change.
	exclusionExpiry := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
	tightened := policyBody(2, []any{map[string]any{"rule_ids": []int{920100}, "path_prefix": "/upload", "expires_at": exclusionExpiry}})
	bc.mustCall("management_operation", map[string]any{"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", policyID), "input": tightened, "simulation_id": simulate("PUT", fmt.Sprintf("/api/policies/%d", policyID), tightened, "/x", "allow")})
	var saved int
	if e := a.db.QueryRow(context.Background(), "SELECT (spec->'managed_signatures'->'inbound_threshold')::int FROM policies WHERE id=$1", policyID).Scan(&saved); e != nil || saved != 2 {
		t.Fatalf("tightened policy threshold = %d %v, want 2", saved, e)
	}

	// Tighten-only refusals are audited.
	var refusals int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action='agent.tighten_refused'").Scan(&refusals); e != nil || refusals < 2 {
		t.Fatalf("tighten refusal audits = %d %v, want at least 2", refusals, e)
	}

	// The key still cannot drop an application from the policy.
	dropped := policyBody(2, []any{map[string]any{"rule_ids": []int{920100}, "path_prefix": "/upload", "expires_at": exclusionExpiry}})
	dropped["applications"] = []any{}
	refusedCandidate(dropped, "cannot remove applications from a policy")
}

// boundaryInput merges a base key-creation payload with boundary fields,
// producing a fresh map each time.
func boundaryInput(base, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// policyRevision reads a policy's current revision for a conflict-free save.
func policyRevision(t *testing.T, a *App, id int64) int64 {
	t.Helper()
	var revision int64
	if e := a.db.QueryRow(context.Background(), "SELECT revision FROM policies WHERE id=$1", id).Scan(&revision); e != nil {
		t.Fatal(e)
	}
	return revision
}

func TestTightenOnlyHintNamesTighteningDirection(t *testing.T) {
	stored := managedSignatureOptions{Paranoia: 2, Threshold: 5, OutboundThreshold: 5, BodyLimit: 1024, ResponseBodyLimit: 1024}
	lowered := stored
	lowered.Paranoia = 1
	var re *refusalError
	if !errors.As(tightenManagedDelta(agentCaps{}, stored, lowered), &re) {
		t.Fatal("lowered paranoia level was accepted")
	}
	body := re.payload()
	if body.Code != codeTightenOnly || body.Field != "spec.managed_signatures.paranoia_level" || body.Hint != "raise or keep paranoia_level" || body.Limit == nil || body.Limit.Minimum != 2 {
		t.Fatalf("lowered paranoia refusal = %+v", body)
	}
	raised := stored
	raised.Threshold = 6
	if !errors.As(tightenManagedDelta(agentCaps{}, stored, raised), &re) {
		t.Fatal("raised inbound threshold was accepted")
	}
	body = re.payload()
	if body.Code != codeTightenOnly || body.Field != "spec.managed_signatures.inbound_threshold" || body.Hint != "lower or keep inbound_threshold" || body.Limit == nil || body.Limit.Maximum != 5 {
		t.Fatalf("raised threshold refusal = %+v", body)
	}
}
