package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
)

// A tighten-only key may only strengthen a rule's action (#1416): observe is
// weaker than every other action, block may not be replaced by a different
// action, and the deception actions may replace each other. Every ordered
// pair of actions is graded by the table below, and the route-level probes
// pin the activation, edit and rollback paths to it through the MCP
// boundary, for a rule the key owns and for protection another actor
// carries.

func TestRuleActionWeakensEveryPair(t *testing.T) {
	for _, tc := range []struct {
		prior, next string
		want        bool
	}{
		{"observe", "observe", false},
		{"observe", "block", false},
		{"observe", "divert", false},
		{"observe", "tarpit", false},
		{"observe", "decoy", false},
		{"block", "block", false},
		{"block", "observe", true},
		{"block", "divert", true},
		{"block", "tarpit", true},
		{"block", "decoy", true},
		{"divert", "divert", false},
		{"divert", "observe", true},
		{"divert", "block", false},
		{"divert", "tarpit", false},
		{"divert", "decoy", false},
		{"tarpit", "tarpit", false},
		{"tarpit", "observe", true},
		{"tarpit", "block", false},
		{"tarpit", "divert", false},
		{"tarpit", "decoy", false},
		{"decoy", "decoy", false},
		{"decoy", "observe", true},
		{"decoy", "block", false},
		{"decoy", "divert", false},
		{"decoy", "tarpit", false},
	} {
		if got := ruleActionWeakens(tc.prior, tc.next); got != tc.want {
			t.Errorf("ruleActionWeakens(%q, %q) = %v, want %v", tc.prior, tc.next, got, tc.want)
		}
	}
}

func TestTightenOnlyRuleActionChanges(t *testing.T) {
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
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "rule action long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "rule action long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	peer := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Action peer", "value": "127.0.0.1"}, 200))
	site := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Action app", "hostnames": []string{"action.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))

	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Action key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}}
	secret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"read", "draft", "enforce", "configuration"}, "tighten_only": true, "application_scope": []int64{site}, "caps": map[string]any{"max_active_blocks": 5, "max_exclusion_seconds": 3600}}))
	bc := boundaryKeySession(t, srv, secret)

	simulate := func(method, path string, input map[string]any) (string, bool) {
		t.Helper()
		return bc.call("simulate_rule_impact", map[string]any{"method": method, "path": path, "input": input, "test_payloads": []any{map[string]any{"host": "action.test", "path": "/x", "expected": "allow"}}})
	}
	// refuseChange requires the refusal on the simulation, and the live
	// call without a receipt is refused for the same reason.
	refuseChange := func(method, path string, input map[string]any, want string) {
		t.Helper()
		text, isErr := simulate(method, path, input)
		if !isErr || !strings.Contains(text, want) {
			t.Fatalf("%s %s simulation lacks %q: %.300s", method, path, want, text)
		}
		bc.mustRefuse("management_operation", map[string]any{"method": method, "path": path, "input": input}, "simulation_id")
	}
	// applyChange runs one allowed change end to end with its receipt.
	applyChange := func(method, path string, input map[string]any) {
		t.Helper()
		text, isErr := simulate(method, path, input)
		if isErr {
			t.Fatalf("%s %s simulation refused: %s", method, path, text)
		}
		var receipt struct {
			ID string `json:"simulation_id"`
		}
		if e := json.Unmarshal([]byte(text), &receipt); e != nil || receipt.ID == "" {
			t.Fatalf("%s %s simulation receipt: %v %s", method, path, e, text)
		}
		bc.mustCall("management_operation", map[string]any{"method": method, "path": path, "input": input, "simulation_id": receipt.ID})
	}
	activate := func(id int64, input map[string]any) {
		t.Helper()
		path := fmt.Sprintf("/api/rules/%d/activate", id)
		text, isErr := simulate("POST", path, input)
		if isErr {
			t.Fatalf("activation of %d refused: %s", id, text)
		}
		var receipt struct {
			ID string `json:"simulation_id"`
		}
		if e := json.Unmarshal([]byte(text), &receipt); e != nil || receipt.ID == "" {
			t.Fatalf("activation of %d receipt: %v %s", id, e, text)
		}
		bc.mustCall("activate_rule", map[string]any{"id": id, "input": input, "simulation_id": receipt.ID})
	}
	refuseActivation := func(id int64, input map[string]any, want string) {
		t.Helper()
		path := fmt.Sprintf("/api/rules/%d/activate", id)
		text, isErr := simulate("POST", path, input)
		if !isErr || !strings.Contains(text, want) {
			t.Fatalf("activation of %d lacks %q: %.300s", id, want, text)
		}
		bc.mustRefuse("activate_rule", map[string]any{"id": id, "input": input}, "simulation_id")
	}
	storedAction := func(id int64) string {
		t.Helper()
		var action string
		if e := a.db.QueryRow(context.Background(), "SELECT spec->>'action' FROM rules WHERE id=$1", id).Scan(&action); e != nil {
			t.Fatal(e)
		}
		return action
	}

	// An administrator's rule is in effect with a deception action. The key
	// may not activate it with a weaker action; changes between the
	// deception actions and a strengthening activation stay allowed.
	adminRule := probeRule("path", "", "equals", "/guarded")
	adminRule.Scope.SiteID = site
	adminRule.Action = "tarpit"
	adminID := mustID(t, c.call("POST", "/api/rules", adminRule, 200))
	c.call("POST", fmt.Sprintf("/api/rules/%d/activate", adminID), map[string]any{"action": "tarpit", "ttl_seconds": 3600}, 200)
	refuseActivation(adminID, map[string]any{"action": "observe", "ttl_seconds": 3600}, "weaker action")
	if action := storedAction(adminID); action != "tarpit" {
		t.Fatalf("stored action after refused activation = %q, want tarpit", action)
	}
	activate(adminID, map[string]any{"action": "divert", "ttl_seconds": 3600})
	refuseActivation(adminID, map[string]any{"action": "observe", "ttl_seconds": 3600}, "weaker action")
	activate(adminID, map[string]any{"action": "block", "ttl_seconds": 3600})
	refuseActivation(adminID, map[string]any{"action": "tarpit", "ttl_seconds": 3600}, "weaker action")
	if action := storedAction(adminID); action != "block" {
		t.Fatalf("stored action after activations = %q, want block", action)
	}

	// A rule another actor attached as an emergency entry enforces its
	// stored specification, so the weaker-action refusal covers it too, and
	// an activation that repeats the stored specification stays allowed.
	held := emergencyPathRule(site, "Held deception", "/held", "tarpit")
	heldID := mustID(t, c.call("POST", "/api/rules", held, 200))
	attachEmergencyRule(t, c, site, heldID, 3600)
	refuseActivation(heldID, map[string]any{"action": "observe", "ttl_seconds": 300}, "weaker action")
	activate(heldID, map[string]any{"action": "tarpit", "ttl_seconds": 3600})
	if action := storedAction(heldID); action != "tarpit" {
		t.Fatalf("stored action of held rule = %q, want tarpit", action)
	}

	// The key's own rule may be reconfigured between deception actions and
	// strengthened, but not weakened.
	own := probeRule("path", "", "equals", "/own")
	own.Scope.SiteID = site
	own.Action = "tarpit"
	bc.mustCall("propose_rule", map[string]any{"input": own})
	var ownID int64
	if e := a.db.QueryRow(context.Background(), "SELECT id FROM rules ORDER BY id DESC LIMIT 1").Scan(&ownID); e != nil {
		t.Fatal(e)
	}
	ownBody := func(action string) map[string]any {
		return map[string]any{"schema_version": 1, "name": "Probe", "scope": map[string]any{"site_id": site}, "all": []any{map[string]any{"field": "path", "key": "", "op": "equals", "value": "/own"}}, "action": action, "ttl_seconds": 60}
	}
	ownPath := fmt.Sprintf("/api/rules/%d", ownID)
	refuseChange("PUT", ownPath, ownBody("observe"), "weaker action")
	applyChange("PUT", ownPath, ownBody("divert"))
	refuseChange("PUT", ownPath, ownBody("observe"), "weaker action")
	applyChange("PUT", ownPath, ownBody("block"))
	refuseChange("PUT", ownPath, ownBody("decoy"), "weaker action")
	if action := storedAction(ownID); action != "block" {
		t.Fatalf("stored action of own rule = %q, want block", action)
	}

	// Rollback restores the immediately preceding revision: a weaker action
	// in it is refused, an equal or stronger one is allowed.
	roll := probeRule("path", "", "equals", "/roll")
	roll.Scope.SiteID = site
	roll.Action = "observe"
	bc.mustCall("propose_rule", map[string]any{"input": roll})
	var rollID int64
	if e := a.db.QueryRow(context.Background(), "SELECT id FROM rules ORDER BY id DESC LIMIT 1").Scan(&rollID); e != nil {
		t.Fatal(e)
	}
	rollBody := func(action string) map[string]any {
		return map[string]any{"schema_version": 1, "name": "Probe", "scope": map[string]any{"site_id": site}, "all": []any{map[string]any{"field": "path", "key": "", "op": "equals", "value": "/roll"}}, "action": action, "ttl_seconds": 60}
	}
	rollPath := fmt.Sprintf("/api/rules/%d", rollID)
	applyChange("PUT", rollPath, rollBody("tarpit"))
	refuseChange("POST", fmt.Sprintf("/api/rules/%d/rollback", rollID), map[string]any{}, "weaker action")
	applyChange("PUT", rollPath, rollBody("decoy"))
	applyChange("POST", fmt.Sprintf("/api/rules/%d/rollback", rollID), map[string]any{})
	if action := storedAction(rollID); action != "tarpit" {
		t.Fatalf("stored action after rollback = %q, want tarpit", action)
	}
	applyChange("PUT", rollPath, rollBody("block"))
	refuseChange("POST", fmt.Sprintf("/api/rules/%d/rollback", rollID), map[string]any{}, "weaker action")
	if action := storedAction(rollID); action != "block" {
		t.Fatalf("stored action after refused rollback = %q, want block", action)
	}
}
