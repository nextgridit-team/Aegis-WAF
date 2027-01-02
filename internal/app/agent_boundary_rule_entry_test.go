package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A tighten-only key's rule once another actor attached it as an emergency
// entry: the entry enforces the rule's stored specification, so while the
// entry is in force the key may not change that specification through any
// route. The tests are written red-first: on the pre-change tree the edit,
// rollback, inline policy-save change and spec-changing activation of such a
// rule are accepted, and the inline policy-save change is refused only later
// by the policy delta classifier, after the rule row was already rewritten
// inside the save's transaction.

// entryRefusal is the refusal every rule-changing route returns while
// another actor's emergency entry is in force.
const entryRefusal = "may not change a rule another actor attached"

// attachedRuleFixture is one owner, one application with a live upstream,
// one tighten-only key scoped to it and one key without the boundary.
type attachedRuleFixture struct {
	a     *App
	srv   *httptest.Server
	owner testAPI
	key   boundaryClient
	open  boundaryClient
	site  int64
}

func newAttachedRuleFixture(t *testing.T) attachedRuleFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	// The full parallel suite loads the database harder than a single run,
	// so the fixture leaves room above the product's ten-second simulation
	// limit, as the refusal, proposal and tighten fixtures do.
	a.simulationTimeout = 30 * time.Second
	// Tests share the replica's compiled engines between policy
	// simulations so repeated saves do not recompile the configuration.
	a.simulationEngines = a.engines
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	owner := testAPI{t, client, srv.URL, ""}
	owner.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "attached rule long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(owner.call("POST", "/api/login", map[string]string{"username": "admin", "password": "attached rule long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	owner.csrf = login["csrf"]
	peer := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Attached rule peer", "value": "127.0.0.1"}, 200))
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application-ok"); e != nil {
			t.Error(e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Attached rule app", "hostnames": []string{"attached.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": []string{"read", "evidence", "draft", "enforce", "configuration"}, "application_scope": []int64{site}}
	tighten := boundaryKey(t, owner, boundaryInput(map[string]any{"name": "Attached rule tighten key"}, boundaryInput(base, map[string]any{"tighten_only": true, "caps": map[string]any{"max_exclusion_seconds": 3600}})))
	open := boundaryKey(t, owner, boundaryInput(map[string]any{"name": "Attached rule open key"}, base))
	return attachedRuleFixture{a: a, srv: srv, owner: owner, key: boundaryKeySession(t, srv, tighten), open: boundaryKeySession(t, srv, open), site: site}
}

// attachedRuleSpec is one blocking path-prefix rule for the fixture's
// application with the stored lifetime an unchanged activation repeats.
func attachedRuleSpec(site int64, prefix string) RuleSpec {
	rule := probeRule("path", "", "prefix", prefix)
	rule.Name = "Attached guard " + prefix
	rule.Scope.SiteID = site
	rule.Action = "block"
	rule.TTLSeconds = 3600
	return rule
}

// attachedBenign is one simulation payload the fixture's entry never
// matches.
func attachedBenign() simulationPayload {
	return simulationPayload{Host: "attached.test", Method: "GET", Path: "/products", Expected: "allow"}
}

// propose proposes one rule as the tighten-only key and returns its id.
func (f attachedRuleFixture) propose(t *testing.T, spec RuleSpec) int64 {
	t.Helper()
	var created struct {
		ID int64 `json:"id"`
	}
	if e := json.Unmarshal([]byte(f.key.mustCall("propose_rule", map[string]any{"input": spec})), &created); e != nil || created.ID == 0 {
		t.Fatalf("propose_rule: %v %d", e, created.ID)
	}
	return created.ID
}

// apply applies one simulated candidate as the given key and fails the
// test when the live call is refused.
func (f attachedRuleFixture) apply(t *testing.T, key boundaryClient, call promotionCall, input any, payloads []simulationPayload) {
	t.Helper()
	summary, isErr, text := simulateCandidate(t, key, call, input, payloads)
	if isErr || summary.ID == "" {
		t.Fatalf("%s %s was refused: %v %.300s", call.method, call.path, isErr, text)
	}
	if out, refused := applyCandidate(key, call, input, summary.ID); refused {
		t.Fatalf("%s %s refused: %.300s", call.method, call.path, out)
	}
}

// attachedPolicyView reads one policy's current view.
func (f attachedRuleFixture) attachedPolicyView(t *testing.T, policyID int64) policyView {
	t.Helper()
	var views []policyView
	if e := json.Unmarshal(f.owner.call("GET", "/api/policies", nil, 200), &views); e != nil {
		t.Fatal(e)
	}
	for _, candidate := range views {
		if candidate.ID == policyID {
			return candidate
		}
	}
	t.Fatalf("policy %d not found", policyID)
	return policyView{}
}

// attachedInlineSave builds one echo policy save carrying the narrowed rule
// change inline, with the targeted refresh that adopts it.
func (f attachedRuleFixture) attachedInlineSave(t *testing.T, policyID, ruleID int64, spec RuleSpec) policySaveInput {
	t.Helper()
	save := echoSave(f.attachedPolicyView(t, policyID))
	save.RefreshRuleIDs = []int64{ruleID}
	save.RuleUpdates = []policyRuleUpdate{{RuleID: ruleID, Spec: spec}}
	return save
}

// TestTightenOnlyRuleChangeUnderForeignEmergencyEntry covers every route a
// tighten-only key could use to change the stored specification of a rule
// another actor attached as an active or permanent emergency entry: the
// entry enforces that specification, so each route refuses and the entry
// keeps protecting the traffic it was attached to protect. Keys without the
// boundary, administrators and a key that created the entry itself keep
// their editing freedom, and an activation that leaves the stored
// specification unchanged stays allowed.
func TestTightenOnlyRuleChangeUnderForeignEmergencyEntry(t *testing.T) {
	t.Parallel()
	f := newAttachedRuleFixture(t)
	ctx := context.Background()

	// The key's own rule, edited once before the entry exists so the
	// rollback route has a prior specification to restore.
	ruleID := f.propose(t, attachedRuleSpec(f.site, "/void-first"))
	rulePath := fmt.Sprintf("/api/rules/%d", ruleID)
	f.apply(t, f.key, promotionCall{"PUT", rulePath}, attachedRuleSpec(f.site, "/guarded"), []simulationPayload{attachedBenign()})

	// An administrator attaches the rule as a permanent emergency entry.
	entryID := attachEmergencyRule(t, f.owner, f.site, ruleID, 3600)
	f.owner.call("POST", fmt.Sprintf("/api/emergency-rules/%d/make-permanent", entryID), map[string]any{}, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	blocked := func() {
		t.Helper()
		res, event := temporaryProbe(t, f.a, "attached.test", "198.51.100.20", "/guarded/page")
		if res.Code != http.StatusForbidden || !emergencyBlockedByRule(event, ruleID) {
			t.Fatalf("entry not in force: code=%d results=%+v", res.Code, event.results)
		}
	}
	blocked()

	// Every route that rewrites the stored rule refuses, and no receipt
	// can exist for the refused candidate.
	policyID := mustID(t, f.owner.call("POST", "/api/policies", promotionPolicyInput(t, f.site, ruleID, "Attached guard policy"), 200))
	policyPath := fmt.Sprintf("/api/policies/%d", policyID)
	narrowed := attachedRuleSpec(f.site, "/void-x")
	rows := []struct {
		name  string
		call  promotionCall
		input any
		want  string
	}{
		{"edit", promotionCall{"PUT", rulePath}, narrowed, entryRefusal},
		{"rollback", promotionCall{"POST", rulePath + "/rollback"}, map[string]any{}, entryRefusal},
		{"inline policy edit", promotionCall{"PUT", policyPath}, f.attachedInlineSave(t, policyID, ruleID, narrowed), entryRefusal},
		{"activation changing the stored specification", promotionCall{"POST", rulePath + "/activate"}, map[string]any{"action": "block", "ttl_seconds": 300}, entryRefusal},
		{"removal", promotionCall{"DELETE", rulePath}, map[string]any{}, "rule is attached to an active emergency rule"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			_, isErr, text := simulateCandidate(t, f.key, row.call, row.input, []simulationPayload{attachedBenign()})
			if !isErr || !strings.Contains(text, row.want) {
				t.Fatalf("simulation refused=%v, want refusal %q: %.300s", isErr, row.want, text)
			}
			f.key.mustRefuse("management_operation", map[string]any{"method": row.call.method, "path": row.call.path, "input": row.input}, "simulation_id")
		})
	}

	// The policy served the inline-edit row; removing it keeps the later
	// probes pinned to the entry alone.
	f.owner.call("DELETE", policyPath, map[string]any{"revision": f.attachedPolicyView(t, policyID).Revision}, 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}

	// The refusals are audited and the stored specification is untouched:
	// the entry still protects the traffic it was attached to protect.
	var refusals int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='agent.tighten_refused'").Scan(&refusals); e != nil || refusals < 4 {
		t.Fatalf("tighten refusal audits = %d %v, want at least 4", refusals, e)
	}
	var stored string
	if e := f.a.db.QueryRow(ctx, "SELECT spec->'all'->0->>'value' FROM rules WHERE id=$1", ruleID).Scan(&stored); e != nil || stored != "/guarded" {
		t.Fatalf("stored rule pattern = %q %v, want /guarded", stored, e)
	}
	blocked()

	// An activation that leaves the stored specification unchanged only
	// tends the rule's own activation and stays allowed.
	f.apply(t, f.key, promotionCall{"POST", rulePath + "/activate"}, map[string]any{"action": "block", "ttl_seconds": 3600}, []simulationPayload{attachedBenign()})
	blocked()

	// A key that created the entry itself keeps its editing freedom:
	// attaching a rule is the attaching actor's decision about its content
	// at that moment, and the entry then enforces the edited specification.
	ownID := f.propose(t, attachedRuleSpec(f.site, "/own-entry"))
	entryInput := map[string]any{"site_id": f.site, "rule_id": ownID, "ttl_seconds": 3600, "reason": "key's own entry"}
	f.apply(t, f.key, promotionCall{"POST", "/api/emergency-rules"}, entryInput, []simulationPayload{
		{Host: "attached.test", Method: "GET", Path: "/own-entry/x", Expected: "block"},
		attachedBenign(),
	})
	f.apply(t, f.key, promotionCall{"PUT", fmt.Sprintf("/api/rules/%d", ownID)}, attachedRuleSpec(f.site, "/own-narrowed"), []simulationPayload{attachedBenign()})
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	res, event := temporaryProbe(t, f.a, "attached.test", "198.51.100.20", "/own-narrowed/x")
	if res.Code != http.StatusForbidden || !emergencyBlockedByRule(event, ownID) {
		t.Fatalf("own entry not enforcing the edited rule: code=%d results=%+v", res.Code, event.results)
	}

	// Keys without the boundary and administrators keep their editing
	// freedom: the entry enforces whatever the stored rule says.
	f.apply(t, f.open, promotionCall{"PUT", rulePath}, narrowed, []simulationPayload{attachedBenign()})
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if res, event := temporaryProbe(t, f.a, "attached.test", "198.51.100.20", "/guarded/page"); res.Code != http.StatusOK {
		t.Fatalf("entry enforces the narrowed rule: code=%d blocked=%v results=%+v signals=%v", res.Code, event.blocked, event.results, event.signals)
	}
	f.owner.call("PUT", rulePath, attachedRuleSpec(f.site, "/guarded"), 200)
	if e := f.a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	blocked()
}
