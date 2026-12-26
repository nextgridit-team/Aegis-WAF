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
)

const (
	proposalOperatorPassword = "proposal operator long test password"
	proposalReadOnlyPassword = "proposal readonly long test password"
	proposalScopedPassword   = "proposal scoped long test password"
)

// proposalFixture is one workspace with two applications, one draft rule per
// application, a propose-only agent key, and administrators in each role.
type proposalFixture struct {
	a         *App
	srv       *httptest.Server
	owner     testAPI
	operator  testAPI
	readOnly  testAPI
	scopedB   testAPI
	siteA     int64
	siteB     int64
	ruleA     int64
	ruleB     int64
	keyID     int64
	keySecret string
	key       boundaryClient
}

func proposalClient(t *testing.T, srv *httptest.Server, username, password string) testAPI {
	t.Helper()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Transport: srv.Client().Transport, Timeout: 30 * time.Second}
	c := testAPI{t, client, srv.URL, ""}
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": username, "password": password}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	return c
}

func newProposalFixture(t *testing.T) proposalFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	a.simulationTimeout = 30 * time.Second
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Transport: srv.Client().Transport, Timeout: 30 * time.Second}
	owner := testAPI{t, client, srv.URL, ""}
	owner.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "proposal owner long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(owner.call("POST", "/api/login", map[string]string{"username": "admin", "password": "proposal owner long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	owner.csrf = login["csrf"]
	peer := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Proposal agent peer", "value": "127.0.0.1"}, 200))
	siteA := proposalSite(t, owner, "Proposal app", "proposal.test")
	siteB := proposalSite(t, owner, "Other proposal app", "other-proposal.test")
	ruleA := proposalDraftRule(t, owner, siteA, "/private")
	ruleB := proposalDraftRule(t, owner, siteB, "/other")
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	var key struct {
		ID     int64  `json:"id"`
		Secret string `json:"api_key"`
	}
	if e := json.Unmarshal(owner.call("POST", "/api/agent-keys", map[string]any{"name": "Proposal agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": []string{"read", "propose"}}, 201), &key); e != nil || key.Secret == "" {
		t.Fatalf("create propose key: %v", e)
	}
	owner.call("POST", "/api/administrators", map[string]any{"username": "proposal-operator", "password": proposalOperatorPassword, "role": "operator"}, 201)
	owner.call("POST", "/api/administrators", map[string]any{"username": "proposal-readonly", "password": proposalReadOnlyPassword, "role": "read_only"}, 201)
	owner.call("POST", "/api/administrators", map[string]any{"username": "proposal-scoped", "password": proposalScopedPassword, "role": "operator", "application_scope": []int64{siteB}}, 201)
	return proposalFixture{
		a: a, srv: srv, owner: owner,
		operator: proposalClient(t, srv, "proposal-operator", proposalOperatorPassword),
		readOnly: proposalClient(t, srv, "proposal-readonly", proposalReadOnlyPassword),
		scopedB:  proposalClient(t, srv, "proposal-scoped", proposalScopedPassword),
		siteA:    siteA, siteB: siteB, ruleA: ruleA, ruleB: ruleB,
		keyID: key.ID, keySecret: key.Secret,
		key: boundaryKeySession(t, srv, key.Secret),
	}
}

func proposalSite(t *testing.T, c testAPI, name, host string) int64 {
	t.Helper()
	return mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": name, "hostnames": []string{host}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
}

func proposalDraftRule(t *testing.T, c testAPI, site int64, path string) int64 {
	t.Helper()
	spec := probeRule("path", "", "equals", path)
	spec.Scope.SiteID = site
	return mustID(t, c.call("POST", "/api/rules", spec, 200))
}

// activationArgs is one propose_change argument set for a rule activation.
func activationArgs(rule int64, host, probePath string) map[string]any {
	return map[string]any{
		"method": "POST", "path": fmt.Sprintf("/api/rules/%d/activate", rule),
		"input":  map[string]any{"action": "block", "ttl_seconds": 300},
		"reason": "Block the probe path on " + host + " after the morning campaign",
		"test_payloads": []any{
			map[string]any{"host": host, "path": probePath, "expected": "block"},
			map[string]any{"host": host, "path": "/", "expected": "allow"},
		},
	}
}

func (f proposalFixture) propose(t *testing.T, args map[string]any) proposalKeyOutput {
	t.Helper()
	text := f.key.mustCall("propose_change", args)
	var out proposalKeyOutput
	if e := json.Unmarshal([]byte(text), &out); e != nil || out.ID == 0 {
		t.Fatalf("propose_change result %v: %.300s", e, text)
	}
	return out
}

func (f proposalFixture) keyProposals(t *testing.T) []proposalKeyOutput {
	t.Helper()
	var out struct {
		Proposals []proposalKeyOutput `json:"proposals"`
	}
	if e := json.Unmarshal([]byte(f.key.mustCall("list_proposals", map[string]any{})), &out); e != nil {
		t.Fatal(e)
	}
	return out.Proposals
}

func proposalAdminList(t *testing.T, c testAPI) []proposalView {
	t.Helper()
	var views []proposalView
	if e := json.Unmarshal(c.call("GET", "/api/agent-proposals", nil, 200), &views); e != nil {
		t.Fatal(e)
	}
	return views
}

func findProposalView(views []proposalView, id int64) (proposalView, bool) {
	for _, v := range views {
		if v.ID == id {
			return v, true
		}
	}
	return proposalView{}, false
}

func proposalRuleEnabled(t *testing.T, a *App, rule int64) bool {
	t.Helper()
	var enabled bool
	if e := a.db.QueryRow(context.Background(), "SELECT enabled FROM rules WHERE id=$1", rule).Scan(&enabled); e != nil {
		t.Fatal(e)
	}
	return enabled
}

// TestAgentProposalProposeAndApprove covers the main path: a key with only the
// propose scope stages an operation it may simulate, cannot approve it, a
// person with the right permission approves and the change applies with both
// people named in the audit trail; a rejection closes a proposal without
// applying it.
func TestAgentProposalProposeAndApprove(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	ctx := context.Background()

	tools, e := f.key.session.ListTools(f.key.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	names := map[string]bool{}
	for _, tool := range tools.Tools {
		names[tool.Name] = true
	}
	if !names["propose_change"] || !names["list_proposals"] {
		t.Fatalf("propose tools missing: %v", names)
	}
	if names["activate_rule"] || names["disable_rule"] || names["save_policy"] || names["propose_rule"] {
		t.Fatalf("a propose-only key received an unrelated tool: %v", names)
	}

	proposed := f.propose(t, activationArgs(f.ruleA, "proposal.test", "/private"))
	if proposed.Status != "open" || proposed.Operation != "POST /api/rules/{id}/activate" {
		t.Fatalf("unexpected proposal: %+v", proposed)
	}
	if len(proposed.Simulation.Harness) != 2 || !proposed.Simulation.Eligible {
		t.Fatalf("simulation result not stored: %+v", proposed.Simulation)
	}
	if proposalRuleEnabled(t, f.a, f.ruleA) {
		t.Fatal("proposing applied the rule")
	}
	listed := f.keyProposals(t)
	if len(listed) != 1 || listed[0].ID != proposed.ID || listed[0].Status != "open" {
		t.Fatalf("agent cannot read its proposal state: %+v", listed)
	}

	// The key cannot approve its own proposal through any route.
	approvePath := fmt.Sprintf("/api/agent-proposals/%d/approve", proposed.ID)
	f.key.mustRefuse("management_operation", map[string]any{"method": "POST", "path": approvePath, "input": map[string]any{}}, "unavailable", "additional permission")
	req, e := http.NewRequestWithContext(ctx, "POST", f.srv.URL+approvePath, strings.NewReader(`{}`))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Authorization", "Bearer "+f.keySecret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "aegis-waf")
	res, e := f.srv.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	if e := res.Body.Close(); e != nil {
		t.Fatal(e)
	}
	if res.StatusCode != 401 {
		t.Fatalf("agent bearer reached the console approve route: %d", res.StatusCode)
	}

	// A read-only administrator sees the proposal but cannot decide it.
	readViews := proposalAdminList(t, f.readOnly)
	if v, ok := findProposalView(readViews, proposed.ID); !ok || v.CanApprove || v.CanReject {
		t.Fatalf("read-only administrator decision flags: %+v", v)
	}
	f.readOnly.call("POST", approvePath, map[string]any{}, 403)

	// A scoped operator cannot see or decide a proposal for another application.
	scopedViews := proposalAdminList(t, f.scopedB)
	if _, ok := findProposalView(scopedViews, proposed.ID); ok {
		t.Fatal("scoped administrator saw an out-of-scope proposal")
	}
	f.scopedB.call("POST", approvePath, map[string]any{}, 403)
	f.scopedB.call("POST", fmt.Sprintf("/api/agent-proposals/%d/reject", proposed.ID), map[string]any{}, 403)

	// The detail carries the readable difference.
	detail := f.operator.call("GET", fmt.Sprintf("/api/agent-proposals/%d", proposed.ID), nil, 200)
	var view proposalView
	if e := json.Unmarshal(detail, &view); e != nil {
		t.Fatal(e)
	}
	if len(view.Diff) == 0 || len(view.Input) == 0 || !view.CanApprove {
		t.Fatalf("detail missing difference/input/permission: %+v", view)
	}
	if view.Reason != "Block the probe path on proposal.test after the morning campaign" {
		t.Fatalf("reason changed: %q", view.Reason)
	}

	// An operator approves and the change applies.
	var decision struct {
		Applied bool   `json:"applied"`
		Outcome string `json:"outcome"`
		Status  string `json:"status"`
	}
	if e := json.Unmarshal(f.operator.call("POST", approvePath, map[string]any{}, 200), &decision); e != nil {
		t.Fatal(e)
	}
	if !decision.Applied || decision.Outcome != "applied" || decision.Status != "approved" {
		t.Fatalf("approval did not apply: %+v", decision)
	}
	if !proposalRuleEnabled(t, f.a, f.ruleA) {
		t.Fatal("approved activation was not applied")
	}
	var approvedActor, approvedResource string
	if e := f.a.db.QueryRow(ctx, "SELECT actor,resource FROM audit_events WHERE action='agent.proposal_approved' AND resource LIKE $1 ORDER BY id DESC LIMIT 1", fmt.Sprintf("proposal:%d %%", proposed.ID)).Scan(&approvedActor, &approvedResource); e != nil {
		t.Fatalf("missing proposal approval audit: %v", e)
	}
	if approvedActor != "proposal-operator" || !strings.Contains(approvedResource, fmt.Sprintf("proposed_by=agent-key:%d", f.keyID)) {
		t.Fatalf("approval audit does not name both: actor=%q resource=%q", approvedActor, approvedResource)
	}
	var operationActor, operationResource string
	if e := f.a.db.QueryRow(ctx, "SELECT actor,resource FROM audit_events WHERE action='rule.activated.block' ORDER BY id DESC LIMIT 1").Scan(&operationActor, &operationResource); e != nil {
		t.Fatalf("missing rule activation audit: %v", e)
	}
	if operationActor != "proposal-operator" || !strings.Contains(operationResource, fmt.Sprintf("proposal=%d proposed_by=agent-key:%d", proposed.ID, f.keyID)) {
		t.Fatalf("operation audit does not name both: actor=%q resource=%q", operationActor, operationResource)
	}
	if listed = f.keyProposals(t); len(listed) != 1 || listed[0].Status != "approved" || listed[0].DecidedBy != "proposal-operator" {
		t.Fatalf("agent did not see approval: %+v", listed)
	}

	// Reject closes a proposal without applying it.
	disable := map[string]any{
		"method": "POST", "path": fmt.Sprintf("/api/rules/%d/disable", f.ruleA),
		"input":  map[string]any{},
		"reason": "Retire the probe block after the campaign",
		"test_payloads": []any{
			map[string]any{"host": "proposal.test", "path": "/private", "expected": "allow"},
		},
	}
	second := f.propose(t, disable)
	var rejected map[string]any
	if e := json.Unmarshal(f.operator.call("POST", fmt.Sprintf("/api/agent-proposals/%d/reject", second.ID), map[string]any{}, 200), &rejected); e != nil || rejected["rejected"] != true {
		t.Fatalf("reject response %v %v", e, rejected)
	}
	if !proposalRuleEnabled(t, f.a, f.ruleA) {
		t.Fatal("rejecting applied the change")
	}
	if listed = f.keyProposals(t); len(listed) != 2 || listed[0].ID != second.ID || listed[0].Status != "rejected" {
		t.Fatalf("agent did not see rejection: %+v", listed)
	}
	var rejectedCount int
	if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='agent.proposal_rejected' AND actor='proposal-operator' AND resource LIKE $1", fmt.Sprintf("proposal:%d proposed_by=agent-key:%d", second.ID, f.keyID)).Scan(&rejectedCount); e != nil || rejectedCount != 1 {
		t.Fatalf("rejection audit count = %d, %v", rejectedCount, e)
	}

	// A scoped operator sees and can decide a proposal for an application
	// inside the scope.
	scopedProposal := f.propose(t, activationArgs(f.ruleB, "other-proposal.test", "/other"))
	scopedViews = proposalAdminList(t, f.scopedB)
	if v, ok := findProposalView(scopedViews, scopedProposal.ID); !ok || !v.CanApprove || !v.CanReject {
		t.Fatalf("scoped administrator flags for in-scope proposal: %+v", v)
	}
	f.scopedB.call("POST", fmt.Sprintf("/api/agent-proposals/%d/reject", scopedProposal.ID), map[string]any{}, 200)
}

// TestAgentProposalChangedResultNeedsConfirmation proves a proposal made
// against an earlier configuration is not applied silently: the re-simulation
// result is shown and a second explicit confirmation applies it.
func TestAgentProposalChangedResultNeedsConfirmation(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	proposed := f.propose(t, activationArgs(f.ruleA, "proposal.test", "/private"))
	f.owner.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.siteA), defaultProtection(), 200)
	approvePath := fmt.Sprintf("/api/agent-proposals/%d/approve", proposed.ID)
	var changed struct {
		Applied     bool   `json:"applied"`
		Outcome     string `json:"outcome"`
		Message     string `json:"message"`
		Fingerprint string `json:"confirmation_fingerprint"`
		Config      bool   `json:"config_changed"`
	}
	if e := json.Unmarshal(f.operator.call("POST", approvePath, map[string]any{}, 200), &changed); e != nil {
		t.Fatal(e)
	}
	if changed.Applied || changed.Outcome != "simulation_changed" || changed.Fingerprint == "" || !changed.Config || !strings.Contains(changed.Message, "configuration changed") {
		t.Fatalf("changed result was not returned for confirmation: %+v", changed)
	}
	if proposalRuleEnabled(t, f.a, f.ruleA) {
		t.Fatal("stale proposal applied without confirmation")
	}
	var decision struct {
		Applied bool `json:"applied"`
	}
	if e := json.Unmarshal(f.operator.call("POST", approvePath, map[string]any{"confirmed_fingerprint": changed.Fingerprint}, 200), &decision); e != nil {
		t.Fatal(e)
	}
	if !decision.Applied || !proposalRuleEnabled(t, f.a, f.ruleA) {
		t.Fatal("confirmed re-simulation result did not apply")
	}
}

func proposalPolicyShape(setID string, site, revision int64) map[string]any {
	return map[string]any{
		"spec": map[string]any{
			"name": "Proposal target policy", "mode": "observe",
			"requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000,
			"groups": []any{},
			"managed_signatures": map[string]any{
				"set_id": setID, "mode": "observe", "paranoia_level": 1,
				"inbound_threshold": 5, "outbound_threshold": 4,
				"body_limit_bytes": 1048576, "response_body_limit_bytes": 4096,
				"scoped_exclusions": []any{},
			},
		},
		"applications": []any{map[string]any{"site_id": site, "source_cidrs": []string{}, "priority": 0}},
		"revision":     revision,
	}
}

func proposalPolicyView(t *testing.T, c testAPI, id int64) policyView {
	t.Helper()
	var views []policyView
	if e := json.Unmarshal(c.call("GET", "/api/policies", nil, 200), &views); e != nil {
		t.Fatal(e)
	}
	for _, view := range views {
		if view.ID == id {
			return view
		}
	}
	t.Fatalf("policy %d not found", id)
	return policyView{}
}

func proposalSavePolicy(t *testing.T, c testAPI, view policyView) {
	t.Helper()
	c.call("PUT", fmt.Sprintf("/api/policies/%d", view.ID), map[string]any{"spec": view.Spec, "applications": view.Applications, "revision": view.Revision}, 200)
}

// TestAgentProposalOldRevisionRefused proves a proposal whose stored operation
// carries an old policy revision fails re-simulation and is never applied
// silently.
func TestAgentProposalOldRevisionRefused(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", proposalPolicyShape(set.ID, f.siteA, 0), 200))
	view := proposalPolicyView(t, f.owner, policyID)
	proposalSavePolicy(t, f.owner, view)
	view = proposalPolicyView(t, f.owner, policyID)
	proposalSavePolicy(t, f.owner, view)
	view = proposalPolicyView(t, f.owner, policyID)
	if view.Revision != 3 {
		t.Fatalf("policy revision = %d, want 3", view.Revision)
	}
	args := map[string]any{
		"method": "POST", "path": fmt.Sprintf("/api/policies/%d/rollback", policyID),
		"input":  map[string]any{"revision": view.Revision, "target_revision": 1},
		"reason": "Restore the earlier policy revision",
		"test_payloads": []any{
			map[string]any{"host": "proposal.test", "path": "/", "expected": "allow"},
		},
	}
	proposed := f.propose(t, args)
	proposalSavePolicy(t, f.owner, view)
	approvePath := fmt.Sprintf("/api/agent-proposals/%d/approve", proposed.ID)
	f.operator.call("POST", approvePath, map[string]any{}, 409)
	var status string
	if e := f.a.db.QueryRow(context.Background(), "SELECT status FROM agent_proposals WHERE id=$1", proposed.ID).Scan(&status); e != nil || status != "open" {
		t.Fatalf("stale proposal status = %q, %v; want open", status, e)
	}
	if got := proposalPolicyView(t, f.owner, policyID).Revision; got != view.Revision+1 {
		t.Fatalf("stale proposal changed the policy revision to %d", got)
	}
}

// TestAgentProposalOpenLimitAndExpiry bounds the open queue per key and lets
// an expired proposal stop occupying a slot.
func TestAgentProposalOpenLimitAndExpiry(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	args := activationArgs(f.ruleA, "proposal.test", "/private")
	ids := make([]int64, 0, maxOpenProposalsPerKey)
	for i := 0; i < maxOpenProposalsPerKey; i++ {
		args["reason"] = fmt.Sprintf("Open proposal %d in the queue", i)
		ids = append(ids, f.propose(t, args).ID)
	}
	args["reason"] = "One more than the open limit"
	text, isErr := f.key.call("propose_change", args)
	if !isErr || !strings.Contains(text, "open proposals") {
		t.Fatalf("open proposal limit not enforced: %.200s", text)
	}
	if _, e := f.a.db.Exec(context.Background(), "UPDATE agent_proposals SET expires_at=now()-interval '1 minute' WHERE id=$1", ids[0]); e != nil {
		t.Fatal(e)
	}
	listed := f.keyProposals(t)
	expired := 0
	for _, item := range listed {
		if item.Status == "expired" {
			expired++
		}
	}
	if expired != 1 {
		t.Fatalf("list_proposals reports %d expired proposals, want 1", expired)
	}
	args["reason"] = "After one proposal expired"
	f.propose(t, args)
}

// TestAgentProposalValidation bounds the reason, expiry and refused routes.
func TestAgentProposalValidation(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	valid := activationArgs(f.ruleA, "proposal.test", "/private")
	for _, probe := range []struct {
		change map[string]any
		want   string
	}{
		{map[string]any{"reason": ""}, "reason must be"},
		{map[string]any{"reason": "bad\x00text"}, "reason must be"},
		{map[string]any{"expires_in_minutes": 1}, "expires_in_minutes"},
		{map[string]any{"path": "/api/rate-state", "method": "PUT", "input": map[string]any{}}, "permitted"},
		{map[string]any{"path": "/api/sites/1/protection/fix", "method": "POST", "input": map[string]any{}}, "permitted"},
		{map[string]any{"path": "/api/sites/1/api-contract", "method": "POST", "input": map[string]any{"document": map[string]any{}}}, "permitted"},
	} {
		change := map[string]any{}
		for k, v := range valid {
			change[k] = v
		}
		for k, v := range probe.change {
			change[k] = v
		}
		text, isErr := f.key.call("propose_change", change)
		if !isErr || !strings.Contains(text, probe.want) {
			t.Fatalf("invalid proposal (want %q) got isError=%v: %.300s", probe.want, isErr, text)
		}
	}
}

// TestAgentProposalRoutesHaveReadableDiff proves every catalog operation that
// may be proposed also has a before/after difference reader, and that no
// reader is registered for a route the proposal catalog refuses, so a person
// never approves a blind change and a dead reader cannot suggest a route is
// proposable when it is not.
func TestAgentProposalRoutesHaveReadableDiff(t *testing.T) {
	t.Parallel()
	builders := (&App{}).proposalDiffBuilders()
	for _, op := range agentOperations() {
		if !proposalCatalogPattern(op.Pattern) || !proposalRouteAllowed(op.Pattern) {
			continue
		}
		if _, ok := builders[op.Pattern]; !ok {
			t.Errorf("proposable operation %q has no readable difference", op.Pattern)
		}
	}
	for pattern := range builders {
		if !proposalCatalogPattern(pattern) || !proposalRouteAllowed(pattern) {
			t.Errorf("difference reader registered for unproposable route %q", pattern)
		}
	}
}

// TestAgentProposalPolicyRefreshNamedInDiff proves a policy proposal that
// refreshes the stored rule snapshots names the refresh in its readable
// difference, even when the spec and assignments are unchanged, so it cannot
// read as "no visible difference".
func TestAgentProposalPolicyRefreshNamedInDiff(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", proposalPolicyShape(set.ID, f.siteA, 0), 200))
	view := proposalPolicyView(t, f.owner, policyID)
	payloads := []any{
		map[string]any{"host": "proposal.test", "path": "/", "expected": "allow"},
	}
	args := func(extra map[string]any) map[string]any {
		input := map[string]any{
			"spec": view.Spec, "applications": view.Applications, "revision": view.Revision,
		}
		for k, v := range extra {
			input[k] = v
		}
		return map[string]any{
			"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", policyID),
			"input": input, "reason": "Refresh the policy rule snapshots from the library",
			"test_payloads": payloads,
		}
	}
	proposalDetail := func(proposed proposalKeyOutput) proposalView {
		t.Helper()
		var detail proposalView
		if e := json.Unmarshal(f.operator.call("GET", fmt.Sprintf("/api/agent-proposals/%d", proposed.ID), nil, 200), &detail); e != nil {
			t.Fatal(e)
		}
		return detail
	}
	hasChange := func(changes []proposalChange, field string) (proposalChange, bool) {
		for _, change := range changes {
			if change.Field == field {
				return change, true
			}
		}
		return proposalChange{}, false
	}

	refreshed := proposalDetail(f.propose(t, args(map[string]any{"refresh_rules": true})))
	change, ok := hasChange(refreshed.Diff, "refresh_rules")
	if !ok || change.Before != "" || change.After != "true" {
		t.Fatalf("refresh_rules not named in the difference: %+v", refreshed.Diff)
	}
	for _, line := range refreshed.Diff {
		if strings.Contains(line.After, "no visible difference") {
			t.Fatalf("a refreshing proposal reported no visible difference: %+v", refreshed.Diff)
		}
	}

	targeted := proposalDetail(f.propose(t, args(map[string]any{"refresh_rule_ids": []int64{942100}})))
	change, ok = hasChange(targeted.Diff, "refresh_rule_ids")
	if !ok || change.After != "942100" {
		t.Fatalf("refresh_rule_ids not named in the difference: %+v", targeted.Diff)
	}

	unchanged := proposalDetail(f.propose(t, args(map[string]any{"refresh_rules": false, "refresh_rule_ids": []int64{}})))
	if len(unchanged.Diff) != 1 || unchanged.Diff[0].Field != "change" || !strings.Contains(unchanged.Diff[0].After, "no visible difference") {
		t.Fatalf("an unchanged policy write with no refresh should read as no visible difference: %+v", unchanged.Diff)
	}
}
