package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// #555: a policy stores frozen rule snapshots, so promoting an observe rule
// to block inside a policy needs both the rule edit and the policy refresh.
// A policy save can carry the rule change inline (rule_updates) together with
// its refresh, so one candidate and one receipt cover the whole promotion,
// and a standalone rule edit reports that the policy still enforces the
// earlier snapshot.

// promotionFixture is the tighten fixture with a scoped agent key and an
// unscoped agent key for the promotion flow.
type promotionFixture struct {
	tightenFixture
	agent boundaryClient
	open  boundaryClient
}

func newPromotionFixture(t *testing.T) promotionFixture {
	t.Helper()
	f := newTightenFixture(t)
	peer := mustID(t, f.owner.call("POST", "/api/address-objects", map[string]string{"name": "Promotion peer", "value": "127.0.0.1"}, 200))
	scoped := boundaryKey(t, f.owner, map[string]any{
		"name": "Promotion key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}},
		"scopes":            []string{"read", "evidence", "draft", "enforce", "configuration"},
		"application_scope": []int64{f.site},
	})
	open := boundaryKey(t, f.owner, map[string]any{
		"name": "Promotion open key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}},
		"scopes": []string{"read", "evidence", "draft", "enforce", "configuration"},
	})
	return promotionFixture{tightenFixture: f, agent: boundaryKeySession(t, f.srv, scoped), open: boundaryKeySession(t, f.srv, open)}
}

func promotionRuleSpec(site int64, path string) RuleSpec {
	rule := probeRule("path", "", "equals", path)
	rule.Name = "Promotion probe " + path
	rule.Scope.SiteID = site
	rule.Action = "observe"
	rule.TTLSeconds = 3600
	return rule
}

func promotionPolicyInput(t *testing.T, site, ruleID int64, name string) policyInput {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	return policyInput{
		Spec: policySpecInput{
			Name: name, Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups:            []policyGroupInput{{Name: "Virtual patch", RuleIDs: []int64{ruleID}}},
			ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, OutboundThreshold: 4, BodyLimit: 1048576, ResponseBodyLimit: 4096, ScopedExclusions: []signatureException{}},
		},
		Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}},
	}
}

func promotionAttack(expected string) simulationPayload {
	return simulationPayload{Host: "tighten-policy.test", Method: "GET", Path: "/promote", Expected: expected}
}

func promotionBenign() simulationPayload {
	return simulationPayload{Host: "tighten-policy.test", Method: "GET", Path: "/", Expected: "allow"}
}

// promotionCall is one candidate operation: the management method and path.
type promotionCall struct {
	method, path string
}

func simulateCandidate(t *testing.T, key boundaryClient, call promotionCall, input any, payloads []simulationPayload) (simulationSummary, bool, string) {
	t.Helper()
	text, isErr := key.call("simulate_rule_impact", map[string]any{"method": call.method, "path": call.path, "input": input, "test_payloads": payloads})
	if isErr {
		return simulationSummary{}, true, text
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(text), &summary); e != nil {
		t.Fatalf("simulation summary: %v %.300s", e, text)
	}
	return summary, false, text
}

func applyCandidate(key boundaryClient, call promotionCall, input any, receipt string) (string, bool) {
	key.t.Helper()
	return key.call("management_operation", map[string]any{"method": call.method, "path": call.path, "input": input, "simulation_id": receipt})
}

func promotionPassed(summary simulationSummary) bool {
	if len(summary.Harness) == 0 {
		return false
	}
	for _, result := range summary.Harness {
		if !result.Passed {
			return false
		}
	}
	return true
}

func promotionPolicyID(t *testing.T, f promotionFixture, name string) int64 {
	t.Helper()
	for _, view := range f.policyViews(t) {
		if view.Spec.Name == name {
			return view.ID
		}
	}
	t.Fatalf("policy %q not found", name)
	return 0
}

// trafficStatus sends one GET to the application's public listener after
// loading the present configuration.
func promotionAttackStatus(t *testing.T, a *App) int {
	t.Helper()
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://tighten-policy.test/promote", nil)
	r.TLS = &tls.ConnectionState{ServerName: "tighten-policy.test"}
	r.RemoteAddr = "198.51.100.44:1234"
	w := httptest.NewRecorder()
	a.Public(w, r)
	return w.Code
}

func TestPolicyRuleUpdatePromotionOneCandidate(t *testing.T) {
	t.Parallel()
	f := newPromotionFixture(t)
	rule := promotionRuleSpec(f.site, "/promote")
	ruleID := mustID(t, f.owner.call("POST", "/api/rules", rule, 200))

	// Observe save: the policy snapshots the rule in observe and traffic is
	// allowed with receipts for both steps.
	create := promotionPolicyInput(t, f.site, ruleID, "Promotion policy")
	observeTests := []simulationPayload{promotionAttack("allow"), promotionBenign()}
	observe, isErr, text := simulateCandidate(t, f.agent, promotionCall{"POST", "/api/policies"}, create, observeTests)
	if isErr || observe.ID == "" || !observe.Eligible || !promotionPassed(observe) {
		t.Fatalf("observe save was not simulatable: %v %.500s", isErr, text)
	}
	if out, refused := applyCandidate(f.agent, promotionCall{"POST", "/api/policies"}, create, observe.ID); refused {
		t.Fatalf("observe save refused: %.500s", out)
	}
	policyID := promotionPolicyID(t, f, "Promotion policy")
	policyPath := fmt.Sprintf("/api/policies/%d", policyID)
	view := f.policyViewOf(t, policyID)
	if view.Spec.Groups[0].Rules[0].Spec.Action != "observe" {
		t.Fatalf("observe save stored action %q", view.Spec.Groups[0].Rules[0].Spec.Action)
	}
	if got := promotionAttackStatus(t, f.a); got == 403 {
		t.Fatal("observe save blocked traffic")
	}

	// One candidate edits the rule and refreshes the policy's snapshot.
	block := rule
	block.Action = "block"
	save := echoSave(view)
	save.RefreshRuleIDs = []int64{ruleID}
	save.RuleUpdates = []policyRuleUpdate{{RuleID: ruleID, Spec: block}}
	blockTests := []simulationPayload{promotionAttack("block"), promotionBenign()}
	promote, isErr, text := simulateCandidate(t, f.agent, promotionCall{"PUT", policyPath}, save, blockTests)
	if isErr || promote.ID == "" || !promote.Eligible || !promotionPassed(promote) {
		t.Fatalf("inline promotion was not simulatable: %v %.600s", isErr, text)
	}
	if promote.Harness[0].Outcome != "block" || !slices.Contains(promote.Harness[0].RuleIDs, ruleID) {
		t.Fatalf("inline promotion did not prove the block: %+v", promote.Harness[0])
	}
	if warnings := strings.Join(promote.Warnings, "\n"); strings.Contains(warnings, "still stores an earlier snapshot") {
		t.Fatalf("refreshed policy warned about a stale snapshot: %s", warnings)
	}

	// The simulation changed nothing in the stored configuration.
	var action string
	if e := f.a.db.QueryRow(context.Background(), "SELECT spec->>'action' FROM rules WHERE id=$1", ruleID).Scan(&action); e != nil || action != "observe" {
		t.Fatalf("simulation changed the rule: %q %v", action, e)
	}
	if after := f.policyViewOf(t, policyID); after.Revision != view.Revision || after.Spec.Groups[0].Rules[0].Spec.Action != "observe" {
		t.Fatalf("simulation changed the policy: revision %d action %q", after.Revision, after.Spec.Groups[0].Rules[0].Spec.Action)
	}

	// One receipt enforces one exact candidate: the promotion receipt does not
	// authorize the rollback candidate.
	rollbackInput := map[string]any{"revision": view.Revision, "target_revision": view.Revision}
	if out, refused := applyCandidate(f.agent, promotionCall{"POST", policyPath + "/rollback"}, rollbackInput, promote.ID); !refused || !strings.Contains(out, "simulation is stale") {
		t.Fatalf("promotion receipt authorized another candidate: refused=%v %.300s", refused, out)
	}

	if out, refused := applyCandidate(f.agent, promotionCall{"PUT", policyPath}, save, promote.ID); refused {
		t.Fatalf("promotion refused: %.600s", out)
	}
	var storedRule, storedPolicy string
	if e := f.a.db.QueryRow(context.Background(), "SELECT spec->>'action' FROM rules WHERE id=$1", ruleID).Scan(&storedRule); e != nil {
		t.Fatal(e)
	}
	if e := f.a.db.QueryRow(context.Background(), "SELECT spec #>> '{groups,0,rules,0,spec,action}' FROM policies WHERE id=$1", policyID).Scan(&storedPolicy); e != nil {
		t.Fatal(e)
	}
	if storedRule != "block" || storedPolicy != "block" {
		t.Fatalf("promotion stored rule=%q policy=%q", storedRule, storedPolicy)
	}
	if got := f.policyViewOf(t, policyID).Revision; got != view.Revision+1 {
		t.Fatalf("promotion revision = %d, want %d", got, view.Revision+1)
	}
	for _, want := range []struct {
		action, resource string
	}{{"rule.updated", fmt.Sprintf("%d ", ruleID)}, {"policy.saved", fmt.Sprintf("%d ", policyID)}} {
		var count int
		if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action=$1 AND resource LIKE $2 AND resource LIKE '%simulation=%'", want.action, want.resource+"%").Scan(&count); e != nil || count == 0 {
			t.Fatalf("missing %s audit row with receipt: count=%d err=%v", want.action, count, e)
		}
	}
	if got := promotionAttackStatus(t, f.a); got != 403 {
		t.Fatalf("promoted policy answered %d, want 403", got)
	}
	if out, refused := applyCandidate(f.agent, promotionCall{"PUT", policyPath}, save, promote.ID); !refused {
		t.Fatalf("consumed receipt was accepted again: %.300s", out)
	}

	// Rollback restores the observe snapshot and stops the block.
	current := f.policyViewOf(t, policyID)
	rollbackInput = map[string]any{"revision": current.Revision, "target_revision": view.Revision}
	rollback, isErr, text := simulateCandidate(t, f.agent, promotionCall{"POST", policyPath + "/rollback"}, rollbackInput, []simulationPayload{promotionAttack("allow")})
	if isErr || rollback.ID == "" || !rollback.Eligible || !promotionPassed(rollback) {
		t.Fatalf("rollback was not simulatable: %v %.500s", isErr, text)
	}
	if out, refused := applyCandidate(f.agent, promotionCall{"POST", policyPath + "/rollback"}, rollbackInput, rollback.ID); refused {
		t.Fatalf("rollback refused: %.500s", out)
	}
	restored := f.policyViewOf(t, policyID)
	if restored.Spec.Groups[0].Rules[0].Spec.Action != "observe" {
		t.Fatalf("rollback stored action %q", restored.Spec.Groups[0].Rules[0].Spec.Action)
	}
	if got := promotionAttackStatus(t, f.a); got == 403 {
		t.Fatal("rollback kept blocking traffic")
	}
	if e := f.a.db.QueryRow(context.Background(), "SELECT spec->>'action' FROM rules WHERE id=$1", ruleID).Scan(&storedRule); e != nil || storedRule != "block" {
		t.Fatalf("policy rollback changed the rule library to %q (%v)", storedRule, e)
	}
}

func TestPolicyRuleEditPointsAtPolicyRefresh(t *testing.T) {
	t.Parallel()
	f := newPromotionFixture(t)
	rule := promotionRuleSpec(f.site, "/promote")
	ruleID := mustID(t, f.owner.call("POST", "/api/rules", rule, 200))
	policyID := mustID(t, f.owner.call("POST", "/api/policies", promotionPolicyInput(t, f.site, ruleID, "Two-step policy"), 200))
	rulePath := fmt.Sprintf("/api/rules/%d", ruleID)
	policyPath := fmt.Sprintf("/api/policies/%d", policyID)
	block := rule
	block.Action = "block"

	// A standalone rule edit alone does not move the frozen snapshot, so the
	// blocking test truthfully fails and the result names the policy refresh.
	single, isErr, text := simulateCandidate(t, f.agent, promotionCall{"PUT", rulePath}, block, []simulationPayload{promotionAttack("block"), promotionBenign()})
	if isErr || single.ID != "" || single.Eligible {
		t.Fatalf("standalone rule edit issued a receipt for a frozen rule: %v %.400s", isErr, text)
	}
	if single.Harness[0].Passed || single.Harness[0].Outcome != "allow" {
		t.Fatalf("standalone rule edit test result: %+v", single.Harness[0])
	}
	pointed := strings.Join(single.Warnings, "\n")
	for _, want := range []string{fmt.Sprintf("policy %d", policyID), "refresh_rule_ids", "rule_updates"} {
		if !strings.Contains(pointed, want) {
			t.Fatalf("rule-edit warning lacks %q: %s", want, pointed)
		}
	}

	// The rule edit is still simulatable and applicable with a test that
	// asserts what the candidate itself produces.
	edit, isErr, text := simulateCandidate(t, f.agent, promotionCall{"PUT", rulePath}, block, []simulationPayload{promotionBenign()})
	if isErr || edit.ID == "" || !edit.Eligible {
		t.Fatalf("rule edit receipt failed: %v %.400s", isErr, text)
	}
	if out, refused := applyCandidate(f.agent, promotionCall{"PUT", rulePath}, block, edit.ID); refused {
		t.Fatalf("rule edit refused: %.400s", out)
	}
	view := f.policyViewOf(t, policyID)
	if got := view.Spec.Groups[0].Rules[0].Spec.Action; got != "observe" {
		t.Fatalf("rule edit changed the frozen policy snapshot to %q", got)
	}
	if got := promotionAttackStatus(t, f.a); got == 403 {
		t.Fatal("rule edit alone blocked traffic before the policy refresh")
	}

	// The policy refresh candidate is the one that proves the block.
	save := echoSave(view)
	save.RefreshRuleIDs = []int64{ruleID}
	refresh, isErr, text := simulateCandidate(t, f.agent, promotionCall{"PUT", policyPath}, save, []simulationPayload{promotionAttack("block"), promotionBenign()})
	if isErr || refresh.ID == "" || !refresh.Eligible || !promotionPassed(refresh) || refresh.Harness[0].Outcome != "block" {
		t.Fatalf("policy refresh simulation failed: %v %.500s", isErr, text)
	}
	if warnings := strings.Join(refresh.Warnings, "\n"); strings.Contains(warnings, "still stores an earlier snapshot") {
		t.Fatalf("policy refresh warned about a stale snapshot: %s", warnings)
	}
	if out, refused := applyCandidate(f.agent, promotionCall{"PUT", policyPath}, save, refresh.ID); refused {
		t.Fatalf("policy refresh refused: %.500s", out)
	}
	if got := promotionAttackStatus(t, f.a); got != 403 {
		t.Fatalf("refreshed policy answered %d, want 403", got)
	}
}

func TestPolicyRuleUpdateChecks(t *testing.T) {
	t.Parallel()
	f := newPromotionFixture(t)
	rule := promotionRuleSpec(f.site, "/checks")
	ruleID := mustID(t, f.owner.call("POST", "/api/rules", rule, 200))
	policyID := mustID(t, f.owner.call("POST", "/api/policies", promotionPolicyInput(t, f.site, ruleID, "Checks policy"), 200))
	path := fmt.Sprintf("/api/policies/%d", policyID)
	view := f.policyViewOf(t, policyID)
	block := rule
	block.Action = "block"
	benign := []simulationPayload{promotionBenign()}
	saveWith := func(mutate func(*policySaveInput)) policySaveInput {
		save := echoSave(view)
		save.RefreshRuleIDs = []int64{ruleID}
		save.RuleUpdates = []policyRuleUpdate{{RuleID: ruleID, Spec: block}}
		if mutate != nil {
			mutate(&save)
		}
		return save
	}
	refuse := func(key boundaryClient, name string, input any, wants ...string) {
		t.Helper()
		_, isErr, text := simulateCandidate(t, key, promotionCall{"PUT", path}, input, benign)
		if !isErr {
			t.Fatalf("%s: candidate was accepted", name)
		}
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Fatalf("%s: refusal %q lacks %q", name, text, want)
			}
		}
	}
	refuse(f.agent, "without refresh", saveWith(func(s *policySaveInput) { s.RefreshRuleIDs = nil }), "needs refresh_rule_ids naming it or refresh_rules:true")
	refuse(f.agent, "no rule id", saveWith(func(s *policySaveInput) { s.RuleUpdates[0].RuleID = 0 }), "positive rule_id")
	refuse(f.agent, "too many rules", saveWith(func(s *policySaveInput) {
		s.RuleUpdates = make([]policyRuleUpdate, 101)
		for n := range s.RuleUpdates {
			s.RuleUpdates[n] = policyRuleUpdate{RuleID: ruleID, Spec: block}
		}
	}), "at most 100 rule updates")
	refuse(f.agent, "duplicate rule", saveWith(func(s *policySaveInput) { s.RuleUpdates = append(s.RuleUpdates, s.RuleUpdates[0]) }), "more than once")
	refuse(f.agent, "invalid spec", saveWith(func(s *policySaveInput) { s.RuleUpdates[0].Spec.Action = "execute" }), "is invalid")
	refuse(f.agent, "rule not selected", saveWith(func(s *policySaveInput) {
		s.RuleUpdates = []policyRuleUpdate{{RuleID: ruleID + 50, Spec: block}}
		s.RefreshRuleIDs = []int64{ruleID + 50}
	}), "does not select in a rule group")
	moved := block
	moved.Scope.SiteID = f.site + 1
	refuse(f.open, "rule moved", saveWith(func(s *policySaveInput) { s.RuleUpdates[0].Spec = moved }), "cannot move a rule to another application")

	// refresh_rules:true also names the refreshed rule.
	all := saveWith(func(s *policySaveInput) { s.RefreshRuleIDs = nil; s.RefreshRules = true })
	if summary, isErr, text := simulateCandidate(t, f.agent, promotionCall{"PUT", path}, all, benign); isErr || summary.ID == "" || !summary.Eligible {
		t.Fatalf("refresh_rules inline update refused: %v %.400s", isErr, text)
	}

	// A canary submission cannot carry an inline rule change.
	canary := map[string]any{"spec": view.Spec, "applications": view.Applications, "revision": view.Revision, "canary_window_minutes": 5, "rule_updates": []policyRuleUpdate{{RuleID: ruleID, Spec: block}}}
	if body := string(f.owner.call("POST", path+"/canary", canary, 400)); !strings.Contains(body, "canary submission cannot carry rule_updates") {
		t.Fatalf("canary accepted rule_updates: %.300s", body)
	}

	// A policy save cannot edit a rule of another application through the
	// inline field: the scoped key is refused and the rule stays unchanged.
	siteB := mustID(t, f.owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Other app", "hostnames": []string{"other.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	ruleB := promotionRuleSpec(siteB, "/other")
	ruleBID := mustID(t, f.owner.call("POST", "/api/rules", ruleB, 200))
	withB := echoSave(view)
	withB.Spec.Groups[0].Rules = append(withB.Spec.Groups[0].Rules, policyRule{RuleID: ruleBID, Spec: ruleB})
	f.owner.call("PUT", path, withB, 200)
	view = f.policyViewOf(t, policyID)
	blockB := ruleB
	blockB.Action = "block"
	cross := echoSave(view)
	cross.RefreshRuleIDs = []int64{ruleBID}
	cross.RuleUpdates = []policyRuleUpdate{{RuleID: ruleBID, Spec: blockB}}
	refuse(f.agent, "other application's rule", cross, "outside this key's application scope")
	var actionB string
	if e := f.a.db.QueryRow(context.Background(), "SELECT spec->>'action' FROM rules WHERE id=$1", ruleBID).Scan(&actionB); e != nil || actionB != "observe" {
		t.Fatalf("refused inline update changed rule %d to %q (%v)", ruleBID, actionB, e)
	}

	// A tighten-only key cannot use the inline field to edit a rule it does
	// not own.
	owned := saveWith(nil)
	text, isErr := f.key.call("simulate_rule_impact", map[string]any{"method": "PUT", "path": path, "input": owned, "test_payloads": benign})
	if !isErr || !strings.Contains(text, "tighten-only keys may only change their own rules") {
		t.Fatalf("tighten-only key inline edit of a foreign rule: isErr=%v %.300s", isErr, text)
	}
}

func TestProposalPolicyRuleUpdateChanges(t *testing.T) {
	body := map[string]any{"rule_updates": []any{map[string]any{
		"rule_id": json.Number("101"),
		"spec":    map[string]any{"action": "block", "name": "Virtual patch"},
	}}}
	changes := proposalPolicyRuleUpdateChanges(body)
	if got := changes["rule_updates.rule_101"]; got != "action block, name Virtual patch" {
		t.Fatalf("rule update difference = %v", changes)
	}
	if got := proposalPolicyRuleUpdateChanges(map[string]any{}); len(got) != 0 {
		t.Fatalf("empty body produced %v", got)
	}
}
