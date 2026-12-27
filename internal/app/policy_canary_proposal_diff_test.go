package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// proposalCanarySpecInput builds a canary submit's pending policy spec from
// the policy's read view, raising the managed inbound threshold so the pending
// revision differs from the active spec in exactly one field.
func proposalCanarySpecInput(t *testing.T, view policyView) map[string]any {
	t.Helper()
	raw, e := json.Marshal(view.Spec)
	if e != nil {
		t.Fatal(e)
	}
	spec, e := proposalJSONObject(raw)
	if e != nil {
		t.Fatal(e)
	}
	managed, ok := spec["managed_signatures"].(map[string]any)
	if !ok {
		t.Fatal("policy spec carries no managed signatures")
	}
	managed["inbound_threshold"] = 8
	return spec
}

// proposalDiffWant asserts one difference line's before and after text.
func proposalDiffWant(t *testing.T, changes []proposalChange, field, before, after string) {
	t.Helper()
	change := proposalDiffChange(t, changes, field)
	if change.Before != before || change.After != after {
		t.Fatalf("%s difference = %+v, want %q -> %q", field, change, before, after)
	}
}

// proposalDiffAbsent fails when a difference names one of the unchanged fields
// a person should not read as a change.
func proposalDiffAbsent(t *testing.T, changes []proposalChange, fields []string) {
	t.Helper()
	present := proposalDiffFields(changes)
	for _, field := range fields {
		if present[field] {
			t.Fatalf("difference lists unchanged field %q: %+v", field, changes)
		}
	}
}

// proposalDiffOnly fails when a difference carries any line beyond the named
// fields.
func proposalDiffOnly(t *testing.T, changes []proposalChange, fields []string) {
	t.Helper()
	want := map[string]bool{}
	for _, field := range fields {
		want[field] = true
	}
	for _, change := range changes {
		if !want[change.Field] {
			t.Fatalf("unexpected difference line %+v in %+v", change, changes)
		}
	}
	if len(changes) != len(fields) {
		t.Fatalf("difference has %d lines, want %d: %+v", len(changes), len(fields), changes)
	}
}

// TestAgentProposalCanaryDiffs proves each policy-canary proposal route reads
// as the state it changes: the start shows the window, promotion rule and
// pending revision spec, the promote shows the revision and policy fields
// moving, and the cancel shows the canary closing without listing unchanged
// fields, so a person never approves a blind canary.
func TestAgentProposalCanaryDiffs(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", proposalPolicyShape(set.ID, f.siteA, 0), 200))
	view := proposalPolicyView(t, f.owner, policyID)
	startPath := fmt.Sprintf("/api/policies/%d/canary", policyID)
	spec := proposalCanarySpecInput(t, view)
	body := map[string]any{
		"spec": spec, "applications": view.Applications, "revision": view.Revision,
		"canary_window_minutes": 30, "auto_promote": true,
	}
	defaults := proposalDiffOf(t, f.a, "POST /api/policies/{id}/canary", startPath, map[string]any{
		"spec": spec, "applications": view.Applications, "revision": view.Revision,
	})
	proposalDiffWant(t, defaults, "canary_window", "none", "15 minutes")
	proposalDiffWant(t, defaults, "promotion", "none", "manual")
	started := proposalDiffOf(t, f.a, "POST /api/policies/{id}/canary", startPath, body)
	proposalDiffOnly(t, started, []string{"status", "pending_revision", "canary_window", "promotion", "spec.managed_signatures.inbound_threshold"})
	proposalDiffWant(t, started, "status", "none", "canary")
	proposalDiffWant(t, started, "pending_revision", "none", "2")
	proposalDiffWant(t, started, "canary_window", "none", "30 minutes")
	proposalDiffWant(t, started, "promotion", "none", "automatic at window end")
	proposalDiffWant(t, started, "spec.managed_signatures.inbound_threshold", "5", "8")
	proposalDiffAbsent(t, started, []string{"policy", "revision", "spec.name", "spec.mode"})

	var opened struct {
		PendingRevision int64 `json:"pending_revision"`
	}
	if e := json.Unmarshal(f.owner.call("POST", startPath, body, 201), &opened); e != nil || opened.PendingRevision != 2 {
		t.Fatalf("started canary = %+v, err=%v", opened, e)
	}
	promoted := proposalDiffOf(t, f.a, "POST /api/policies/{id}/canary/promote", startPath+"/promote", map[string]any{})
	proposalDiffOnly(t, promoted, []string{"status", "revision", "spec.managed_signatures.inbound_threshold"})
	proposalDiffWant(t, promoted, "status", "canary", "promoted")
	proposalDiffWant(t, promoted, "revision", "1", "2")
	proposalDiffWant(t, promoted, "spec.managed_signatures.inbound_threshold", "5", "8")
	proposalDiffAbsent(t, promoted, []string{"policy", "pending_revision", "spec.name", "spec.mode"})
	cancelled := proposalDiffOf(t, f.a, "POST /api/policies/{id}/canary/cancel", startPath+"/cancel", map[string]any{})
	proposalDiffOnly(t, cancelled, []string{"status"})
	proposalDiffWant(t, cancelled, "status", "canary", "cancelled")
	proposalDiffAbsent(t, cancelled, []string{"policy", "revision", "pending_revision", "spec.managed_signatures.inbound_threshold"})

	f.owner.call("POST", startPath+"/cancel", map[string]any{}, 200)
	restarted := proposalDiffOf(t, f.a, "POST /api/policies/{id}/canary", startPath, body)
	proposalDiffWant(t, restarted, "status", "cancelled", "canary")
	proposalDiffWant(t, restarted, "pending_revision", "none", "3")
	for _, change := range append(defaults, started...) {
		if strings.Contains(change.After, "no visible difference") {
			t.Fatalf("a canary proposal reported no visible difference: %+v", change)
		}
	}
}

// TestAgentProposalCanaryStartThroughPropose proves a canary start proposed
// through the agent propose tool reaches the approver with its readable
// difference, and approval opens the canary that difference names.
func TestAgentProposalCanaryStartThroughPropose(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", proposalPolicyShape(set.ID, f.siteA, 0), 200))
	view := proposalPolicyView(t, f.owner, policyID)
	proposed := f.propose(t, map[string]any{
		"method": "POST", "path": fmt.Sprintf("/api/policies/%d/canary", policyID),
		"input": map[string]any{
			"spec": proposalCanarySpecInput(t, view), "applications": view.Applications,
			"revision": view.Revision, "canary_window_minutes": 30, "auto_promote": true,
		},
		"reason": "Observe the raised inbound threshold on a canary window",
		"test_payloads": []any{
			map[string]any{"host": "proposal.test", "path": "/", "expected": "allow"},
		},
	})
	if proposed.Operation != "POST /api/policies/{id}/canary" {
		t.Fatalf("proposed operation = %q", proposed.Operation)
	}
	var detail proposalView
	if e := json.Unmarshal(f.operator.call("GET", fmt.Sprintf("/api/agent-proposals/%d", proposed.ID), nil, 200), &detail); e != nil {
		t.Fatal(e)
	}
	proposalDiffWant(t, detail.Diff, "status", "none", "canary")
	proposalDiffWant(t, detail.Diff, "pending_revision", "none", "2")
	proposalDiffWant(t, detail.Diff, "canary_window", "none", "30 minutes")
	proposalDiffWant(t, detail.Diff, "promotion", "none", "automatic at window end")
	proposalDiffWant(t, detail.Diff, "spec.managed_signatures.inbound_threshold", "5", "8")
	var decision struct {
		Applied bool `json:"applied"`
	}
	approvePath := fmt.Sprintf("/api/agent-proposals/%d/approve", proposed.ID)
	if e := json.Unmarshal(f.operator.call("POST", approvePath, map[string]any{}, 200), &decision); e != nil || !decision.Applied {
		t.Fatalf("approval did not apply: %v", e)
	}
	var status string
	var pending int64
	if e := f.a.db.QueryRow(context.Background(), "SELECT status,pending_revision FROM policy_canaries WHERE policy_id=$1", policyID).Scan(&status, &pending); e != nil || status != "canary" || pending != 2 {
		t.Fatalf("canary after approval = %q revision %d, err=%v", status, pending, e)
	}
}

// TestAgentProposalCanaryDecisionWithoutOpenCanary checks a promote or cancel
// difference for a policy that has no open canary reads as no change at all,
// rather than naming a transition the request cannot make.
func TestAgentProposalCanaryDecisionWithoutOpenCanary(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", proposalPolicyShape(set.ID, f.siteA, 0), 200))
	startPath := fmt.Sprintf("/api/policies/%d/canary", policyID)
	for _, suffix := range []string{"/promote", "/cancel"} {
		changes := proposalDiffOf(t, f.a, "POST /api/policies/{id}/canary"+suffix, startPath+suffix, map[string]any{})
		if len(changes) != 1 || !strings.Contains(changes[0].After, "no visible difference") {
			t.Fatalf("canary%s difference with no open canary = %+v", suffix, changes)
		}
	}
}

// TestAgentProposalCanaryStartWhileOpenRefused checks a start difference for a
// policy that already has an open canary keeps that canary's true present
// pending revision and names the refusal, instead of showing a start from
// nothing for a request the submit handler refuses.
func TestAgentProposalCanaryStartWhileOpenRefused(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", proposalPolicyShape(set.ID, f.siteA, 0), 200))
	view := proposalPolicyView(t, f.owner, policyID)
	startPath := fmt.Sprintf("/api/policies/%d/canary", policyID)
	spec := proposalCanarySpecInput(t, view)
	body := map[string]any{
		"spec": spec, "applications": view.Applications, "revision": view.Revision,
		"canary_window_minutes": 30, "auto_promote": true,
	}
	f.owner.call("POST", startPath, body, 201)
	changes := proposalDiffOf(t, f.a, "POST /api/policies/{id}/canary", startPath, body)
	proposalDiffOnly(t, changes, []string{"pending_revision"})
	proposalDiffWant(t, changes, "pending_revision", "2", "(a canary is already running for this policy)")
	proposalDiffAbsent(t, changes, []string{"policy", "status", "revision", "canary_window", "promotion", "spec.managed_signatures.inbound_threshold"})
}
