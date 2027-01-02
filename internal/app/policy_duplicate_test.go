package app

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestPolicyDuplicateCopiesWithoutApplications(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Duplicate source app")
	sourceID := f.policy(t, "Duplicate source", "observe", "observe", policyTestAssignment{site: site})
	revision := policyRevision(t, f.a, sourceID)
	var created struct {
		ID           int64              `json:"id"`
		Revision     int64              `json:"revision"`
		Name         string             `json:"name"`
		Applications []policyAssignment `json:"applications"`
	}
	raw := f.api.call("POST", fmt.Sprintf("/api/policies/%d/duplicate", sourceID), map[string]any{"revision": revision}, 200)
	if e := json.Unmarshal(raw, &created); e != nil {
		t.Fatal(e)
	}
	copyID := created.ID
	if copyID == 0 || copyID == sourceID || created.Name != "Duplicate source (copy)" || created.Revision != 1 || len(created.Applications) != 0 {
		t.Fatalf("duplicate answer = %s", raw)
	}
	views := fixPolicyViews(t, f.api)
	source := views[sourceID]
	copied := views[copyID]
	if copied.Spec.Name != "Duplicate source (copy)" || copied.Revision != 1 || len(copied.Applications) != 0 {
		t.Fatalf("copy = %+v, want revision 1 with no applications", copied)
	}
	want := source.Spec
	want.Name = copied.Spec.Name
	if !reflect.DeepEqual(copied.Spec, want) {
		t.Fatalf("copy spec differs from source:\ncopy   %+v\nsource %+v", copied.Spec, source.Spec)
	}
	if len(source.Applications) != 1 || source.Applications[0].SiteID != site {
		t.Fatalf("source applications changed: %+v", source.Applications)
	}
	var history []map[string]any
	if e := json.Unmarshal(f.api.call("GET", fmt.Sprintf("/api/policies/%d/history", copyID), nil, 200), &history); e != nil {
		t.Fatal(e)
	}
	if len(history) != 1 || history[0]["actor"] != "admin" {
		t.Fatalf("copy history = %v, want one revision by admin", history)
	}
	if auditResourceCount(t, f.a, "policy.saved", fmt.Sprint(copyID)) != 1 {
		t.Fatal("duplicate wrote no policy.saved audit entry for the copy")
	}
	if auditResourceCount(t, f.a, "policy.saved", fmt.Sprint(sourceID)) != 1 {
		t.Fatal("duplicate audited a save on the source policy")
	}
	// The copy is a full policy: it can be assigned and revised normally.
	assign := map[string]any{"revision": 1, "spec": copied.Spec, "applications": []policyAssignment{{SiteID: site, SourceCIDRs: []string{}, Priority: 10000}}}
	f.api.call("PUT", fmt.Sprintf("/api/policies/%d", copyID), assign, 200)
	if got := len(assignedPolicyFor(t, f.a, site)); got != 2 {
		t.Fatalf("assignments after assigning the copy = %d, want 2", got)
	}
}

func TestPolicyDuplicateRevisionChecks(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Duplicate revision app")
	sourceID := f.policy(t, "Duplicate revision source", "observe", "observe", policyTestAssignment{site: site})
	oldRevision := policyRevision(t, f.a, sourceID)
	edit := map[string]any{
		"revision": oldRevision,
		"edit":     map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold", "value": 6},
	}
	f.api.call("POST", fmt.Sprintf("/api/policies/%d/edits", sourceID), edit, 200)
	before := len(fixPolicyViews(t, f.api))
	stale := f.api.call("POST", fmt.Sprintf("/api/policies/%d/duplicate", sourceID), map[string]any{"revision": oldRevision}, 409)
	if !strings.Contains(string(stale), "policy changed; reload before saving") {
		t.Fatalf("stale revision refusal = %s", stale)
	}
	missing := f.api.call("POST", "/api/policies/999999/duplicate", map[string]any{"revision": 1}, 404)
	if !strings.Contains(string(missing), "policy not found") {
		t.Fatalf("missing policy refusal = %s", missing)
	}
	if after := len(fixPolicyViews(t, f.api)); after != before {
		t.Fatalf("policy count changed from %d to %d after refused duplicates", before, after)
	}
}

func TestPolicyDuplicateRefusedToTightenOnlyKey(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	input := policyInput{
		Spec: policySpecInput{
			Name: "Duplicate target", Mode: "off", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups: []policyGroupInput{}, ManagedSignatures: managedSignatureOptions{Mode: "off"},
		},
		Applications: []policyAssignment{{SiteID: f.site, SourceCIDRs: []string{}, Priority: 10000}},
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", input, 200))
	revision := policyRevision(t, f.a, policyID)
	f.key.mustRefuse("management_operation", map[string]any{
		"method": "POST", "path": fmt.Sprintf("/api/policies/%d/duplicate", policyID), "input": map[string]any{"revision": revision},
	}, "tighten-only keys cannot perform this operation")
	if got := len(fixPolicyViews(t, f.owner)); got != 3 {
		t.Fatalf("policy count = %d after tighten-only refusal, want 3 (two baselines and the target)", got)
	}
}

func TestPolicyDuplicateThroughAgentOperation(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	input := policyInput{
		Spec: policySpecInput{
			Name: "Agent duplicate target", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups: []policyGroupInput{}, ManagedSignatures: managedSignatureOptions{
				SetID: bundledSetID(t), Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{},
			},
		},
		Applications: []policyAssignment{{SiteID: f.site, SourceCIDRs: []string{}, Priority: 10000}},
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", input, 200))
	revision := policyRevision(t, f.a, policyID)
	var peer int64
	if e := f.a.db.QueryRow(t.Context(), "SELECT id FROM address_objects WHERE name='Tighten policy peer'").Scan(&peer); e != nil {
		t.Fatal(e)
	}
	secret := boundaryKey(t, f.owner, map[string]any{
		"name": "Duplicate handler key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}},
		"scopes": []string{"read", "enforce"}, "application_scope": []int64{f.site},
	})
	bc := boundaryKeySession(t, f.srv, secret)
	path := fmt.Sprintf("/api/policies/%d/duplicate", policyID)
	candidate := map[string]any{"revision": revision}
	text, isErr := bc.call("simulate_rule_impact", map[string]any{
		"method": "POST", "path": path, "input": candidate,
		"test_payloads": []any{map[string]any{"host": "tighten-policy.test", "path": "/x", "expected": "allow"}},
	})
	if isErr {
		t.Fatalf("duplicate simulation refused: %.300s", text)
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(text), &summary); e != nil || summary.ID == "" {
		t.Fatalf("duplicate simulation receipt: %v %.300s", e, text)
	}
	answer := bc.mustCall("management_operation", map[string]any{
		"method": "POST", "path": path, "input": candidate, "simulation_id": summary.ID,
	})
	if !strings.Contains(answer, "Agent duplicate target (copy)") {
		t.Fatalf("management_operation answer lacks the copy name: %.300s", answer)
	}
	view := viewByName(t, fixPolicyViews(t, f.owner), "Agent duplicate target (copy)")
	if len(view.Applications) != 0 || view.Spec.Mode != "observe" {
		t.Fatalf("agent-duplicated policy = %+v", view)
	}
}

func bundledSetID(t *testing.T) string {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	return set.ID
}
