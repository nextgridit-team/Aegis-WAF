package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestAgentProposalPolicyEditDiff proves a proposal for a named policy edit
// reads as the field that edit changes, and nothing else, so a person never
// approves a blind change through the edit route.
func TestAgentProposalPolicyEditDiff(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", proposalPolicyShape(set.ID, f.siteA, 0), 200))
	view := proposalPolicyView(t, f.owner, policyID)
	input, e := json.Marshal(map[string]any{
		"revision": view.Revision,
		"edit": map[string]any{
			"kind":      "set_threshold",
			"threshold": "inbound_threshold",
			"value":     8,
		},
	})
	if e != nil {
		t.Fatal(e)
	}
	changes, e := f.a.proposalDiff(context.Background(), "POST /api/policies/{id}/edits", fmt.Sprintf("/api/policies/%d/edits", policyID), input)
	if e != nil {
		t.Fatal(e)
	}
	if len(changes) != 1 {
		t.Fatalf("named edit difference has %d lines, want 1: %+v", len(changes), changes)
	}
	if changes[0].Field != "spec.managed_signatures.inbound_threshold" || changes[0].Before != "5" || changes[0].After != "8" {
		t.Fatalf("named edit difference = %+v, want inbound_threshold 5 -> 8", changes[0])
	}
	for _, line := range changes {
		if strings.Contains(line.After, "no visible difference") {
			t.Fatalf("a named edit reported no visible difference: %+v", changes)
		}
	}
	// The one-step Observe to Block edit reads as both modes changing.
	bothInput, e := json.Marshal(map[string]any{
		"revision": view.Revision,
		"edit":     map[string]any{"kind": "set_enforcement_mode", "mode": "block"},
	})
	if e != nil {
		t.Fatal(e)
	}
	both, e := f.a.proposalDiff(context.Background(), "POST /api/policies/{id}/edits", fmt.Sprintf("/api/policies/%d/edits", policyID), bothInput)
	if e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	for _, line := range both {
		if line.Before == "observe" && line.After == "block" {
			seen[line.Field] = true
		}
	}
	if !seen["spec.mode"] || !seen["spec.managed_signatures.mode"] {
		t.Fatalf("set_enforcement_mode difference = %+v, want both mode fields observe -> block", both)
	}
}
