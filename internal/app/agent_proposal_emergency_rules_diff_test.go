package app

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func proposalDiffOf(t *testing.T, a *App, pattern, path string, input map[string]any) []proposalChange {
	t.Helper()
	raw, e := json.Marshal(input)
	if e != nil {
		t.Fatal(e)
	}
	changes, e := a.proposalDiff(context.Background(), pattern, path, raw)
	if e != nil {
		t.Fatalf("difference for %s: %v", pattern, e)
	}
	return changes
}

func proposalDiffChange(t *testing.T, changes []proposalChange, field string) proposalChange {
	t.Helper()
	for _, change := range changes {
		if change.Field == field {
			return change
		}
	}
	t.Fatalf("no difference line for %q in %+v", field, changes)
	return proposalChange{}
}

func proposalDiffFields(changes []proposalChange) map[string]bool {
	fields := make(map[string]bool, len(changes))
	for _, change := range changes {
		fields[change.Field] = true
	}
	return fields
}

// TestAgentProposalEmergencyRuleDiffs proves a proposed emergency-rule change
// reads as the fields it changes, with the rule and application left out of
// the difference because they stay as they are, so a person approving it does
// not decide on a bare payload.
func TestAgentProposalEmergencyRuleDiffs(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	ruleID := proposeEmergencyRule(t, f.api, emergencyPathRule(f.siteA, "Virtual patch", "/app/rest/users/", "block"))
	entryID := attachEmergencyRule(t, f.api, f.siteA, ruleID, 900)
	entryPath := fmt.Sprintf("/api/emergency-rules/%d", entryID)

	created := proposalDiffOf(t, f.a, "POST /api/emergency-rules", "/api/emergency-rules", map[string]any{"site_id": f.siteA, "rule_id": ruleID, "ttl_seconds": 900, "reason": "hold the patch"})
	if change := proposalDiffChange(t, created, "reason"); change.After != "hold the patch" {
		t.Fatalf("create difference reason = %q, want the submitted reason", change.After)
	}

	extended := proposalDiffOf(t, f.a, "POST /api/emergency-rules/{id}/extend", entryPath+"/extend", map[string]any{"ttl_seconds": 600})
	expiry := proposalDiffChange(t, extended, "expires_at")
	beforeExpiry, e := time.Parse(time.RFC3339, expiry.Before)
	if e != nil {
		t.Fatalf("before expiry %q is not RFC3339: %v", expiry.Before, e)
	}
	if want := beforeExpiry.Add(600 * time.Second).UTC().Format(time.RFC3339); expiry.After != want {
		t.Fatalf("extend difference expiry = %q, want %q", expiry.After, want)
	}
	if proposalDiffFields(extended)["status"] {
		t.Fatalf("extend difference lists unchanged status: %+v", extended)
	}

	madePermanent := proposalDiffOf(t, f.a, "POST /api/emergency-rules/{id}/make-permanent", entryPath+"/make-permanent", map[string]any{})
	if change := proposalDiffChange(t, madePermanent, "expires_at"); change.Before == "never" || change.After != "never" {
		t.Fatalf("make-permanent difference expiry = %+v, want a timed expiry becoming never", change)
	}
	if change := proposalDiffChange(t, madePermanent, "status"); change.Before != "active" || change.After != "permanent" {
		t.Fatalf("make-permanent difference status = %+v, want active to permanent", change)
	}

	cancelled := proposalDiffOf(t, f.a, "POST /api/emergency-rules/{id}/cancel", entryPath+"/cancel", map[string]any{})
	if change := proposalDiffChange(t, cancelled, "status"); change.Before != "active" || change.After != "cancelled" {
		t.Fatalf("cancel difference status = %+v, want active to cancelled", change)
	}
	for _, field := range []string{"rule", "site_id", "action", "expires_at"} {
		if proposalDiffFields(cancelled)[field] {
			t.Fatalf("cancel difference lists unchanged field %q: %+v", field, cancelled)
		}
	}
}
