package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestAgentProposalApplicationAccessDiffInheritsIdentityToken proves a proposal
// that updates application access without the identity_token block does not
// show the stored block as removed: the applied save inherits the stored
// block, so the readable difference leaves it out.
func TestAgentProposalApplicationAccessDiffInheritsIdentityToken(t *testing.T) {
	t.Parallel()
	f := newProposalFixture(t)
	accessPath := fmt.Sprintf("/api/application-access/%d", f.siteA)
	stored := map[string]any{
		"enabled":         false,
		"provider_id":     0,
		"public_origin":   "",
		"allowed_groups":  []string{},
		"session_minutes": 30,
		"identity_token":  map[string]any{"enabled": false, "header": "X-Aegis-Signed", "ttl_seconds": 120},
	}
	f.owner.call("PUT", accessPath, stored, 200)
	var current applicationAccess
	if e := json.Unmarshal(f.owner.call("GET", accessPath, nil, 200), &current); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(current.Settings)
	if e != nil {
		t.Fatal(e)
	}
	body, e := proposalJSONObject(raw)
	if e != nil {
		t.Fatal(e)
	}
	delete(body, "identity_token")
	body["revision"] = current.Revision
	changes := proposalDiffOf(t, f.a, "PUT /api/application-access/{id}", accessPath, body)
	for _, change := range changes {
		if change.Field == "identity_token" || strings.HasPrefix(change.Field, "identity_token.") {
			t.Fatalf("omitted identity_token block shown as changed: %+v", changes)
		}
	}
	body["identity_token"] = nil
	changes = proposalDiffOf(t, f.a, "PUT /api/application-access/{id}", accessPath, body)
	for _, change := range changes {
		if change.Field == "identity_token" || strings.HasPrefix(change.Field, "identity_token.") {
			t.Fatalf("null identity_token block shown as changed: %+v", changes)
		}
	}
	body["identity_token"] = map[string]any{"enabled": false, "header": "X-Aegis-Signed", "ttl_seconds": 90}
	changes = proposalDiffOf(t, f.a, "PUT /api/application-access/{id}", accessPath, body)
	proposalDiffWant(t, changes, "identity_token.ttl_seconds", "120", "90")
}
