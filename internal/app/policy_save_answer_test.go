package app

import (
	"encoding/json"
	"fmt"
	"testing"
)

// policySaveAnswerView is the POST/PUT /api/policies response shape.
type policySaveAnswerView struct {
	ID               int64                   `json:"id"`
	Revision         int64                   `json:"revision"`
	Applications     []policyAssignment      `json:"applications"`
	ProtectionStatus []protectionApplication `json:"protection_status"`
	RollbackRevision *int64                  `json:"rollback_revision"`
}

func saveAnswerPolicyInput(setID string, site int64, mode string) policyInput {
	return policyInput{Spec: policySpecInput{
		Name: "Save answer policy", Description: "save answer test", Mode: mode,
		RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		Groups:            []policyGroupInput{},
		ManagedSignatures: managedSignatureOptions{SetID: setID, Mode: mode, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{}},
	}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}, Priority: 10000}}}
}

func TestPolicySaveAnswerCarriesStatusAndRollback(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Save answer")
	input := saveAnswerPolicyInput(f.setID, site, "observe")
	raw := f.api.call("POST", "/api/policies", input, 200)
	var keys map[string]json.RawMessage
	if e := json.Unmarshal(raw, &keys); e != nil {
		t.Fatal(e)
	}
	for _, key := range []string{"id", "revision", "applications", "protection_status", "rollback_revision"} {
		if _, ok := keys[key]; !ok {
			t.Fatalf("create answer lacks %q: %s", key, raw)
		}
	}
	var created policySaveAnswerView
	if e := json.Unmarshal(raw, &created); e != nil {
		t.Fatal(e)
	}
	if created.Revision != 1 || created.RollbackRevision != nil {
		t.Fatalf("create answer revision=%d rollback=%v", created.Revision, created.RollbackRevision)
	}
	if len(created.Applications) != 1 || created.Applications[0].SiteID != site {
		t.Fatalf("create answer applications = %+v", created.Applications)
	}
	if len(created.ProtectionStatus) != 1 || created.ProtectionStatus[0].SiteID != site || created.ProtectionStatus[0].ProtectionStatus.State != protectionStateWatching {
		t.Fatalf("create answer protection_status = %+v", created.ProtectionStatus)
	}

	input.Revision = created.Revision
	input.Spec.Mode = "block"
	input.Spec.ManagedSignatures.Mode = "block"
	raw = f.api.call("PUT", fmt.Sprintf("/api/policies/%d", created.ID), input, 200)
	var updated policySaveAnswerView
	if e := json.Unmarshal(raw, &updated); e != nil {
		t.Fatal(e)
	}
	if updated.Revision != 2 || updated.RollbackRevision == nil || *updated.RollbackRevision != 1 {
		t.Fatalf("update answer revision=%d rollback=%v", updated.Revision, updated.RollbackRevision)
	}
	if len(updated.ProtectionStatus) != 1 || updated.ProtectionStatus[0].ProtectionStatus.State != protectionStateProtected {
		t.Fatalf("update answer protection_status = %+v", updated.ProtectionStatus)
	}
}

func TestPolicySaveAnswerWithoutApplicationsStaysEmpty(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	input := saveAnswerPolicyInput(f.setID, 0, "observe")
	input.Applications = []policyAssignment{}
	raw := f.api.call("POST", "/api/policies", input, 200)
	var created policySaveAnswerView
	if e := json.Unmarshal(raw, &created); e != nil {
		t.Fatal(e)
	}
	if created.RollbackRevision != nil || len(created.Applications) != 0 || len(created.ProtectionStatus) != 0 {
		t.Fatalf("unassigned create answer = %+v", created)
	}
}
