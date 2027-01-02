package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestPrivateCountryProposalDiffMarksMissingPolicy proves a proposal naming a
// deleted or unknown policy marks it in the readable difference instead of
// rendering the network appended to an empty allow list.
func TestPrivateCountryProposalDiffMarksMissingPolicy(t *testing.T) {
	t.Parallel()
	a, _, site := compositionFixture(t)
	input := json.RawMessage(`{"site_id":` + itoa(site) + `,"network":"192.168.10.0/24","policies":[{"id":987654,"revision":1}]}`)
	changes, e := a.proposalDiff(context.Background(), privateCountryAllowRoute, privateCountryAllowRoute, input)
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range changes {
		if change.Field == "policy 987654" && change.Before == "(policy not found)" && strings.Contains(change.After, "policy not found") {
			return
		}
	}
	t.Fatalf("missing policy not marked in the diff: %+v", changes)
}
