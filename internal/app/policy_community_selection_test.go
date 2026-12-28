package app

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestCommunitySelectionRefusalCarriesCode(t *testing.T) {
	for _, selection := range []string{"", "recommended", "all"} {
		got, e := normalizeCommunitySelection(selection)
		if e != nil || got != selection {
			t.Fatalf("normalizeCommunitySelection(%q) = %q, %v", selection, got, e)
		}
	}
	_, e := normalizeCommunitySelection("everything")
	var refusal *refusalError
	if !errors.As(e, &refusal) {
		t.Fatalf("invalid selection is not a structured refusal: %v", e)
	}
	raw, marshalErr := json.Marshal(refusal.payload())
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	body := decodeRefusalBody(t, string(raw))
	if body.Code != codeInvalidValue || body.Field != "spec.community_mitigations.selection" || body.Received != "everything" || len(body.Allowed) != 2 || body.Hint == "" {
		t.Fatalf("selection refusal = %+v", body)
	}
	if body.Error != "community selection must be recommended or all" {
		t.Fatalf("selection refusal message = %q", body.Error)
	}
}
