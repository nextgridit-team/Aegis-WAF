package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestPolicyCanarySecondStartRefusedWhileOpen pins the answer a second
// canary start receives while the first window is still open: the caller
// hears the conflict reason, not a transient-failure wording.
func TestPolicyCanarySecondStartRefusedWhileOpen(t *testing.T) {
	t.Parallel()
	_, api, policyID, input := canaryFixture(t)
	pending := canaryPendingWithExclusion(t, input)
	body := map[string]any{"spec": pending, "revision": input["revision"], "canary_window_minutes": json.Number("15")}
	api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, http.StatusCreated)
	again := api.call("POST", fmt.Sprintf("/api/policies/%d/canary", policyID), body, http.StatusConflict)
	if !strings.Contains(string(again), "a canary is already running for this policy") {
		t.Fatalf("second canary start refused without the conflict reason: %s", again)
	}
}
