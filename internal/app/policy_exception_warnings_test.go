package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// stackedWarningPolicyInput is one minimal managed-signature policy assigned
// to site at the default scope.
func stackedWarningPolicyInput(setID string, site int64, name string, exclusions []signatureException, global []int) policyInput {
	if global == nil {
		global = []int{}
	}
	return policyInput{
		Spec: policySpecInput{
			Name: name, Description: "stacked exception warning test", Mode: "observe",
			RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups: []policyGroupInput{},
			ManagedSignatures: managedSignatureOptions{
				SetID: setID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20,
				Exclusions: global, ScopedExclusions: exclusions,
			},
		},
		Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}, Priority: 10000}},
	}
}

func decodePolicyWarnings(t *testing.T, raw json.RawMessage) ([]string, bool) {
	t.Helper()
	var body map[string]json.RawMessage
	if e := json.Unmarshal(raw, &body); e != nil {
		t.Fatal(e)
	}
	warningsRaw, ok := body["warnings"]
	if !ok {
		return nil, false
	}
	var warnings []string
	if e := json.Unmarshal(warningsRaw, &warnings); e != nil {
		t.Fatal(e)
	}
	return warnings, true
}

func TestStackedExceptionWarningsOnPolicySaveAndEdit(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Stacked warnings")
	other := stackedWarningPolicyInput(f.setID, site, "Other policy", nil, nil)
	f.api.call("POST", "/api/policies", other, 200)
	excluded := stackedWarningPolicyInput(f.setID, site, "Global excluder", nil, []int{942100})
	f.api.call("POST", "/api/policies", excluded, 200)

	exception := []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", Parameters: []string{"q"}}}
	saved := stackedWarningPolicyInput(f.setID, site, "Exception policy", exception, nil)
	raw := f.api.call("POST", "/api/policies", saved, 200)
	warnings, ok := decodePolicyWarnings(t, raw)
	if !ok || len(warnings) == 0 {
		t.Fatalf("save answer has no warnings: %s", raw)
	}
	if !strings.Contains(warnings[0], `"Other policy"`) || !strings.Contains(warnings[0], `"Stacked warnings"`) || !strings.Contains(warnings[0], "rule 942100") {
		t.Fatalf("warning does not name the collision: %v", warnings)
	}
	if strings.Contains(strings.Join(warnings, " "), "Global excluder") {
		t.Fatalf("warning names a policy that excludes the rule: %v", warnings)
	}

	// Saving the same exception again adds no new collision warning.
	var created struct {
		ID       int64 `json:"id"`
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(raw, &created); e != nil {
		t.Fatal(e)
	}
	saved.Revision = created.Revision
	raw = f.api.call("PUT", fmt.Sprintf("/api/policies/%d", created.ID), saved, 200)
	if _, ok := decodePolicyWarnings(t, raw); ok {
		t.Fatalf("unchanged save repeated warnings: %s", raw)
	}

	// A named edit that adds an exception warns the same way.
	target := stackedWarningPolicyInput(f.setID, site, "Edit target", nil, nil)
	targetRaw := f.api.call("POST", "/api/policies", target, 200)
	var targetPolicy struct {
		ID       int64 `json:"id"`
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(targetRaw, &targetPolicy); e != nil {
		t.Fatal(e)
	}
	edit := map[string]any{
		"revision": targetPolicy.Revision,
		"edit": map[string]any{
			"kind": "add_scoped_exclusion",
			"scoped_exclusion": map[string]any{
				"rule_ids": []int{942100}, "path_prefix": "/edit", "parameters": []string{"q"},
			},
		},
	}
	raw = f.api.call("POST", fmt.Sprintf("/api/policies/%d/edits", targetPolicy.ID), edit, 200)
	warnings, ok = decodePolicyWarnings(t, raw)
	if !ok || len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), `"Other policy"`) {
		t.Fatalf("edit answer does not warn: %s", raw)
	}
}

func TestStackedExceptionWarningDifferentApplication(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	first := f.site(t, "First application")
	second := f.site(t, "Second application")
	f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, first, "First policy", nil, nil), 200)
	exception := []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search"}}
	raw := f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, second, "Second policy", exception, nil), 200)
	if warnings, ok := decodePolicyWarnings(t, raw); ok {
		t.Fatalf("unrelated application produced warnings: %v", warnings)
	}
}

func TestOtherPolicyExemptionScopeMatching(t *testing.T) {
	t.Parallel()
	now := time.Now()
	options := managedSignatureOptions{
		Mode: "block",
		ScopedExclusions: []signatureException{
			{RuleIDs: []int{942100}, PathPrefix: "/app", Parameters: []string{"q", "search"}},
		},
	}
	covered := signatureException{RuleIDs: []int{942100}, PathPrefix: "/app/docs", Parameters: []string{"q"}}
	if !otherPolicyExemptsRule(options, 942100, covered, now) {
		t.Fatal("broader path and parameter scope should cover the exception")
	}
	narrowerParam := signatureException{RuleIDs: []int{942100}, PathPrefix: "/app/docs", Parameters: []string{"q", "extra"}}
	if otherPolicyExemptsRule(options, 942100, narrowerParam, now) {
		t.Fatal("a parameter the other policy does not cover must not count as exempt")
	}
	otherPath := signatureException{RuleIDs: []int{942100}, PathPrefix: "/other"}
	if otherPolicyExemptsRule(options, 942100, otherPath, now) {
		t.Fatal("a different path must not count as exempt")
	}
	expired := managedSignatureOptions{
		Mode: "block",
		ScopedExclusions: []signatureException{
			{RuleIDs: []int{942100}, PathPrefix: "/app", ExpiresAt: &now},
		},
	}
	if otherPolicyExemptsRule(expired, 942100, covered, now) {
		t.Fatal("an expired exception must not exempt the rule")
	}
}
