package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// stackedWarningPolicyInput is one minimal managed-signature policy assigned
// to the application at the given client scope.
func stackedWarningPolicyInput(setID string, assignment policyAssignment, name string, exclusions []signatureException, global []int) policyInput {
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
		Applications: []policyAssignment{assignment},
	}
}

func defaultStackedAssignment(site int64) policyAssignment {
	return policyAssignment{SiteID: site, SourceCIDRs: []string{}, Priority: 10000}
}

func scopedStackedAssignment(site int64, cidr string, priority int) policyAssignment {
	return policyAssignment{SiteID: site, SourceCIDRs: []string{cidr}, Priority: priority}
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
	defaultPolicy := stackedWarningPolicyInput(f.setID, defaultStackedAssignment(site), "Default excluder", nil, []int{942100})
	f.api.call("POST", "/api/policies", defaultPolicy, 200)
	other := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "198.51.100.0/24", 200), "Other policy", nil, nil)
	f.api.call("POST", "/api/policies", other, 200)
	same := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "203.0.113.0/24", 150), "Same scope policy", nil, nil)
	f.api.call("POST", "/api/policies", same, 200)

	exception := []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", Parameters: []string{"q"}}}
	saved := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "203.0.113.0/24", 100), "Exception policy", exception, nil)
	raw := f.api.call("POST", "/api/policies", saved, 200)
	warnings, ok := decodePolicyWarnings(t, raw)
	if !ok || len(warnings) != 1 {
		t.Fatalf("save answer should warn once about the other client scope: %s", raw)
	}
	if !strings.Contains(warnings[0], `"Other policy"`) || !strings.Contains(warnings[0], `"Stacked warnings"`) || !strings.Contains(warnings[0], "rule 942100") || !strings.Contains(warnings[0], "198.51.100.0/24") {
		t.Fatalf("warning does not name the other policy, application, rule and client scope: %v", warnings)
	}
	if strings.Contains(warnings[0], "Same scope policy") || strings.Contains(warnings[0], "Default excluder") {
		t.Fatalf("warning names a same-scope or rule-excluding policy: %v", warnings)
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
	target := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "203.0.113.0/24", 160), "Edit target", nil, nil)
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
	if !ok || len(warnings) != 1 || !strings.Contains(warnings[0], `"Other policy"`) {
		t.Fatalf("edit answer should warn once about the other client scope: %s", raw)
	}
	if strings.Contains(warnings[0], "Same scope policy") || strings.Contains(warnings[0], "Default excluder") {
		t.Fatalf("edit warning names a same-scope or rule-excluding policy: %v", warnings)
	}
}

func TestStackedExceptionWarningSameClientScope(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Same client scope")
	f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, defaultStackedAssignment(site), "Companion policy", nil, nil), 200)
	exception := []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", Parameters: []string{"q"}}}
	raw := f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, defaultStackedAssignment(site), "Exception policy", exception, nil), 200)
	if warnings, ok := decodePolicyWarnings(t, raw); ok {
		t.Fatalf("same-scope policies compose and must not warn: %v", warnings)
	}
}

func TestStackedExceptionWarningOtherScopeUnion(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Union scope")
	defaultPolicy := stackedWarningPolicyInput(f.setID, defaultStackedAssignment(site), "Default excluder", nil, []int{942100})
	f.api.call("POST", "/api/policies", defaultPolicy, 200)
	// One client scope stacks a plain policy ahead of an excluder; its
	// composed binding unions their exclusions, so the rule is already exempt
	// there even though the lead member does not exclude it.
	plain := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "198.51.100.0/24", 210), "Union plain", nil, nil)
	f.api.call("POST", "/api/policies", plain, 200)
	excluder := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "198.51.100.0/24", 220), "Union excluder", nil, []int{942100})
	f.api.call("POST", "/api/policies", excluder, 200)
	exception := []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", Parameters: []string{"q"}}}
	raw := f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "203.0.113.0/24", 100), "Exception policy", exception, nil), 200)
	if warnings, ok := decodePolicyWarnings(t, raw); ok {
		t.Fatalf("a stacked other scope whose excluder unions must not warn: %v", warnings)
	}

	// A stacked scope where no member excludes the rule warns once, under the
	// scope's lead policy, not once per member.
	lead := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "192.0.2.0/24", 250), "Plain lead", nil, nil)
	f.api.call("POST", "/api/policies", lead, 200)
	sibling := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "192.0.2.0/24", 260), "Plain sibling", nil, nil)
	f.api.call("POST", "/api/policies", sibling, 200)
	raw = f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "203.0.113.0/24", 120), "Second exception policy", exception, nil), 200)
	warnings, ok := decodePolicyWarnings(t, raw)
	if !ok || len(warnings) != 1 {
		t.Fatalf("a stacked other scope that leaves the rule unexcluded should warn once: %s", raw)
	}
	if !strings.Contains(warnings[0], `"Plain lead"`) || !strings.Contains(warnings[0], "192.0.2.0/24") || !strings.Contains(warnings[0], "rule 942100") {
		t.Fatalf("warning does not name the scope's lead, clients and rule: %v", warnings)
	}
	if strings.Contains(warnings[0], "Plain sibling") || strings.Contains(warnings[0], "Union excluder") {
		t.Fatalf("warning names a non-lead member or the excluded scope: %v", warnings)
	}
}

func TestSiteStackedWarningsComposeOtherScope(t *testing.T) {
	t.Parallel()
	now := time.Now()
	added := []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", Parameters: []string{"q"}}}
	member := func(id int64, name string, managed managedSignatureOptions) scopeMember {
		managed.SetID = "stacked-set"
		managed.Mode = "observe"
		return scopeMember{ID: id, Name: name, managed: managed}
	}
	scopes := []policyScope{
		{CIDRs: []string{"203.0.113.0/24"}, Members: []scopeMember{
			member(4, "Exception policy", managedSignatureOptions{ScopedExclusions: added}),
		}},
		{CIDRs: []string{"198.51.100.0/24"}, Members: []scopeMember{
			member(2, "Union plain", managedSignatureOptions{}),
			member(3, "Union excluder", managedSignatureOptions{Exclusions: []int{942100}}),
		}},
		{CIDRs: []string{"192.0.2.0/24"}, Members: []scopeMember{
			member(5, "Plain lead", managedSignatureOptions{}),
			member(6, "Plain sibling", managedSignatureOptions{}),
		}},
	}
	check := siteScopeCheck{policyID: 4, siteID: 1, siteName: "Probe app", added: added, now: now}
	got := siteStackedWarnings(scopes, check)
	if len(got) != 1 {
		t.Fatalf("one warning expected for the stacked scope that leaves the rule unexcluded, got %+v", got)
	}
	if got[0].policyID != 5 || got[0].policyName != "Plain lead" {
		t.Fatalf("warning should name the scope's lead policy, got %+v", got[0])
	}
	if len(got[0].ruleIDs) != 1 || got[0].ruleIDs[0] != 942100 {
		t.Fatalf("warning should carry rule 942100: %+v", got[0])
	}
	if got[0].clientScope != "clients in 192.0.2.0/24" {
		t.Fatalf("warning should name the scope's clients: %q", got[0].clientScope)
	}
}

func TestStackedExceptionWarningShadowedScope(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Shadowed scope")
	defaultPolicy := stackedWarningPolicyInput(f.setID, defaultStackedAssignment(site), "Default excluder", nil, []int{942100})
	f.api.call("POST", "/api/policies", defaultPolicy, 200)
	shadowed := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "10.1.0.0/16", 200), "Shadowed policy", nil, nil)
	f.api.call("POST", "/api/policies", shadowed, 200)
	exception := []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", Parameters: []string{"q"}}}
	saved := stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "10.0.0.0/8", 100), "Exception policy", exception, nil)
	raw := f.api.call("POST", "/api/policies", saved, 200)
	if warnings, ok := decodePolicyWarnings(t, raw); ok {
		t.Fatalf("a scope shadowed by a higher-precedence scope must not warn: %v", warnings)
	}
}

func TestStackedExceptionWarningDifferentApplication(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	first := f.site(t, "First application")
	second := f.site(t, "Second application")
	f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, defaultStackedAssignment(first), "First policy", nil, nil), 200)
	exception := []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search"}}
	raw := f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, defaultStackedAssignment(second), "Second policy", exception, nil), 200)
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
	clientScoped := managedSignatureOptions{
		Mode: "block",
		ScopedExclusions: []signatureException{
			{RuleIDs: []int{942100}, PathPrefix: "/app", ClientCIDRs: []string{"10.0.0.0/8", "192.0.2.0/24"}},
		},
	}
	insideClients := signatureException{RuleIDs: []int{942100}, PathPrefix: "/app/docs", ClientCIDRs: []string{"10.1.0.0/16"}}
	if !otherPolicyExemptsRule(clientScoped, 942100, insideClients, now) {
		t.Fatal("a client CIDR contained in another policy's CIDR must count as covered")
	}
	spreadClients := signatureException{RuleIDs: []int{942100}, PathPrefix: "/app/docs", ClientCIDRs: []string{"10.1.0.0/16", "192.0.2.5/32"}}
	if !otherPolicyExemptsRule(clientScoped, 942100, spreadClients, now) {
		t.Fatal("each saved client CIDR contained in some other CIDR must count as covered")
	}
	outsideClients := signatureException{RuleIDs: []int{942100}, PathPrefix: "/app/docs", ClientCIDRs: []string{"10.1.0.0/16", "198.51.100.0/24"}}
	if otherPolicyExemptsRule(clientScoped, 942100, outsideClients, now) {
		t.Fatal("a client CIDR outside the other policy's CIDRs must not count as covered")
	}
	allClients := signatureException{RuleIDs: []int{942100}, PathPrefix: "/app/docs"}
	if otherPolicyExemptsRule(clientScoped, 942100, allClients, now) {
		t.Fatal("a saved exception with no client CIDRs applies to all clients and is not covered")
	}
	allParams := managedSignatureOptions{
		Mode: "block",
		ScopedExclusions: []signatureException{
			{RuleIDs: []int{942100}, PathPrefix: "/app"},
		},
	}
	if !otherPolicyExemptsRule(allParams, 942100, insideClients, now) {
		t.Fatal("an other policy with no parameter or client scope covers the saved exception")
	}
	if otherPolicyExemptsRule(options, 942100, insideClients, now) {
		t.Fatal("a parameter-restricted policy does not cover an exception with no parameters")
	}
	ipv6Scoped := managedSignatureOptions{
		Mode: "block",
		ScopedExclusions: []signatureException{
			{RuleIDs: []int{942100}, PathPrefix: "/app", ClientCIDRs: []string{"2001:db8::/32"}},
		},
	}
	ipv6Saved := signatureException{RuleIDs: []int{942100}, PathPrefix: "/app/docs", ClientCIDRs: []string{"2001:db8:abcd::/48"}}
	if !otherPolicyExemptsRule(ipv6Scoped, 942100, ipv6Saved, now) {
		t.Fatal("an IPv6 client CIDR contained in another policy's prefix must count as covered")
	}
}

func TestAddedScopedExclusionsRenewedExpiryCountsAsAdded(t *testing.T) {
	t.Parallel()
	expired := time.Now().Add(-time.Hour)
	later := time.Now().Add(time.Hour)
	entry := signatureException{RuleIDs: []int{942100}, PathPrefix: "/search", ExpiresAt: &expired}
	prior := policySavePrior{hasPrior: true}
	prior.spec.ManagedSignatures.ScopedExclusions = []signatureException{entry}
	renewed := entry
	renewed.ExpiresAt = &later
	if got := addedScopedExclusions([]signatureException{renewed}, prior); len(got) != 1 {
		t.Fatalf("renewing an expired exception must count as added, got %d entries", len(got))
	}
	if got := addedScopedExclusions([]signatureException{entry}, prior); len(got) != 0 {
		t.Fatalf("an unchanged expired entry must not count as added, got %d entries", len(got))
	}
}

func stackedWarningList(count int) []stackedExceptionWarning {
	warnings := make([]stackedExceptionWarning, 0, count)
	for n := 0; n < count; n++ {
		warnings = append(warnings, stackedExceptionWarning{
			siteID: 1, siteName: "App", policyID: int64(n + 1), policyName: fmt.Sprintf("Policy %d", n+1),
			ruleIDs: []int{942100}, clientScope: "all clients",
		})
	}
	return warnings
}

func TestStackedExceptionWarningsTruncation(t *testing.T) {
	t.Parallel()
	atBound := formatStackedExceptionWarnings(stackedWarningList(20))
	if len(atBound) != 20 {
		t.Fatalf("20 warnings should format as 20 sentences, got %d", len(atBound))
	}
	if strings.Contains(strings.Join(atBound, " "), "more policy and application pairs") {
		t.Fatalf("no summary is expected at the bound: %v", atBound)
	}
	over := formatStackedExceptionWarnings(stackedWarningList(22))
	if len(over) != 21 {
		t.Fatalf("22 warnings should format as 20 sentences and one summary, got %d", len(over))
	}
	if !strings.Contains(over[20], "2 more policy and application pairs") {
		t.Fatalf("summary does not count the truncated pairs: %q", over[20])
	}
	if !strings.Contains(over[0], `Policy "Policy 1" also covers application "App" for all clients`) {
		t.Fatalf("warning sentence lost its shape: %q", over[0])
	}
}

func TestScopeReachability(t *testing.T) {
	t.Parallel()
	scopes := []policyScope{
		{CIDRs: []string{"10.0.0.0/8"}},
		{CIDRs: []string{"10.1.0.0/16"}},
		{CIDRs: []string{"192.0.2.0/24"}},
		{CIDRs: []string{}},
	}
	want := []bool{true, false, true, true}
	got := scopeReachability(scopes)
	for n := range want {
		if got[n] != want[n] {
			t.Fatalf("scope %d reachable=%v, want %v", n, got[n], want[n])
		}
	}
	defaultFirst := []policyScope{
		{CIDRs: []string{}},
		{CIDRs: []string{"10.0.0.0/8"}},
	}
	if got := scopeReachability(defaultFirst); got[0] != true || got[1] != false {
		t.Fatalf("a default scope shadows every later scope: %v", got)
	}
}
