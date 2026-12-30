package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// categoryHarness groups one compiled category test runtime.
type categoryHarness struct {
	app     *App
	runtime *managedSignatureRuntime
	options managedSignatureOptions
}

// categoryRuntime compiles the bundled set with the given scoped exclusions.
func categoryRuntime(t *testing.T, exclusions []signatureException) categoryHarness {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, ScopedExclusions: exclusions, GraphQLConfirmation: "off"}
	runtime, compiled, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		t.Cleanup(func() { closer.Close() })
	}
	return categoryHarness{app: &App{managedSlots: make(chan struct{}, 64)}, runtime: runtime, options: compiled}
}

func (h categoryHarness) inspect(t *testing.T, path, query string) (managedSignatureResult, bool) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), "GET", "http://regression.test"+path+"?q="+query, nil)
	r.Header.Set("User-Agent", "Category test client")
	return inspectManagedResult(t, h, r)
}

func inspectManagedResult(t *testing.T, h categoryHarness, r *http.Request) (managedSignatureResult, bool) {
	t.Helper()
	result, blocked, _ := h.app.inspectManaged(h.runtime, h.options, r, netip.MustParseAddr("198.51.100.1"), true)
	return result, blocked
}

func hasRule(result managedSignatureResult, want int) bool {
	for _, id := range result.RuleIDs {
		if id == want {
			return true
		}
	}
	return false
}

// TestScopedExceptionRuleCategoryCoversCategory pins that naming a rule
// category exempts its rules on the scoped path and parameter while another
// category still blocks.
func TestScopedExceptionRuleCategoryCoversCategory(t *testing.T) {
	t.Parallel()
	body := "1%27+OR+%271%27%3D%271"
	base := categoryRuntime(t, nil)
	baseResult, blocked := base.inspect(t, "/search", body)
	if !blocked || !hasRule(baseResult, 942100) {
		t.Fatalf("baseline SQLi sample should block with 942100: blocked=%v ids=%v", blocked, baseResult.RuleIDs)
	}
	exclusion := signatureException{RuleCategories: []string{"application attack sqli"}, PathPrefix: "/search", Parameters: []string{"q"}}
	h := categoryRuntime(t, []signatureException{exclusion})
	if len(h.options.ScopedExclusions) != 1 || !containsInt(h.options.ScopedExclusions[0].RuleIDs, 942100) || len(h.options.ScopedExclusions[0].RuleIDs) < 2 {
		t.Fatalf("category did not resolve to the SQLi rule family: %+v", h.options.ScopedExclusions)
	}
	if _, blocked := h.inspect(t, "/search", body); blocked {
		t.Fatalf("category exception still blocked the SQLi sample")
	}
	// A different parameter and path keep their inspection.
	if _, blocked := h.inspect(t, "/other", body); !blocked {
		t.Fatalf("category exception leaked to another path")
	}
	xss := "%3Cscript%3Ealert%281%29%3C%2Fscript%3E"
	if _, blocked := h.inspect(t, "/search", xss); !blocked {
		t.Fatalf("SQLi category exception should not exempt XSS rules")
	}
}

// TestScopedExceptionRuleCategoryRefusalNamesSet pins the structured refusal
// for an unknown category and the detection-pack switch hint.
func TestScopedExceptionRuleCategoryRefusalNamesSet(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20,
		ScopedExclusions: []signatureException{{RuleCategories: []string{"not a rule category"}, PathPrefix: "/search"}}}
	_, _, e = compileManagedSignatures(set, options)
	var re *refusalError
	if !errors.As(e, &re) {
		t.Fatalf("unknown category was not refused: %v", e)
	}
	body := re.payload()
	if body.Code != codeNotInSet || body.Field != "spec.managed_signatures.scoped_exclusions[0].rule_categories[0]" || fmt.Sprint(body.Received) != "not a rule category" {
		t.Fatalf("refusal body = %+v", body)
	}
	if !strings.Contains(body.Error, "scoped exception rule category is not in this set") || len(body.Allowed) == 0 {
		t.Fatalf("refusal does not name the set or allowed categories: %+v", body)
	}
	packOnly := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20,
		ScopedExclusions: []signatureException{{RuleCategories: []string{"aegis detection pack"}, PathPrefix: "/mail"}}}
	_, _, e = compileManagedSignatures(set, packOnly)
	if !errors.As(e, &re) {
		t.Fatalf("pack category without the pack was not refused: %v", e)
	}
	if !strings.Contains(re.payload().Hint, "detection_pack") {
		t.Fatalf("pack-off hint = %q", re.payload().Hint)
	}
	responseWithParam := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20,
		ScopedExclusions: []signatureException{{RuleCategories: []string{"DATA LEAKAGES SQL"}, PathPrefix: "/debug", Parameters: []string{"q"}}}}
	_, _, e = compileManagedSignatures(set, responseWithParam)
	if !errors.As(e, &re) || re.payload().Code != codeInvalidValue || re.payload().Field != "spec.managed_signatures.scoped_exclusions[0].rule_categories[0]" {
		t.Fatalf("response category with parameters was not refused: %v", e)
	}
	blockingOnly := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20,
		ScopedExclusions: []signatureException{{RuleCategories: []string{"BLOCKING EVALUATION"}, PathPrefix: "/search"}}}
	_, _, e = compileManagedSignatures(set, blockingOnly)
	if !errors.As(e, &re) || re.payload().Code != codeNotInSet {
		t.Fatalf("blocking-evaluation category (no exception-eligible rules) was not refused: %v", e)
	}
}

// TestScopedExceptionRuleCategorySaveAndEditRoundTrip pins the API save,
// stored shape and named removal by category scope.
func TestScopedExceptionRuleCategorySaveAndEditRoundTrip(t *testing.T) {
	t.Parallel()
	api := exceptionsAPITest(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	body := map[string]any{
		"spec": map[string]any{
			"name": "Category exception policy", "mode": "observe",
			"requests_per_second": 100, "burst": 200, "site_requests_per_second": 100, "site_burst": 200,
			"groups": []any{},
			"managed_signatures": map[string]any{
				"set_id": set.ID, "mode": "observe", "paranoia_level": 1, "inbound_threshold": 5, "body_limit_bytes": 1 << 20,
				"scoped_exclusions": []any{map[string]any{
					"rule_categories": []string{"APPLICATION ATTACK SQLI"}, "path_prefix": "/search", "parameters": []string{"q"},
				}},
			},
		},
		"applications": []any{},
	}
	raw := api.call("POST", "/api/policies", body, 200)
	var created struct {
		ID       int64 `json:"id"`
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(raw, &created); e != nil {
		t.Fatal(e)
	}
	var stored []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	found := false
	for _, p := range stored {
		if p.ID != created.ID {
			continue
		}
		found = true
		ex := p.Spec.ManagedSignatures.ScopedExclusions
		if len(ex) != 1 || len(ex[0].RuleCategories) != 1 || ex[0].RuleCategories[0] != "APPLICATION ATTACK SQLI" || len(ex[0].RuleIDs) != 0 {
			t.Fatalf("stored category exception changed: %+v", ex)
		}
	}
	if !found {
		t.Fatal("saved policy not listed")
	}
	remove := map[string]any{"revision": created.Revision, "edit": map[string]any{"kind": "remove_scoped_exclusion", "scoped_exclusion": map[string]any{
		"rule_categories": []string{"application-attack-sqli"}, "path_prefix": "/search", "parameters": []string{"q"},
	}}}
	if raw := api.call("POST", fmt.Sprintf("/api/policies/%d/edits", created.ID), remove, 200); !strings.Contains(string(raw), `"managed_signatures"`) {
		t.Fatalf("remove edit answer = %s", raw)
	}
	var updated []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &updated); e != nil {
		t.Fatal(e)
	}
	for _, p := range updated {
		if p.ID == created.ID && len(p.Spec.ManagedSignatures.ScopedExclusions) != 0 {
			t.Fatalf("category exception not removed: %+v", p.Spec.ManagedSignatures.ScopedExclusions)
		}
	}
}

// TestScopedExceptionRuleCategoryWarnsOnStackedPolicy pins that the stacked
// exception warning resolves a category exception to the rules the other
// client scope leaves unexcluded.
func TestScopedExceptionRuleCategoryWarnsOnStackedPolicy(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Category warning")
	f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, defaultStackedAssignment(site), "Default policy", nil, nil), 200)
	f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "198.51.100.0/24", 200), "Other policy", nil, nil), 200)
	exception := []signatureException{{RuleCategories: []string{"APPLICATION ATTACK SQLI"}, PathPrefix: "/search", Parameters: []string{"q"}}}
	raw := f.api.call("POST", "/api/policies", stackedWarningPolicyInput(f.setID, scopedStackedAssignment(site, "203.0.113.0/24", 100), "Category policy", exception, nil), 200)
	warnings, ok := decodePolicyWarnings(t, raw)
	if !ok || len(warnings) == 0 {
		t.Fatalf("category exception save should warn about the other scope: %s", raw)
	}
	if !strings.Contains(strings.Join(warnings, " "), "942100") {
		t.Fatalf("warning does not name a resolved category rule: %v", warnings)
	}
}

// TestScopedExceptionRuleCategoryTightenOnlyNeedsExpiry pins that a tighten-only
// key adding a category-scoped exception follows the same expiry rules.
func TestScopedExceptionRuleCategoryTightenOnlyNeedsExpiry(t *testing.T) {
	t.Parallel()
	entry := signatureException{RuleCategories: []string{"APPLICATION ATTACK SQLI"}, PathPrefix: "/search", Parameters: []string{"q"}}
	if e := tightenExclusionDelta(agentCaps{}, nil, []signatureException{entry}); e == nil || !strings.Contains(e.Error(), "must give every added scoped exclusion an expiry") {
		t.Fatalf("standing category exception was not refused: %v", e)
	}
	expiry := time.Now().Add(30 * time.Minute)
	entry.ExpiresAt = &expiry
	if e := tightenExclusionDelta(agentCaps{MaxExclusionSeconds: 3600}, nil, []signatureException{entry}); e != nil {
		t.Fatalf("bounded category exception refused: %v", e)
	}
	// A stored category exception may be kept unchanged, but extending its
	// expiry is refused as an extension.
	stored := signatureException{RuleCategories: []string{"application attack sqli"}, PathPrefix: "/search", Parameters: []string{"q"}, ExpiresAt: &expiry}
	later := time.Now().Add(time.Hour)
	extended := stored
	extended.ExpiresAt = &later
	if e := tightenExclusionDelta(agentCaps{}, []signatureException{stored}, []signatureException{extended}); e == nil || !strings.Contains(e.Error(), "cannot extend") {
		t.Fatalf("extended category exception was not refused: %v", e)
	}
	if e := tightenExclusionDelta(agentCaps{}, []signatureException{stored}, []signatureException{stored}); e != nil {
		t.Fatalf("carried category exception refused: %v", e)
	}
}
