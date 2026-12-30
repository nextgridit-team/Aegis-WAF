package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestProtectionCheckIntegration drives the built-in protection check through
// the management API against a real stored configuration: a blocking policy
// catches every attack sample with no false alarms, an observing policy misses
// them, and an application without a policy warns and misses them all.
func TestProtectionCheckIntegration(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	blocking := f.site(t, "Check blocking")
	f.policy(t, "Check block policy", "block", "block", policyTestAssignment{site: blocking})
	observing := f.site(t, "Check observing")
	f.policy(t, "Check observe policy", "observe", "observe", policyTestAssignment{site: observing})
	bare := f.site(t, "Check without policy")
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	check := func(site int64) protectionCheckResult {
		t.Helper()
		var out protectionCheckResult
		if e := json.Unmarshal(f.api.call("POST", "/api/protection-check", map[string]any{"site_id": site}, 200), &out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	caught := check(blocking)
	if caught.SiteID != blocking || caught.Application == "" || caught.Host == "" {
		t.Fatalf("check identity = %+v", caught)
	}
	if caught.Samples.Attacks == 0 || caught.Samples.Ordinary == 0 {
		t.Fatalf("sample counts = %+v", caught.Samples)
	}
	if caught.Samples.Caught != caught.Samples.Attacks || caught.Samples.Missed != 0 || len(caught.Missed) != 0 {
		t.Fatalf("blocking policy did not catch every attack sample: %+v missed %+v", caught.Samples, caught.Missed)
	}
	if caught.Samples.FalseAlarms != 0 || len(caught.FalseAlarms) != 0 {
		t.Fatalf("blocking policy raised false alarms: %+v", caught.FalseAlarms)
	}
	for _, finding := range caught.Caught {
		if finding.Decision != "block" || finding.Layer == "" || len(finding.RuleIDs) == 0 || finding.Path == "" {
			t.Fatalf("caught finding is incomplete: %+v", finding)
		}
	}
	observed := check(observing)
	if observed.Samples.Caught != 0 || observed.Samples.Missed != observed.Samples.Attacks {
		t.Fatalf("observing policy did not miss the attack samples: %+v", observed.Samples)
	}
	if observed.Samples.FalseAlarms != 0 {
		t.Fatalf("observing policy raised false alarms: %+v", observed.FalseAlarms)
	}
	none := check(bare)
	if none.Samples.Caught != 0 || none.Samples.Missed != none.Samples.Attacks {
		t.Fatalf("application without a policy did not miss the attack samples: %+v", none.Samples)
	}
	found := false
	for _, warning := range none.Warnings {
		if strings.Contains(warning, "No policy is assigned") {
			found = true
		}
	}
	if !found {
		t.Fatalf("application without a policy has no warning: %v", none.Warnings)
	}
	missing := decodeRefusalBody(t, string(f.api.call("POST", "/api/protection-check", map[string]any{}, 400)))
	if missing.Code != codeMissingField || missing.Field != "site_id" {
		t.Fatalf("missing site_id refusal = %+v", missing)
	}
	unknown := decodeRefusalBody(t, string(f.api.call("POST", "/api/protection-check", map[string]any{"site_id": 999999}, 404)))
	if unknown.Code != codeNotFound || unknown.Field != "site_id" {
		t.Fatalf("unknown application refusal = %+v", unknown)
	}
}

// TestProtectionCheckScopeIntegration pins the application boundary for scoped
// administrators and scoped agent keys: the check reads only the named
// application, so another application's check is refused.
func TestProtectionCheckScopeIntegration(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	var out protectionCheckResult
	if e := json.Unmarshal(f.limited.call("POST", "/api/protection-check", map[string]any{"site_id": f.siteA}, 200), &out); e != nil {
		t.Fatal(e)
	}
	if out.SiteID != f.siteA {
		t.Fatalf("scoped administrator check = %+v", out)
	}
	f.limited.call("POST", "/api/protection-check", map[string]any{"site_id": f.siteB}, 403)
	text, failed := f.key.call("check_protection", map[string]any{"input": map[string]any{"site_id": f.siteA}})
	if failed {
		t.Fatalf("scoped key check failed: %s", text)
	}
	text, failed = f.key.call("check_protection", map[string]any{"input": map[string]any{"site_id": f.siteB}})
	if !failed || !strings.Contains(text, "outside this key's application scope") {
		t.Fatalf("scoped key check of another application answered %v: %s", failed, text)
	}
}
