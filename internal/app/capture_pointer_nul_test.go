package app

import (
	"strings"
	"testing"
)

// Regression for #84: json_body capture pointers and policy rule-group names are
// operator-saved configuration that lands inside the traffic_evidence jsonb —
// the pointer becomes part of a Facts map key and the group name is copied into
// every matching RuleResult.Group. json.Marshal escapes NUL as \u0000 and
// PostgreSQL jsonb rejects that escape (SQLSTATE 22P05), so an accepted NUL is
// not a cosmetic input problem: it fails every evidence write for the matching
// traffic, rolling back the access rows in the same batch (#81), while the save
// that introduced it reports success. Values are stripped at capture time; this
// is the save-time half of the same class, so configuration must be rejected
// before it is stored.

func TestCaptureJSONPointerRejectsNUL(t *testing.T) {
	settings := defaultTrafficSettings()
	settings.Enabled = true
	settings.JSONBodyKeys = []string{"/items/0/na\x00me"}
	if e := validateTrafficSettings(settings); e == nil || !strings.Contains(e.Error(), "NUL") {
		t.Fatalf("NUL capture pointer accepted: %v", e)
	}
	// The same pointer without the NUL must stay valid: the rejection is about
	// the byte, not the pointer shape, and must not narrow the capture surface.
	settings.JSONBodyKeys = []string{"/items/0/name"}
	if e := validateTrafficSettings(settings); e != nil {
		t.Fatalf("valid capture pointer rejected: %v", e)
	}
}

func TestRuleConditionJSONPointerRejectsNUL(t *testing.T) {
	if _, e := compileRule(probeRule("json_body", "/file\x00", "equals", "x")); e == nil || !strings.Contains(e.Error(), "NUL") {
		t.Fatalf("NUL condition pointer accepted: %v", e)
	}
	// Header and query keys are charset-restricted already; assert the guard did
	// not make an ordinary named key invalid.
	if _, e := compileRule(probeRule("header", "X-Tenant", "equals", "acme")); e != nil {
		t.Fatalf("valid header condition rejected: %v", e)
	}
}

func TestPolicyGroupNameRejectsNUL(t *testing.T) {
	spec := func(name string) policySpec {
		return policySpec{Name: "Group names", Mode: "block", FloodEnabled: true,
			RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups: []policyGroup{{Name: name}}}
	}
	if e := validatePolicySpec(spec("default")); e != nil {
		t.Fatalf("valid group name rejected: %v", e)
	}
	if e := validatePolicySpec(spec("de\x00fault")); e == nil || !strings.Contains(e.Error(), "NUL") {
		t.Fatalf("NUL group name accepted: %v", e)
	}
}
