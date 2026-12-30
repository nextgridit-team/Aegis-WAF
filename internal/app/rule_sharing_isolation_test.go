package app

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// sharingRuleSite creates an application with no policy assignment on the
// protection fixture upstream.
func sharingRuleSite(t *testing.T, f protectionTestFixture, name string) int64 {
	t.Helper()
	return f.site(t, name)
}

type sharingRulePolicySpec struct {
	name   string
	ruleID int64
	site   int64
	mode   string
}

// sharingRulePolicy creates a policy selecting one library rule and assigns it
// to one application.
func sharingRulePolicy(t *testing.T, f protectionTestFixture, spec sharingRulePolicySpec) int64 {
	t.Helper()
	input := policyInput{Spec: policySpecInput{Name: spec.name, Mode: spec.mode, RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Shared", RuleIDs: []int64{spec.ruleID}}}}, Applications: []policyAssignment{{SiteID: spec.site, SourceCIDRs: []string{}}}}
	return mustID(t, f.api.call("POST", "/api/policies", input, 200))
}

func insertSharingRule(t *testing.T, f protectionTestFixture, site int64, spec RuleSpec, expires time.Time) int64 {
	t.Helper()
	raw, e := json.Marshal(spec)
	if e != nil {
		t.Fatal(e)
	}
	var id int64
	if e := f.a.db.QueryRow(context.Background(), "INSERT INTO rules(site_id,spec,enabled,expires_at) VALUES($1,$2,true,$3) RETURNING id", site, raw, expires).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}

// TestRuleSharingIsolationForModeChange proves two applications assigning the
// same rule snapshot share one compiled body while a policy mode change in
// one application never changes the other's verdict, action or compiled body.
func TestRuleSharingIsolationForModeChange(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := sharingRuleSite(t, f, "Share A")
	siteB := sharingRuleSite(t, f, "Share B")
	spec := probeRule("path", "", "equals", "/secret")
	spec.Name = "Shared mode rule"
	spec.Scope.SiteID = siteA
	ruleID := insertSharingRule(t, f, siteA, spec, time.Now().Add(time.Hour))
	policyA := sharingRulePolicy(t, f, sharingRulePolicySpec{name: "Shared mode A", ruleID: ruleID, site: siteA, mode: "block"})
	sharingRulePolicy(t, f, sharingRulePolicySpec{name: "Shared mode B", ruleID: ruleID, site: siteB, mode: "block"})
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if got := distinctCompiledRuleBodies(f.a); got != 1 {
		t.Fatalf("shared snapshot compiled into %d bodies, want 1", got)
	}
	if code := protectionGatewayRequest(f.a, "share-a.test", "/secret", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application A did not block its shared rule: %d", code)
	}
	if code := protectionGatewayRequest(f.a, "share-b.test", "/secret", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application B did not block its shared rule: %d", code)
	}
	// Change application A's policy mode to observe.
	update := policyInput{Spec: policySpecInput{Name: "Shared mode A", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Shared", RuleIDs: []int64{ruleID}}}}, Applications: []policyAssignment{{SiteID: siteA, SourceCIDRs: []string{}}}, Revision: 1}
	f.api.call("PUT", "/api/policies/"+strconv.FormatInt(policyA, 10), update, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if got := distinctCompiledRuleBodies(f.a); got != 1 {
		t.Fatalf("action difference compiled the shared rule into %d bodies, want 1 shared body", got)
	}
	if code := protectionGatewayRequest(f.a, "share-a.test", "/secret", "203.0.113.5:4000"); code == 403 {
		t.Fatalf("application A still blocked after observing its policy: %d", code)
	}
	if code := protectionGatewayRequest(f.a, "share-b.test", "/secret", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application B changed with application A's mode change: %d", code)
	}
}

// TestRuleSharingIsolationForEdit edits the rule in one application's policy
// snapshot and proves the other application's frozen snapshot keeps matching
// its own rule.
func TestRuleSharingIsolationForEdit(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := sharingRuleSite(t, f, "Edit A")
	siteB := sharingRuleSite(t, f, "Edit B")
	spec := probeRule("path", "", "equals", "/secret")
	spec.Name = "Shared edit rule"
	spec.Scope.SiteID = siteA
	ruleID := insertSharingRule(t, f, siteA, spec, time.Now().Add(time.Hour))
	policyA := sharingRulePolicy(t, f, sharingRulePolicySpec{name: "Shared edit A", ruleID: ruleID, site: siteA, mode: "block"})
	sharingRulePolicy(t, f, sharingRulePolicySpec{name: "Shared edit B", ruleID: ruleID, site: siteB, mode: "block"})
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if got := distinctCompiledRuleBodies(f.a); got != 1 {
		t.Fatalf("shared snapshot compiled into %d bodies, want 1", got)
	}
	if code := protectionGatewayRequest(f.a, "edit-b.test", "/secret", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application B did not block its shared rule before the edit: %d", code)
	}
	edited := probeRule("path", "", "equals", "/changed")
	edited.Name = "Shared edit rule"
	edited.Scope.SiteID = siteA
	update := policyInput{Spec: policySpecInput{Name: "Shared edit A", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Shared", RuleIDs: []int64{ruleID}}}}, Applications: []policyAssignment{{SiteID: siteA, SourceCIDRs: []string{}}}, Revision: 1, RefreshRules: true, RuleUpdates: []policyRuleUpdate{{RuleID: ruleID, Spec: edited}}}
	f.api.call("PUT", "/api/policies/"+strconv.FormatInt(policyA, 10), update, 200)
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if got := distinctCompiledRuleBodies(f.a); got != 2 {
		t.Fatalf("edited snapshot and frozen snapshot compiled into %d bodies, want 2", got)
	}
	if code := protectionGatewayRequest(f.a, "edit-a.test", "/changed", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application A did not enforce its edited rule: %d", code)
	}
	if code := protectionGatewayRequest(f.a, "edit-a.test", "/secret", "203.0.113.5:4000"); code == 403 {
		t.Fatalf("application A still enforced the old rule: %d", code)
	}
	if code := protectionGatewayRequest(f.a, "edit-b.test", "/secret", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application B's frozen rule changed with application A's edit: %d", code)
	}
	if code := protectionGatewayRequest(f.a, "edit-b.test", "/changed", "203.0.113.5:4000"); code == 403 {
		t.Fatalf("application B adopted application A's edited rule: %d", code)
	}
}

// TestRuleSharingIsolationForExpiry gives two applications identical library
// rules with different expiry times: they share the compiled body while each
// entry keeps its own expiry.
func TestRuleSharingIsolationForExpiry(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := sharingRuleSite(t, f, "Expiry A")
	siteB := sharingRuleSite(t, f, "Expiry B")
	now := time.Now()
	specA := probeRule("path", "", "equals", "/expires")
	specA.Name = "Shared expiry rule"
	specA.Scope.SiteID = siteA
	insertSharingRule(t, f, siteA, specA, now.Add(2*time.Hour))
	specB := specA
	specB.Scope.SiteID = siteB
	insertSharingRule(t, f, siteB, specB, now.Add(100*time.Hour))
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if got := distinctCompiledRuleBodies(f.a); got != 1 {
		t.Fatalf("identical library rules compiled into %d bodies, want 1 shared body", got)
	}
	if code := protectionGatewayRequest(f.a, "expiry-a.test", "/expires", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application A did not block before its expiry: %d", code)
	}
	if code := protectionGatewayRequest(f.a, "expiry-b.test", "/expires", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application B did not block before its expiry: %d", code)
	}
	f.a.ruleClock = func() time.Time { return now.Add(3 * time.Hour) }
	t.Cleanup(func() { f.a.ruleClock = nil })
	if code := protectionGatewayRequest(f.a, "expiry-a.test", "/expires", "203.0.113.5:4000"); code == 403 {
		t.Fatalf("expired rule in application A still blocked: %d", code)
	}
	if code := protectionGatewayRequest(f.a, "expiry-b.test", "/expires", "203.0.113.5:4000"); code != 403 {
		t.Fatalf("application A's expiry changed application B's live rule: %d", code)
	}
}
