package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRuleCompilePoolSharesOneBodyPerDistinctRule(t *testing.T) {
	pool := newRuleCompilePool()
	base := probeRule("path", "", "equals", "/shared")
	first, e := pool.intern(base, "block")
	if e != nil {
		t.Fatal(e)
	}
	// A different application and action reuse the same compiled body: the
	// application, policy, action and group live on the entry.
	other := base
	other.Scope.SiteID = 9
	second, e := pool.intern(other, "observe")
	if e != nil {
		t.Fatal(e)
	}
	if first != second {
		t.Fatal("the same rule snapshot compiled twice for two assignments")
	}
	if got := pool.compiledRuleCount(); got != 1 {
		t.Fatalf("compiled %d bodies, want 1", got)
	}
	if first.Spec.Scope.SiteID != 0 || first.Spec.Action != "" {
		t.Fatalf("shared body kept an assignment field: %+v", first.Spec)
	}
	variant := base
	variant.Name = "Different rule"
	third, e := pool.intern(variant, "block")
	if e != nil {
		t.Fatal(e)
	}
	if third == first || pool.compiledRuleCount() != 2 {
		t.Fatal("a different rule snapshot did not compile separately")
	}
	if _, e := pool.intern(base, "execute"); e == nil {
		t.Fatal("pool accepted an invalid action")
	}
}

func TestAssignedRuleCapacityCountsDistinctRules(t *testing.T) {
	capacity := newAssignedRuleCapacity(10000)
	shared := probeRule("path", "", "equals", "/shared")
	for n := 0; n < 50; n++ {
		moved := shared
		moved.Scope.SiteID = int64(n + 1)
		if e := capacity.add(moved); e != nil {
			t.Fatalf("shared snapshot assignment %d refused: %v", n, e)
		}
	}
	if got := capacity.count(); got != 1 {
		t.Fatalf("50 assignments of one snapshot counted as %d distinct rules, want 1", got)
	}
	for n := 1; n < 10000; n++ {
		spec := probeRule("path", "", "equals", fmt.Sprintf("/distinct/%d", n))
		spec.Name = fmt.Sprintf("Distinct rule %d", n)
		if e := capacity.add(spec); e != nil {
			t.Fatalf("distinct rule %d refused at %d: %v", n, capacity.count(), e)
		}
	}
	if got := capacity.count(); got != 10000 {
		t.Fatalf("distinct count = %d, want 10000", got)
	}
	if e := capacity.add(shared); e != nil {
		t.Fatalf("already-counted snapshot refused at the limit: %v", e)
	}
	extra := probeRule("path", "", "equals", "/over")
	extra.Name = "Over the limit"
	if e := capacity.add(extra); !errors.Is(e, errAssignedRuleCapacity) {
		t.Fatalf("10001st distinct rule error = %v, want capacity refusal", e)
	}
	if got := capacity.count(); got != 10000 {
		t.Fatalf("distinct count after refusal = %d, want 10000", got)
	}
}

func TestRuleCompilePoolRejectsInvalidSnapshot(t *testing.T) {
	pool := newRuleCompilePool()
	bad := probeRule("path", "", "exec", "/bad")
	if _, e := pool.intern(bad, "block"); e == nil {
		t.Fatal("pool compiled an invalid rule snapshot")
	}
	if pool.compiledRuleCount() != 0 {
		t.Fatal("a refused snapshot was cached")
	}
}

// TestPolicySaveCapacityCountsDistinctRules fills the workspace to the
// distinct-rule ceiling and proves one more distinct assigned rule is refused
// and rolled back, while the 409 names the distinct-rule limit.
func TestPolicySaveCapacityCountsDistinctRules(t *testing.T) {
	t.Parallel()
	api, _, site, a := capacityFixture(t)
	ctx := context.Background()
	seedDistinctAssignedRules(t, a, "save-cap", maxDistinctAssignedRules)
	policiesBefore, sitesBefore := countRows(t, a, "policies"), countRows(t, a, "sites")
	spec := probeRule("path", "", "equals", "/over-capacity")
	spec.Name = "Over capacity rule"
	spec.Scope.SiteID = site
	raw, e := json.Marshal(spec)
	if e != nil {
		t.Fatal(e)
	}
	var ruleID int64
	if e := a.db.QueryRow(ctx, "INSERT INTO rules(site_id,spec,enabled) VALUES($1,$2,true) RETURNING id", site, raw).Scan(&ruleID); e != nil {
		t.Fatal(e)
	}
	input := policyInput{Spec: policySpecInput{Name: "Over capacity policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Over", RuleIDs: []int64{ruleID}}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	refusal := string(api.call("POST", "/api/policies", input, 409))
	if !strings.Contains(refusal, "policy capacity exceeded") || !strings.Contains(refusal, "10000 distinct assigned rules") {
		t.Fatalf("capacity refusal = %s", refusal)
	}
	if got := countRows(t, a, "policies"); got != policiesBefore {
		t.Fatalf("refused save left a policy: %d -> %d", policiesBefore, got)
	}
	if got := countRows(t, a, "sites"); got != sitesBefore {
		t.Fatalf("refused save changed sites: %d -> %d", sitesBefore, got)
	}
}

// compiledRuleCount reports how many distinct rules the pool compiled.
func (p *ruleCompilePool) compiledRuleCount() int { return len(p.bodies) }

// count reports the distinct rule snapshots counted so far.
func (c *assignedRuleCapacity) count() int { return len(c.seen) }
