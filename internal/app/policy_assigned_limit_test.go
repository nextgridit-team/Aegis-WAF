package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// An older build enforces a lower assigned-rule ceiling through the same
// "stored policy rule capacity exceeded" snapshot-load check. A load refusal
// must leave the active snapshot serving traffic and only stop new
// configuration from being applied, which is what a downgrade to such a build
// leaves running.
func TestStoredRuleCapacityRefusalRetainsActiveSnapshot(t *testing.T) {
	t.Parallel()
	api, _, site, a := capacityFixture(t)
	ctx := context.Background()
	ruleIDs := make([]int64, 0, 100)
	for n := 0; n < 100; n++ {
		rule := probeRule("path", "", "equals", fmt.Sprintf("/capacity-refusal-%d", n))
		rule.Name = fmt.Sprintf("Capacity refusal %d", n)
		rule.Scope.SiteID = site
		raw, e := json.Marshal(rule)
		if e != nil {
			t.Fatal(e)
		}
		var id int64
		if e := a.db.QueryRow(ctx, "INSERT INTO rules(site_id,spec) VALUES($1,$2) RETURNING id", site, raw).Scan(&id); e != nil {
			t.Fatal(e)
		}
		ruleIDs = append(ruleIDs, id)
	}
	input := policyInput{Spec: policySpecInput{Name: "Load refusal policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Full group", RuleIDs: ruleIDs}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	api.call("POST", "/api/policies", input, 200)
	// Fill the rest of the distinct-rule budget without exceeding it.
	seedDistinctAssignedRules(t, a, "capacity-fill", maxDistinctAssignedRules-100)
	if e := a.refresh(ctx); e != nil {
		t.Fatal("accepted configuration cannot load:", e)
	}
	served := func() int {
		w := httptest.NewRecorder()
		a.Public(w, httptest.NewRequestWithContext(ctx, "GET", "http://capacity.test/", nil))
		return w.Code
	}
	if code := served(); code != 202 {
		t.Fatalf("active configuration did not serve upstream: got %d", code)
	}
	// Store one more distinct assigned rule directly so the stored
	// configuration exceeds the load ceiling; a save would refuse it first.
	seedDistinctAssignedRules(t, a, "capacity-overflow", 1)
	prior := a.active.Load()
	if prior == nil {
		t.Fatal("missing active snapshot before load refusal")
	}
	e := a.refresh(ctx)
	if e == nil || !strings.Contains(e.Error(), "stored policy rule capacity exceeded") {
		t.Fatalf("over-limit load error = %v, want stored policy rule capacity exceeded", e)
	}
	if a.active.Load() != prior {
		t.Fatal("failed load replaced the active snapshot")
	}
	if code := served(); code != 202 {
		t.Fatalf("running traffic after load refusal: got %d, want 202", code)
	}
}
