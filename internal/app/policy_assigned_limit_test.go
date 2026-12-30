package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// An older build enforces a lower assigned-rule-instance ceiling through the
// same "stored policy rule capacity exceeded" snapshot-load check. A load
// refusal must leave the active snapshot serving traffic and only stop new
// configuration from being applied, which is what a downgrade to such a build
// leaves running.
func TestStoredRuleCapacityRefusalRetainsActiveSnapshot(t *testing.T) {
	t.Parallel()
	api, _, site, a := capacityFixture(t)
	ctx := context.Background()
	rule := probeRule("path", "", "equals", "/capacity-refusal")
	rule.Scope.SiteID = site
	ruleIDs := make([]int64, 0, 100)
	for n := 0; n < 100; n++ {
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
	policy := mustID(t, api.call("POST", "/api/policies", input, 200))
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
	// Add assignments directly so the stored configuration exceeds the load
	// ceiling; a save would refuse it first.
	if _, e := a.db.Exec(ctx, "INSERT INTO sites(name,hostnames,upstream,enabled,redirect_https) SELECT 'Overflow '||n,ARRAY['overflow-'||n||'.test'],'http://127.0.0.1:1',true,false FROM generate_series(1,100) n"); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "INSERT INTO policy_assignments(site_id,policy_id,source_cidrs,priority) SELECT id,$1,'{}',10000 FROM sites WHERE name LIKE 'Overflow %'", policy); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "UPDATE config_version SET version=version+1"); e != nil {
		t.Fatal(e)
	}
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
