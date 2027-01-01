package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPolicyCommunityEnableSelection(t *testing.T) {
	t.Parallel()
	a, b, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	var ids []int64
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) < 2 {
		t.Fatal("bundled catalogue unavailable before network sync", ids)
	}
	var base []byte
	a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection')").Scan(&base)
	var baseline policySpec
	json.Unmarshal(base, &baseline)
	var recommendedCount int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM rule_catalog c JOIN rule_feeds f ON f.id=c.feed_id WHERE c.available AND coalesce(c.metadata->>'deprecated_by','')='' AND (jsonb_exists(f.selection->'recommended',c.entry_id) OR NOT coalesce(f.selection ? 'recommended',false))").Scan(&recommendedCount); e != nil {
		t.Fatal(e)
	}
	if baseline.Community == nil || !baseline.Community.Enabled || baseline.Community.Selection != "recommended" || len(baseline.Community.Rules) != recommendedCount {
		t.Fatal("baseline does not enable the recommended shipped mitigations", baseline.Community, recommendedCount)
	}
	var nodeID int64
	a.db.QueryRow(ctx, "SELECT id FROM rule_catalog WHERE entry_id='node-brotli-request-guard'").Scan(&nodeID)
	p := policyInput{Spec: policySpecInput{Name: "Community selection", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, Community: &policyCommunityInput{Enabled: true, RuleIDs: ids, Technologies: []string{"php", "nodejs"}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	id := mustID(t, api.call("POST", "/api/policies", p, 200))
	path := fmt.Sprintf("/api/policies/%d", id)
	p.Revision = 1
	check := func(node, php int) {
		t.Helper()
		for _, replica := range []*App{a, b} {
			if e := replica.refresh(ctx); e != nil {
				t.Fatal(e)
			}
			for _, test := range []struct {
				key, value string
				want       int
			}{{"Content-Encoding", "br", node}, {"Content-Type", "multipart/form-data; boundary=test", php}, {"Accept-Encoding", "br", 200}} {
				r := httptest.NewRequestWithContext(ctx, "GET", "http://bot.test/", nil)
				r.Header.Set("User-Agent", "browser")
				r.Header.Set(test.key, test.value)
				w := httptest.NewRecorder()
				replica.Public(w, r)
				if w.Code != test.want {
					t.Fatalf("%s: got %d want %d", test.key, w.Code, test.want)
				}
			}
		}
	}
	check(403, 403)
	// Community enforcement is explicit and still capped by policy mode.
	p.Spec.Community.Mode = "observe"
	api.call("PUT", path, p, 200)
	p.Revision++
	check(200, 200)
	p.Spec.Community.Mode = "" // Older API clients must not reset an explicit mode.
	api.call("PUT", path, p, 200)
	p.Revision++
	check(200, 200)
	p.Spec.Community.Mode = "block"
	p.Spec.Mode = "observe"
	api.call("PUT", path, p, 200)
	p.Revision++
	check(200, 200)
	p.Spec.Mode = "off"
	api.call("PUT", path, p, 200)
	p.Revision++
	check(200, 200)
	p.Spec.Mode = "block"
	api.call("PUT", path, p, 200)
	p.Revision++
	check(403, 403)
	p.Spec.Community.Mode = "invalid"
	api.call("PUT", path, p, 400)
	p.Spec.Community.Mode = "inherit"
	p.Spec.Community.Enabled = false
	api.call("PUT", path, p, 200)
	p.Revision++
	check(200, 200)
	if e := b.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	check(200, 200)
	p.Spec.Community.Enabled = true
	p.Spec.Community.RuleIDs = []int64{nodeID}
	api.call("PUT", path, p, 200)
	p.Revision++
	check(403, 200)
	p.Spec.Community.RuleIDs = []int64{}
	api.call("PUT", path, p, 400)
	p.Spec.Community.RuleIDs = []int64{nodeID, nodeID}
	api.call("PUT", path, p, 400)
	p.Spec.Community.RuleIDs = []int64{999999}
	api.call("PUT", path, p, 400)
	check(403, 200)
	// Legacy scoped groups retain their scope and obey the new global switch.
	p.Spec.Community.RuleIDs = []int64{nodeID}
	p.Spec.Groups = []policyGroupInput{{Name: "Scoped legacy", PathPrefix: "/private", RuleIDs: []int64{nodeID}}}
	api.call("PUT", path, p, 200)
	p.Revision++
	check(200, 200)
	p.Spec.Community.Enabled = false
	api.call("PUT", path, p, 200)
	check(200, 200)
}
func TestBaselineCommunityUpgradeOnce(t *testing.T) {
	t.Parallel()
	a, _, _, _, _ := captchaFixture(t)
	ctx := context.Background()
	_, e := a.db.Exec(ctx, "UPDATE policies SET spec=(spec-'community_mitigations') || '{\"name\":\"Custom baseline\",\"mode\":\"observe\"}'::jsonb WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection')")
	if e != nil {
		t.Fatal(e)
	}
	if e = a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	var raw []byte
	var rev int64
	a.db.QueryRow(ctx, "SELECT spec,revision FROM policies WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection')").Scan(&raw, &rev)
	var s policySpec
	json.Unmarshal(raw, &s)
	if s.Name != "Custom baseline" || s.Mode != "observe" || s.Community == nil || !s.Community.Enabled || len(s.Community.Rules) < 2 || rev != 2 {
		t.Fatal("baseline upgrade lost settings", s, rev)
	}
	_, e = a.db.Exec(ctx, "UPDATE policies SET spec=jsonb_set(spec,'{community_mitigations,enabled}','false') WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection')")
	if e != nil {
		t.Fatal(e)
	}
	if e = a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	var enabled bool
	a.db.QueryRow(ctx, "SELECT (spec->'community_mitigations'->>'enabled')::boolean FROM policies WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection')").Scan(&enabled)
	if enabled {
		t.Fatal("restart re-enabled disabled mitigations")
	}
}

func TestBaselineCommunityUpgradeAtCapacity(t *testing.T) {
	t.Parallel()
	a, _, _, site, _ := captchaFixture(t)
	ctx := context.Background()
	var raw []byte
	a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection')").Scan(&raw)
	var spec policySpec
	json.Unmarshal(raw, &spec)
	spec.Community = nil
	group := policyGroup{Name: "Customized full library", Rules: []policyRule{}}
	rule := probeRule("path", "", "equals", "/private")
	rule.Scope.SiteID = site
	for n := int64(1); n <= 100; n++ {
		group.Rules = append(group.Rules, policyRule{RuleID: 1000 + n, Spec: rule})
	}
	spec.Groups = []policyGroup{group}
	raw, _ = json.Marshal(spec)
	if _, e := a.db.Exec(ctx, "UPDATE policies SET spec=$1 WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection')", raw); e != nil {
		t.Fatal(e)
	}
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal("upgrade damaged active configuration", e)
	}
	a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=(SELECT policy_id FROM built_in_policies WHERE key='baseline-protection')").Scan(&raw)
	json.Unmarshal(raw, &spec)
	if spec.Community == nil || spec.Community.Enabled || len(spec.Groups[0].Rules) != 100 {
		t.Fatal("capacity upgrade changed working custom rules")
	}
}

func TestCommunityAssignmentCapacity(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	api, _, _, a := capacityFixtureWithConfig(t, cfg)
	ctx := context.Background()
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		t.Fatal(e)
	}
	rows.Close()
	if len(ids) != 100 {
		t.Fatalf("bundled community catalogue holds %d rules, want 100", len(ids))
	}
	input := policyInput{Spec: policySpecInput{Name: "Shared catalogue capacity", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, Community: &policyCommunityInput{Enabled: true, RuleIDs: ids}}, Applications: []policyAssignment{}}
	policy := mustID(t, api.call("POST", "/api/policies", input, 200))
	var policyRaw []byte
	if e := a.db.QueryRow(ctx, "SELECT spec FROM policies WHERE id=$1", policy).Scan(&policyRaw); e != nil {
		t.Fatal(e)
	}
	var stored policySpec
	if e := json.Unmarshal(policyRaw, &stored); e != nil {
		t.Fatal(e)
	}
	distinctKeys := map[string]bool{}
	for _, group := range effectivePolicyGroups(stored) {
		for _, rule := range group.Rules {
			key, e := ruleCompileKey(rule.Spec)
			if e != nil {
				t.Fatal(e)
			}
			distinctKeys[key] = true
		}
	}
	distinctRules := len(distinctKeys)
	assign := func(n, want int) {
		api.call("POST", "/api/sites", map[string]any{"name": fmt.Sprintf("Capacity %d", n), "hostnames": []string{fmt.Sprintf("capacity-%d.example.test", n)}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false, "initial_policy_id": policy}, want)
	}
	restore := func(entries int) *App {
		t.Helper()
		if e := a.writeSnapshotCache(a.active.Load()); e != nil {
			t.Fatal("write recovery cache:", e)
		}
		restored := &App{cfg: cfg}
		if e := restored.restoreSnapshotCache(); e != nil {
			t.Fatal("restore recovery cache:", e)
		}
		if got := assignedRuleEntries(restored); got != entries {
			t.Fatalf("restored assigned rule entries = %d, want %d", got, entries)
		}
		if got := distinctCompiledRuleBodies(restored); got != distinctRules {
			t.Fatalf("restored distinct compiled rules = %d, want %d", got, distinctRules)
		}
		return restored
	}
	// Eleven applications on the 100-rule policy exceeded the old 1000 limit;
	// they now save, load and restore from the sealed recovery cache, sharing
	// one compiled body per distinct rule.
	for n := 1; n <= 11; n++ {
		assign(n, 200)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal("accepted policy assignments cannot load:", e)
	}
	if got := assignedRuleEntries(a); got != 1100 {
		t.Fatalf("loaded assigned rule entries = %d, want 1100", got)
	}
	if got := distinctCompiledRuleBodies(a); got != distinctRules {
		t.Fatalf("loaded distinct compiled rules = %d, want %d", got, distinctRules)
	}
	restore(1100)
	for n := 12; n <= 100; n++ {
		assign(n, 200)
	}
	started := time.Now()
	if e := a.refresh(ctx); e != nil {
		t.Fatal("100 accepted applications cannot load:", e)
	}
	loadTime := time.Since(started)
	if got := assignedRuleEntries(a); got != 10000 {
		t.Fatalf("loaded assigned rule entries = %d, want 10000", got)
	}
	if got := distinctCompiledRuleBodies(a); got != distinctRules {
		t.Fatalf("loaded distinct compiled rules = %d, want %d", got, distinctRules)
	}
	restored := restore(10000)
	info, e := os.Stat(cfg.SnapshotCacheFile)
	if e != nil {
		t.Fatal(e)
	}
	if info.Size() > snapshotCacheLimit {
		t.Fatalf("recovery cache is %d bytes, above the %d-byte limit", info.Size(), snapshotCacheLimit)
	}
	t.Logf("assigned-rule capacity: 10000 entries over %d distinct compiled rules loaded in %s; sealed recovery cache %d bytes (limit %d)", distinctRules, loadTime.Round(time.Millisecond), info.Size(), snapshotCacheLimit)
	if restored.active.Load() == nil || !restored.cacheRestored.Load() {
		t.Fatal("recovery cache did not restore an active configuration")
	}
	// Applications keep sharing the compiled rules past the old instance
	// ceiling: the workspace bound counts distinct rules, not instances.
	assign(101, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal("101 applications sharing the policy cannot load:", e)
	}
	if got := assignedRuleEntries(a); got != 10100 {
		t.Fatalf("loaded assigned rule entries = %d, want 10100", got)
	}
	if got := distinctCompiledRuleBodies(a); got != distinctRules {
		t.Fatalf("distinct compiled rules grew to %d, want %d", got, distinctRules)
	}
}

func assignedRuleEntries(a *App) int {
	s := a.active.Load()
	if s == nil {
		return 0
	}
	total := 0
	for _, bindings := range s.policyBindings {
		for n := range bindings {
			total += len(bindings[n].Rules)
		}
	}
	return total
}

func TestBaselineCommunityUpgradeAtAssignedCapacity(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	var baseline int64
	a.db.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baseline)
	if _, e := a.db.Exec(ctx, "UPDATE policies SET spec=spec-'community_mitigations' WHERE id=$1", baseline); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "INSERT INTO policy_assignments(site_id,policy_id,source_cidrs,priority) VALUES($1,$2,'{}',10000)", site, baseline); e != nil {
		t.Fatal(e)
	}
	ruleIDs := []int64{}
	for n := 0; n < 100; n++ {
		native := probeRule("path", "", "equals", fmt.Sprintf("/capacity-fixture-%d", n))
		native.Name = fmt.Sprintf("Capacity fixture %d", n)
		native.Scope.SiteID = site
		raw, e := json.Marshal(native)
		if e != nil {
			t.Fatal(e)
		}
		var id int64
		if e := a.db.QueryRow(ctx, "INSERT INTO rules(site_id,spec) VALUES($1,$2) RETURNING id", site, raw).Scan(&id); e != nil {
			t.Fatal(e)
		}
		ruleIDs = append(ruleIDs, id)
	}
	input := policyInput{Spec: policySpecInput{Name: "Assigned capacity", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Native capacity", RuleIDs: ruleIDs}}}, Applications: []policyAssignment{}}
	id := mustID(t, api.call("POST", "/api/policies", input, 200))
	for n := 0; n < 100; n++ {
		api.call("POST", "/api/sites", map[string]any{"name": fmt.Sprintf("Upgrade capacity %d", n), "hostnames": []string{fmt.Sprintf("upgrade-capacity-%d.example.test", n)}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false, "initial_policy_id": id}, 200)
	}
	// Fill the workspace to the distinct-rule ceiling; enabling the baseline's
	// community rules adds distinct rules above it.
	seedDistinctAssignedRules(t, a, "baseline-cap", maxDistinctAssignedRules-100)
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal("baseline upgrade exceeded accepted global capacity", e)
	}
	var enabled bool
	a.db.QueryRow(ctx, "SELECT (spec->'community_mitigations'->>'enabled')::boolean FROM policies WHERE id=$1", baseline).Scan(&enabled)
	if enabled {
		t.Fatal("baseline enabled guards beyond global assignment capacity")
	}
}
