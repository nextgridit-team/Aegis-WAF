package app

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

// seedDistinctAssignedRules stores n distinct rule snapshots as policies
// assigned to their own applications, so the workspace holds n distinct
// assigned rules beyond anything already assigned. Rule snapshots are unique
// by name and condition value so the distinct-rule count is exactly n.
func seedDistinctAssignedRules(t *testing.T, a *App, prefix string, n int) {
	t.Helper()
	ctx := context.Background()
	for batch := 0; n > 0; batch++ {
		size := n
		if size > 100 {
			size = 100
		}
		rules := make([]policyRule, 0, size)
		for j := 0; j < size; j++ {
			spec := probeRule("path", "", "equals", fmt.Sprintf("/%s/%d/%d", prefix, batch, j))
			spec.Name = fmt.Sprintf("%s rule %d-%d", prefix, batch, j)
			rules = append(rules, policyRule{RuleID: int64(batch*100 + j + 1), Spec: spec})
		}
		n -= size
		spec := policySpec{Name: fmt.Sprintf("%s policy %d", prefix, batch), Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroup{{Name: "Seeded", Methods: []string{}, Rules: rules}}}
		raw, e := json.Marshal(spec)
		if e != nil {
			t.Fatal(e)
		}
		var site, policy int64
		if e = a.db.QueryRow(ctx, "INSERT INTO sites(name,hostnames,upstream,enabled,redirect_https) VALUES($1,$2,'http://127.0.0.1:1',true,false) RETURNING id", spec.Name+" app", []string{fmt.Sprintf("%s-%d.example.test", prefix, batch)}).Scan(&site); e != nil {
			t.Fatal(e)
		}
		if e = a.db.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", raw).Scan(&policy); e != nil {
			t.Fatal(e)
		}
		if _, e = a.db.Exec(ctx, "INSERT INTO policy_assignments(policy_id,site_id,source_cidrs,priority) VALUES($1,$2,'{}',10000)", policy, site); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := a.db.Exec(ctx, "UPDATE config_version SET version=version+1"); e != nil {
		t.Fatal(e)
	}
}

// distinctCompiledRuleBodies counts the distinct shared compiled rule bodies
// the active snapshot holds across library rules, policy bindings and canary
// shadows: the number of times compileRule actually ran for that snapshot.
func distinctCompiledRuleBodies(a *App) int {
	s := a.active.Load()
	if s == nil {
		return 0
	}
	seen := map[*compiledRuleBody]bool{}
	add := func(rules []compiledRule) {
		for _, rule := range rules {
			if rule.compiledRuleBody != nil {
				seen[rule.compiledRuleBody] = true
			}
		}
	}
	for _, rules := range s.rules {
		add(rules)
	}
	for _, bindings := range s.policyBindings {
		for n := range bindings {
			add(bindings[n].Rules)
		}
	}
	for _, shadow := range s.canaries {
		add(shadow.Rules)
		for _, rules := range shadow.SiteRules {
			add(rules)
		}
	}
	return len(seen)
}

// seedUnassignedRulePolicy inserts one unassigned policy holding a single
// distinct rule snapshot and returns its id.
func seedUnassignedRulePolicy(t *testing.T, a *App, prefix string) int64 {
	t.Helper()
	ctx := context.Background()
	spec := probeRule("path", "", "equals", "/"+prefix)
	spec.Name = prefix + " rule"
	policy := policySpec{Name: prefix + " policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroup{{Name: "Seeded", Methods: []string{}, Rules: []policyRule{{RuleID: 1, Spec: spec}}}}}
	raw, e := json.Marshal(policy)
	if e != nil {
		t.Fatal(e)
	}
	var id int64
	if e = a.db.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", raw).Scan(&id); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, "UPDATE config_version SET version=version+1"); e != nil {
		t.Fatal(e)
	}
	return id
}
