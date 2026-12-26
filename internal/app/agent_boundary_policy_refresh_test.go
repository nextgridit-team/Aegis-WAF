package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// A tighten-only policy save resolves the stored policy from the snapshots
// the policy itself stores. A targeted or whole rule refresh may resolve the
// incoming save from the live library, but it cannot move the stored policy
// away from what it already carries; an unchanged library still compares
// equal.

// keyWrite runs a rule write through the tighten-only key: the simulation
// first, then the live call with its receipt.
func (f tightenFixture) keyWrite(t *testing.T, method, path string, input any) (string, bool) {
	t.Helper()
	text, isErr := f.key.call("simulate_rule_impact", map[string]any{
		"method": method, "path": path, "input": input,
		"test_payloads": []any{map[string]any{"host": "tighten-policy.test", "path": "/x", "expected": "allow"}},
	})
	if isErr {
		return text, true
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(text), &summary); e != nil || summary.ID == "" {
		t.Fatalf("simulation receipt: %v %s", e, text)
	}
	return f.key.call("management_operation", map[string]any{"method": method, "path": path, "input": input, "simulation_id": summary.ID})
}

// keyRule returns a rule the tighten-only key may create and own.
func tightRule(site int64, value string) RuleSpec {
	rule := probeRule("path", "", "equals", value)
	rule.Scope.SiteID = site
	rule.Action = "block"
	rule.TTLSeconds = 600
	return rule
}

// tightenPolicyShape builds one policy carrying a single rule group.
func tightenPolicyShape(site, ruleID int64, setID, name string) map[string]any {
	return map[string]any{"spec": map[string]any{
		"name": name, "mode": "block",
		"requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000,
		"groups":             []any{map[string]any{"name": "Own rule", "rule_ids": []int{int(ruleID)}}},
		"managed_signatures": map[string]any{"set_id": setID, "mode": "block", "paranoia_level": 1, "inbound_threshold": 5, "outbound_threshold": 4, "body_limit_bytes": 1048576, "response_body_limit_bytes": 4096, "scoped_exclusions": []any{}},
	}, "applications": []any{map[string]any{"site_id": site, "source_cidrs": []string{}, "priority": 0}}, "revision": 0}
}

func TestAgentTightenPolicySaveRuleRefresh(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}

	created, isErr := f.key.call("propose_rule", map[string]any{"input": tightRule(f.site, "/admin")})
	if isErr {
		t.Fatalf("rule proposal refused: %s", created)
	}
	ruleID := mustID(t, []byte(created))
	policyID := mustID(t, f.owner.call("POST", "/api/policies", tightenPolicyShape(f.site, ruleID, set.ID, "Tighten policy refresh"), 200))
	path := "groups,0,rules,0,spec,all,0,value"
	if got := f.specString(t, policyID, path); got != "/admin" {
		t.Fatalf("stored rule match = %q, want /admin", got)
	}

	// A refresh while the library still matches the stored snapshot passes.
	control := echoSave(f.policyViewOf(t, policyID))
	control.RefreshRuleIDs = []int64{ruleID}
	if text, refused := f.keySave(t, policyID, control); refused {
		t.Fatalf("refresh with unchanged library refused: %.300s", text)
	}
	controlAll := echoSave(f.policyViewOf(t, policyID))
	controlAll.RefreshRules = true
	if text, refused := f.keySave(t, policyID, controlAll); refused {
		t.Fatalf("full refresh with unchanged library refused: %.300s", text)
	}

	weaken := func(value string) {
		t.Helper()
		text, isErr := f.keyWrite(t, "PUT", "/api/rules/"+itoa(ruleID), tightRule(f.site, value))
		if isErr {
			t.Fatalf("rule edit to %q refused: %.300s", value, text)
		}
		var valueStored string
		if e := f.a.db.QueryRow(context.Background(), "SELECT spec#>>'{all,0,value}' FROM rules WHERE id=$1", ruleID).Scan(&valueStored); e != nil || valueStored != value {
			t.Fatalf("stored rule match = %q (%v), want %q", valueStored, e, value)
		}
	}
	refuseRefresh := func(name string, input policySaveInput) {
		t.Helper()
		if text, refused := f.keySave(t, policyID, input); !refused || !strings.Contains(text, "cannot change the policy outside its managed signature settings") {
			t.Fatalf("%s: refused=%v %.300s", name, refused, text)
		}
		if got := f.specString(t, policyID, path); got != "/admin" {
			t.Fatalf("%s: stored rule match = %q, want /admin", name, got)
		}
	}

	// A library change cannot be adopted into the stored policy through a
	// targeted refresh or a whole refresh.
	weaken("/never-matches")
	targeted := echoSave(f.policyViewOf(t, policyID))
	targeted.RefreshRuleIDs = []int64{ruleID}
	refuseRefresh("targeted refresh after rule edit", targeted)

	weaken("/also-never-matches")
	full := echoSave(f.policyViewOf(t, policyID))
	full.RefreshRules = true
	refuseRefresh("full refresh after rule edit", full)

	// An ordinary tightening save still passes and keeps the stored snapshot.
	tightened := echoSave(f.policyViewOf(t, policyID))
	tightened.Spec.ManagedSignatures.Threshold = 4
	if text, refused := f.keySave(t, policyID, tightened); refused {
		t.Fatalf("tightened save refused: %.300s", text)
	}
	if got := f.specString(t, policyID, path); got != "/admin" {
		t.Fatalf("stored rule match after tightened save = %q, want /admin", got)
	}
}

func TestAgentTightenPolicySaveCommunityRefresh(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	var communityID int64
	if e := f.a.db.QueryRow(context.Background(), "SELECT id FROM rule_catalog WHERE available ORDER BY id LIMIT 1").Scan(&communityID); e != nil {
		t.Fatalf("catalogue rule: %v", e)
	}
	shape := map[string]any{"spec": map[string]any{
		"name": "Tighten policy community", "mode": "block",
		"requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000,
		"groups":                []any{},
		"community_mitigations": map[string]any{"enabled": true, "mode": "inherit", "update_mode": "pinned", "rule_ids": []int64{communityID}},
		"managed_signatures":    map[string]any{"set_id": set.ID, "mode": "block", "paranoia_level": 1, "inbound_threshold": 5, "outbound_threshold": 4, "body_limit_bytes": 1048576, "response_body_limit_bytes": 4096, "scoped_exclusions": []any{}},
	}, "applications": []any{map[string]any{"site_id": f.site, "source_cidrs": []string{}, "priority": 0}}, "revision": 0}
	policyID := mustID(t, f.owner.call("POST", "/api/policies", shape, 200))
	digestPath := "community_mitigations,rules,0,feed,digest"
	original := f.specString(t, policyID, digestPath)
	if original == "" {
		t.Fatal("stored community snapshot carries no digest")
	}

	// A refresh while the catalogue still matches the stored snapshot passes.
	control := echoSave(f.policyViewOf(t, policyID))
	control.RefreshRuleIDs = []int64{communityID}
	if text, refused := f.keySave(t, policyID, control); refused {
		t.Fatalf("community refresh with unchanged catalogue refused: %.300s", text)
	}

	revise := func(label string) {
		t.Helper()
		var raw []byte
		if e := f.a.db.QueryRow(context.Background(), "SELECT spec FROM rule_catalog WHERE id=$1", communityID).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		var spec RuleSpec
		if e := json.Unmarshal(raw, &spec); e != nil {
			t.Fatal(e)
		}
		spec.Name = label
		data, e := json.Marshal(spec)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := f.a.db.Exec(context.Background(), "UPDATE rule_catalog SET spec=$2, digest=$3, revision=revision+1 WHERE id=$1", communityID, data, "digest-"+label); e != nil {
			t.Fatal(e)
		}
	}
	refuseRefresh := func(name string, input policySaveInput) {
		t.Helper()
		if text, refused := f.keySave(t, policyID, input); !refused || !strings.Contains(text, "cannot change the policy outside its managed signature settings") {
			t.Fatalf("%s: refused=%v %.300s", name, refused, text)
		}
		if got := f.specString(t, policyID, digestPath); got != original {
			t.Fatalf("%s: stored community digest = %q, want %q", name, got, original)
		}
	}

	// A catalogue body change cannot be adopted into the stored policy through
	// a targeted refresh or a whole refresh.
	revise("catalogue revision one")
	targeted := echoSave(f.policyViewOf(t, policyID))
	targeted.RefreshRuleIDs = []int64{communityID}
	refuseRefresh("targeted refresh after catalogue change", targeted)

	revise("catalogue revision two")
	full := echoSave(f.policyViewOf(t, policyID))
	full.RefreshRules = true
	refuseRefresh("full refresh after catalogue change", full)

	// An ordinary save keeps the stored snapshot.
	plain := echoSave(f.policyViewOf(t, policyID))
	if text, refused := f.keySave(t, policyID, plain); refused {
		t.Fatalf("unchanged save refused: %.300s", text)
	}
	if got := f.specString(t, policyID, digestPath); got != original {
		t.Fatalf("stored community digest after ordinary save = %q, want %q", got, original)
	}
}
