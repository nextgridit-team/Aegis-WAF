package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func fixPolicyPlan(t *testing.T, api testAPI, site int64) protectionFixPlan {
	t.Helper()
	var plan protectionFixPlan
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/sites/%d/protection/fix", site), nil, 200), &plan); e != nil {
		t.Fatal(e)
	}
	return plan
}

func fixPolicyViews(t *testing.T, api testAPI) map[int64]policyView {
	t.Helper()
	var views []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &views); e != nil {
		t.Fatal(e)
	}
	out := make(map[int64]policyView, len(views))
	for _, view := range views {
		out[view.ID] = view
	}
	return out
}

func viewByName(t *testing.T, views map[int64]policyView, name string) policyView {
	t.Helper()
	for _, view := range views {
		if view.Spec.Name == name {
			return view
		}
	}
	t.Fatalf("policy named %q not found", name)
	return policyView{}
}

// sharedObservingPolicy creates one observing policy with anomaly threshold 6
// assigned to every listed application as its default policy, so it matches
// no blocking policy that uses the default threshold.
func sharedObservingPolicy(t *testing.T, f protectionTestFixture, name string, sites ...int64) int64 {
	t.Helper()
	assignments := make([]policyAssignment, 0, len(sites))
	for _, site := range sites {
		assignments = append(assignments, policyAssignment{SiteID: site, SourceCIDRs: []string{}, Priority: 10000})
	}
	input := policyInput{
		Spec: policySpecInput{
			Name: name, Description: "shared watching policy", Mode: "observe",
			RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups: []policyGroupInput{},
			ManagedSignatures: managedSignatureOptions{
				SetID: f.setID, Mode: "observe", Paranoia: 1, Threshold: 6, BodyLimit: 1 << 20, Exclusions: []int{},
			},
		},
		Applications: assignments,
	}
	return mustID(t, f.api.call("POST", "/api/policies", input, 200))
}

// scopedObservingPolicy creates one observing policy assigned to every listed
// application for the given client scope.
func scopedObservingPolicy(t *testing.T, f protectionTestFixture, name string, scope policyTestAssignment, sites ...int64) int64 {
	t.Helper()
	assignments := make([]policyAssignment, 0, len(sites))
	for _, site := range sites {
		assignments = append(assignments, policyAssignment{SiteID: site, SourceCIDRs: scope.cidrs, Priority: scope.priority})
	}
	input := policyInput{
		Spec: policySpecInput{
			Name: name, Description: "shared scoped watching policy", Mode: "observe",
			RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups: []policyGroupInput{},
			ManagedSignatures: managedSignatureOptions{
				SetID: f.setID, Mode: "observe", Paranoia: 1, Threshold: 6, BodyLimit: 1 << 20, Exclusions: []int{},
			},
		},
		Applications: assignments,
	}
	return mustID(t, f.api.call("POST", "/api/policies", input, 200))
}

func assignedPolicyFor(t *testing.T, a *App, site int64) []policyAssignmentRow {
	t.Helper()
	rows, e := a.db.Query(context.Background(), "SELECT policy_id,source_cidrs,priority FROM policy_assignments WHERE site_id=$1 ORDER BY priority,policy_id", site)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	out := []policyAssignmentRow{}
	for rows.Next() {
		var row policyAssignmentRow
		if e = rows.Scan(&row.PolicyID, &row.CIDRs, &row.Priority); e != nil {
			t.Fatal(e)
		}
		out = append(out, row)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

func auditResourceCount(t *testing.T, a *App, action, resource string) int {
	t.Helper()
	var count int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action=$1 AND resource=$2", action, resource).Scan(&count); e != nil {
		t.Fatal(e)
	}
	return count
}

func TestProtectionBlockFixCreatesCopyForSharedWatchingPolicy(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := f.site(t, "Copy shared A")
	siteB := f.site(t, "Copy shared B")
	sharedID := sharedObservingPolicy(t, f, "Shared observe", siteA, siteB)

	plan := fixPolicyPlan(t, f.api, siteA)
	if len(plan.Scopes) != 1 {
		t.Fatalf("plan scopes = %+v, want one watching scope", plan.Scopes)
	}
	wantName := "Shared observe for Copy shared A"
	scopePlan := plan.Scopes[0]
	if scopePlan.Outcome != "create" || scopePlan.PolicyID != sharedID || scopePlan.PolicyName != "Shared observe" ||
		scopePlan.TargetID != 0 || scopePlan.TargetName != wantName || strings.Join(scopePlan.OtherApplications, ",") != "Copy shared B" {
		t.Fatalf("plan = %+v, want create of %q shared with Copy shared B", scopePlan, wantName)
	}

	before := len(fixPolicyViews(t, f.api))
	protectionFixCall(t, f.api, siteA, "block", 200)
	views := fixPolicyViews(t, f.api)
	if len(views) != before+1 {
		t.Fatalf("policy count %d after start blocking, want %d", len(views), before+1)
	}
	copyView := viewByName(t, views, wantName)
	if copyView.ID == sharedID || copyView.Spec.Mode != "block" || copyView.Spec.ManagedSignatures.Mode != "block" || copyView.Spec.ManagedSignatures.Threshold != 6 {
		t.Fatalf("blocking copy = %+v, want a Block copy of the shared policy", copyView)
	}
	if len(copyView.Applications) != 1 || copyView.Applications[0].SiteID != siteA {
		t.Fatalf("blocking copy applications = %+v, want only site %d", copyView.Applications, siteA)
	}
	shared := views[sharedID]
	if shared.Spec.Mode != "observe" || shared.Spec.ManagedSignatures.Mode != "observe" {
		t.Fatalf("shared policy changed to %+v", shared.Spec)
	}
	if len(shared.Applications) != 1 || shared.Applications[0].SiteID != siteB {
		t.Fatalf("shared policy applications = %+v, want only site %d", shared.Applications, siteB)
	}
	statuses := fetchSiteStatuses(t, f.api)
	if statuses[siteA].State != protectionStateProtected || statuses[siteB].State != protectionStateWatching {
		t.Fatalf("states A=%q B=%q, want protected/watching", statuses[siteA].State, statuses[siteB].State)
	}
	if auditResourceCount(t, f.a, "policy.created", fmt.Sprint(copyView.ID)) != 1 ||
		auditResourceCount(t, f.a, "policy.application_assigned", fmt.Sprint(copyView.ID)) == 0 ||
		auditResourceCount(t, f.a, "policy.application_unassigned", fmt.Sprint(sharedID)) == 0 ||
		auditResourceCount(t, f.a, "site.protection_started_blocking", fmt.Sprint(siteA)) != 1 {
		t.Fatal("start blocking copy is missing its audit entries")
	}
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	attack := "/products?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	if code := protectionGatewayRequest(f.a, protectionSlug("Copy shared A")+".test", attack, "203.0.113.41:4000"); code != 403 {
		t.Fatalf("copy did not block: %d", code)
	}
	if code := protectionGatewayRequest(f.a, protectionSlug("Copy shared B")+".test", attack, "203.0.113.42:4000"); code != 202 {
		t.Fatalf("other application stopped watching: %d", code)
	}
}

func TestProtectionBlockFixCopyChecksWatchingPolicyRevision(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := f.site(t, "Stale copy A")
	siteB := f.site(t, "Stale copy B")
	sharedID := sharedObservingPolicy(t, f, "Stale shared observe", siteA, siteB)
	revisions := currentFixRevisions(t, f.api)
	edit := map[string]any{
		"revision": policyRevision(t, f.a, sharedID),
		"edit":     map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold", "value": 7},
	}
	f.api.call("POST", fmt.Sprintf("/api/policies/%d/edits", sharedID), edit, 200)
	before := len(fixPolicyViews(t, f.api))
	raw := f.api.call("POST", fmt.Sprintf("/api/sites/%d/protection/fix", siteA), map[string]any{"action": "block", "revisions": revisions}, 409)
	if !strings.Contains(string(raw), "Policy changed; reload before applying the fix.") {
		t.Fatalf("stale watching policy refusal = %s", raw)
	}
	if after := len(fixPolicyViews(t, f.api)); after != before {
		t.Fatalf("policy count changed from %d to %d after a stale revision", before, after)
	}
	if got := fetchSiteStatuses(t, f.api)[siteA].State; got != protectionStateWatching {
		t.Fatalf("state after stale refusal = %q, want watching", got)
	}
}

func currentFixRevisions(t *testing.T, api testAPI) []map[string]int64 {
	t.Helper()
	var listed []struct {
		ID       int64 `json:"id"`
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	revisions := make([]map[string]int64, 0, len(listed))
	for _, p := range listed {
		revisions = append(revisions, map[string]int64{"id": p.ID, "revision": p.Revision})
	}
	return revisions
}

func TestProtectionBlockFixMovesToMatchingBlockingPolicy(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := f.site(t, "Match shared A")
	siteB := f.site(t, "Match shared B")
	protectionFixCall(t, f.api, siteA, "watch", 200)
	protectionFixCall(t, f.api, siteB, "watch", 200)
	observeID := baselinePolicyIDFor(t, f.a, baselineObservePolicyKey)
	blockID := baselinePolicyIDFor(t, f.a, baselinePolicyKey)

	plan := fixPolicyPlan(t, f.api, siteA)
	if len(plan.Scopes) != 1 || plan.Scopes[0].Outcome != "move" || plan.Scopes[0].TargetID != blockID || plan.Scopes[0].TargetName != "Baseline protection" {
		t.Fatalf("plan = %+v, want move to Baseline protection (%d)", plan.Scopes, blockID)
	}
	before := len(fixPolicyViews(t, f.api))
	protectionFixCall(t, f.api, siteA, "block", 200)
	if after := len(fixPolicyViews(t, f.api)); after != before {
		t.Fatalf("policy count %d after matched move, want %d", after, before)
	}
	if got := assignedPolicyFor(t, f.a, siteA); len(got) != 1 || got[0].PolicyID != blockID {
		t.Fatalf("site A assignments = %+v, want only block policy %d", got, blockID)
	}
	if got := assignedPolicyFor(t, f.a, siteB); len(got) != 1 || got[0].PolicyID != observeID {
		t.Fatalf("site B assignments = %+v, want only observe policy %d", got, observeID)
	}
	if mode := fixPolicyViews(t, f.api)[observeID].Spec.Mode; mode != "observe" {
		t.Fatalf("shared observe policy mode = %q, want observe", mode)
	}
	statuses := fetchSiteStatuses(t, f.api)
	if statuses[siteA].State != protectionStateProtected || statuses[siteB].State != protectionStateWatching {
		t.Fatalf("states A=%q B=%q, want protected/watching", statuses[siteA].State, statuses[siteB].State)
	}
}

func baselinePolicyIDFor(t *testing.T, a *App, key string) int64 {
	t.Helper()
	var id int64
	if e := a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key=$1", key).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}

func TestProtectionBlockFixCopiesChangedBuiltInPolicy(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := f.site(t, "Changed builtin A")
	siteB := f.site(t, "Changed builtin B")
	protectionFixCall(t, f.api, siteA, "watch", 200)
	protectionFixCall(t, f.api, siteB, "watch", 200)
	observeID := baselinePolicyIDFor(t, f.a, baselineObservePolicyKey)
	blockID := baselinePolicyIDFor(t, f.a, baselinePolicyKey)
	edit := map[string]any{
		"revision": policyRevision(t, f.a, observeID),
		"edit":     map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold", "value": 6},
	}
	f.api.call("POST", fmt.Sprintf("/api/policies/%d/edits", observeID), edit, 200)

	wantName := "Baseline protection (Observe) for Changed builtin A"
	plan := fixPolicyPlan(t, f.api, siteA)
	if len(plan.Scopes) != 1 || plan.Scopes[0].Outcome != "create" || plan.Scopes[0].TargetName != wantName {
		t.Fatalf("plan = %+v, want create of %q for the changed built-in policy", plan.Scopes, wantName)
	}
	protectionFixCall(t, f.api, siteA, "block", 200)
	views := fixPolicyViews(t, f.api)
	copyView := viewByName(t, views, wantName)
	if copyView.Spec.Mode != "block" || copyView.Spec.ManagedSignatures.Mode != "block" || copyView.Spec.ManagedSignatures.Threshold != 6 {
		t.Fatalf("copy of the changed built-in policy = %+v", copyView)
	}
	if len(copyView.Applications) != 1 || copyView.Applications[0].SiteID != siteA {
		t.Fatalf("copy applications = %+v, want only site %d", copyView.Applications, siteA)
	}
	if builtin := views[observeID]; builtin.Spec.Mode != "observe" || builtin.Spec.ManagedSignatures.Threshold != 6 {
		t.Fatalf("changed built-in observe policy was modified: %+v", builtin.Spec)
	}
	if otherBuiltin := views[blockID]; otherBuiltin.Spec.ManagedSignatures.Threshold != 5 {
		t.Fatalf("built-in block policy was modified: %+v", otherBuiltin.Spec)
	}
	statuses := fetchSiteStatuses(t, f.api)
	if statuses[siteA].State != protectionStateProtected || statuses[siteB].State != protectionStateWatching {
		t.Fatalf("states A=%q B=%q, want protected/watching", statuses[siteA].State, statuses[siteB].State)
	}
}

func TestProtectionBlockFixCopiesScopedWatchingPolicy(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := f.site(t, "Scoped copy A")
	siteB := f.site(t, "Scoped copy B")
	f.policy(t, "Scoped default A", "block", "block", policyTestAssignment{site: siteA})
	f.policy(t, "Scoped default B", "block", "block", policyTestAssignment{site: siteB})
	sharedID := scopedObservingPolicy(t, f, "Office watching", policyTestAssignment{cidrs: []string{"10.0.0.0/8"}, priority: 100}, siteA, siteB)

	wantName := "Office watching for Scoped copy A · 10.0.0.0/8"
	plan := fixPolicyPlan(t, f.api, siteA)
	if len(plan.Scopes) != 1 || plan.Scopes[0].Outcome != "create" || plan.Scopes[0].TargetName != wantName {
		t.Fatalf("plan = %+v, want create of %q", plan.Scopes, wantName)
	}
	if strings.Join(plan.Scopes[0].Addresses, ",") != "10.0.0.0/8" {
		t.Fatalf("plan addresses = %v, want the scoped range", plan.Scopes[0].Addresses)
	}
	protectionFixCall(t, f.api, siteA, "block", 200)
	views := fixPolicyViews(t, f.api)
	copyView := viewByName(t, views, wantName)
	if len(copyView.Applications) != 1 || copyView.Applications[0].SiteID != siteA ||
		strings.Join(copyView.Applications[0].SourceCIDRs, ",") != "10.0.0.0/8" || copyView.Applications[0].Priority != 100 {
		t.Fatalf("scoped copy assignment = %+v, want site %d 10.0.0.0/8 priority 100", copyView.Applications, siteA)
	}
	shared := views[sharedID]
	if len(shared.Applications) != 1 || shared.Applications[0].SiteID != siteB {
		t.Fatalf("shared scoped policy applications = %+v, want only site %d", shared.Applications, siteB)
	}
	if shared.Spec.Mode != "observe" {
		t.Fatalf("shared scoped policy mode = %q, want observe", shared.Spec.Mode)
	}
	attack := "/products?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if code := protectionGatewayRequest(f.a, protectionSlug("Scoped copy A")+".test", attack, "10.0.0.7:4000"); code != 403 {
		t.Fatalf("scoped copy did not block: %d", code)
	}
	if code := protectionGatewayRequest(f.a, protectionSlug("Scoped copy B")+".test", attack, "10.0.0.7:4000"); code != 202 {
		t.Fatalf("other application's scoped watching changed: %d", code)
	}
}

func TestProtectionBlockFixAtPolicyAssignmentLimit(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := f.site(t, "Limited shared A")
	siteB := f.site(t, "Limited shared B")
	sharedObservingPolicy(t, f, "Limited shared observe", siteA, siteB)
	scopes := [][]string{{"10.1.0.0/16"}, {"10.2.0.0/16"}, {"10.3.0.0/16"}}
	for n, cidrs := range scopes {
		for k := 0; k < 3; k++ {
			f.policy(t, fmt.Sprintf("Limit filler %d %d", n, k), "off", "off", policyTestAssignment{site: siteA, cidrs: cidrs, priority: 100 + k})
		}
	}
	if got := len(assignedPolicyFor(t, f.a, siteA)); got != 10 {
		t.Fatalf("fixture assignments = %d, want 10 at the per-application limit", got)
	}
	protectionFixCall(t, f.api, siteA, "block", 200)
	if got := len(assignedPolicyFor(t, f.a, siteA)); got != 10 {
		t.Fatalf("assignments after start blocking = %d, want the replacement to keep the count at 10", got)
	}
	if view := viewByName(t, fixPolicyViews(t, f.api), "Limited shared observe for Limited shared A"); view.Spec.Mode != "block" {
		t.Fatalf("copy mode = %q, want block", view.Spec.Mode)
	}
	// A capped application still refuses a fix that would add an assignment.
	capped := f.site(t, "Capped watch app")
	for n := 0; n < 4; n++ {
		f.policy(t, fmt.Sprintf("Capped filler %d", n), "off", "off", policyTestAssignment{site: capped})
	}
	raw := protectionFixCall(t, f.api, capped, "watch", 409)
	if !strings.Contains(string(raw), "at most") && !strings.Contains(string(raw), "stacks") {
		t.Fatalf("capped watch refusal = %s", raw)
	}
}

func TestProtectionBlockFixConcurrentRequests(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	siteA := f.site(t, "Concurrent shared A")
	siteB := f.site(t, "Concurrent shared B")
	sharedObservingPolicy(t, f, "Concurrent shared observe", siteA, siteB)
	var listed []struct {
		ID       int64 `json:"id"`
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(f.api.call("GET", "/api/policies", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	revisions := make([]map[string]int64, 0, len(listed))
	for _, p := range listed {
		revisions = append(revisions, map[string]int64{"id": p.ID, "revision": p.Revision})
	}
	body := mustJSON(t, map[string]any{"action": "block", "revisions": revisions})
	statuses := make(chan int, 2)
	var wg sync.WaitGroup
	for n := 0; n < 2; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- concurrentFixStatus(f.api, siteA, body)
		}()
	}
	wg.Wait()
	close(statuses)
	codes := map[int]int{}
	for code := range statuses {
		codes[code]++
	}
	if codes[200] != 1 || codes[409] != 1 {
		t.Fatalf("concurrent statuses = %v, want one 200 and one 409", codes)
	}
	views := fixPolicyViews(t, f.api)
	copies := 0
	for _, view := range views {
		if view.Spec.Name == "Concurrent shared observe for Concurrent shared A" {
			copies++
		}
	}
	if copies != 1 {
		t.Fatalf("blocking copies created = %d, want exactly one", copies)
	}
	if got := assignedPolicyFor(t, f.a, siteB); len(got) != 1 || views[got[0].PolicyID].Spec.Mode != "observe" {
		t.Fatalf("other application's assignment changed: %+v", got)
	}
	if got := fetchSiteStatuses(t, f.api)[siteA].State; got != protectionStateProtected {
		t.Fatalf("state after concurrent start blocking = %q, want protected", got)
	}
}

func concurrentFixStatus(api testAPI, site int64, body []byte) int {
	req, e := http.NewRequestWithContext(context.Background(), "POST", fmt.Sprintf("%s/api/sites/%d/protection/fix", api.base, site), bytes.NewReader(body))
	if e != nil {
		return -1
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "aegis-waf")
	req.Header.Set("X-CSRF-Token", api.csrf)
	res, e := api.client.Do(req)
	if e != nil {
		return -2
	}
	defer res.Body.Close()
	return res.StatusCode
}

func TestProtectionFixPlanForSoleWatchingPolicy(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Sole watching app")
	policyID := f.policy(t, "Sole watching policy", "observe", "observe", policyTestAssignment{site: site})
	plan := fixPolicyPlan(t, f.api, site)
	if len(plan.Scopes) != 1 || plan.Scopes[0].Outcome != "switch" || plan.Scopes[0].TargetID != policyID || plan.Scopes[0].TargetName != "Sole watching policy" {
		t.Fatalf("plan = %+v, want switch of policy %d", plan.Scopes, policyID)
	}
}
