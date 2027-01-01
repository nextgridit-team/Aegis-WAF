package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/jackc/pgx/v5"
)

// TestRuleSetReleaseMetadata pins the security-fix table to the bundled CRS
// version and proves the comparison does not claim fixes across non-security
// releases.
func TestRuleSetReleaseMetadata(t *testing.T) {
	if _, ok := crsReleaseSecurity[crs.Version]; !ok {
		t.Fatalf("bundled CRS %s has no security-release entry", crs.Version)
	}
	if !policyRuleSetSecurityFixes("v4.30.0", "v4.32.0") {
		t.Fatal("4.30.0 to 4.32.0 should report security fixes")
	}
	if policyRuleSetSecurityFixes("v4.30.0", "v4.31.0") {
		t.Fatal("4.31.0 has no security release")
	}
	if policyRuleSetSecurityFixes("v4.32.0", "v4.32.0") {
		t.Fatal("same version cannot report security fixes")
	}
	if policyRuleSetSecurityFixes("not-a-version", "v4.32.0") {
		t.Fatal("unparseable versions must not claim security fixes")
	}
	if !requiresRuleSimulation("POST /api/policies/{id}/rule-set/switch") || !requiresRuleSimulation("POST /api/policies/{id}/rule-set/rollback") {
		t.Fatal("rule set changes need the normal policy simulation gate")
	}
	if agentScopeFor("POST /api/policies/{id}/rule-set/switch") != "enforce" || agentScopeFor("GET /api/policies/{id}/rule-set-update") != "read" {
		t.Fatal("rule set operations have the wrong agent scopes")
	}
	catalog := agentOperationCatalog()
	for pattern, scope := range map[string]string{
		"GET /api/policies/{id}/rule-set-update":    "read",
		"POST /api/policies/{id}/rule-set/switch":   "enforce",
		"POST /api/policies/{id}/rule-set/rollback": "enforce",
	} {
		if catalog[pattern] != scope {
			t.Fatalf("catalog %s scope = %q, want %q", pattern, catalog[pattern], scope)
		}
		if _, ok := adminObjectSiteRoutes[pattern]; !ok {
			t.Fatalf("administrator scope has no mapping for %s", pattern)
		}
	}
}

// TestPolicyRuleSetCandidateRecordsDroppedCategories pins that a rule set
// switch plan reports a category the target set no longer carries beside the
// dropped rule ids, and keeps a category the target set still carries.
func TestPolicyRuleSetCandidateRecordsDroppedCategories(t *testing.T) {
	target, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	spec := policySpec{ManagedSignatures: managedSignatureOptions{
		SetID: "owasp-crs-v4.30.0-old",
		ScopedExclusions: []signatureException{
			{RuleIDs: []int{942999}, PathPrefix: "/old", Parameters: []string{"q"}},
			{RuleCategories: []string{"OLD TEST"}, PathPrefix: "/old", Parameters: []string{"q"}},
			{RuleCategories: []string{"application attack sqli"}, PathPrefix: "/search"},
		},
	}}
	next, dropped := policyRuleSetCandidate(spec, target)
	if next.ManagedSignatures.SetID != target.ID {
		t.Fatalf("candidate kept set id %q", next.ManagedSignatures.SetID)
	}
	if len(next.ManagedSignatures.ScopedExclusions) != 1 || len(next.ManagedSignatures.ScopedExclusions[0].RuleCategories) != 1 || next.ManagedSignatures.ScopedExclusions[0].RuleCategories[0] != "application attack sqli" {
		t.Fatalf("candidate scoped exclusions = %+v", next.ManagedSignatures.ScopedExclusions)
	}
	if len(dropped) != 2 {
		t.Fatalf("dropped = %+v, want the rule id and the unknown category", dropped)
	}
	if dropped[0].RuleID != 942999 || dropped[0].Category != "" || dropped[0].PathPrefix != "/old" || len(dropped[0].Parameters) != 1 || dropped[0].Parameters[0] != "q" {
		t.Fatalf("dropped rule id entry = %+v", dropped[0])
	}
	if dropped[1].RuleID != 0 || dropped[1].Category != "OLD TEST" || dropped[1].PathPrefix != "/old" || len(dropped[1].Parameters) != 1 || dropped[1].Parameters[0] != "q" {
		t.Fatalf("dropped category entry = %+v", dropped[1])
	}
	raw, e := json.Marshal(dropped)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), `"category":""`) || strings.Contains(string(raw), `"rule_id":0`) || !strings.Contains(string(raw), `"category":"OLD TEST"`) {
		t.Fatalf("dropped entries JSON = %s", raw)
	}
}

func TestListPoliciesRuleSetNoticeMCP(t *testing.T) {
	a, _, owner, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "mcp-old", "REQUEST-999-MCP-OLD.conf", "SecRuleRemoveById 942100\n")
	id := testPolicyWithOldSet(t, owner, site, oldSet, "Old MCP policy")
	object := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "MCP rule set peer", "value": "127.0.0.1"}, 200))
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, owner, map[string]any{
		"name": "Rule set notice key", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}},
		"scopes": []string{"read"},
	})
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	client := boundaryKeySession(t, srv, secret)
	var summaries []struct {
		ID            int64                `json:"id"`
		RuleSetUpdate *policyRuleSetUpdate `json:"rule_set_update"`
	}
	if e := json.Unmarshal([]byte(client.mustCall("list_policies", map[string]any{})), &summaries); e != nil {
		t.Fatal(e)
	}
	noticeSeen := false
	for _, item := range summaries {
		if item.ID == id && item.RuleSetUpdate != nil && item.RuleSetUpdate.CurrentVersion == "v4.30.0" && item.RuleSetUpdate.AvailableVersion == "v4.32.0" && item.RuleSetUpdate.SecurityFixes {
			noticeSeen = true
		}
	}
	if !noticeSeen {
		t.Fatalf("MCP list_policies missing rule set update notice: %+v", summaries)
	}
	var one struct {
		ID            int64                `json:"id"`
		RuleSetUpdate *policyRuleSetUpdate `json:"rule_set_update"`
	}
	if e := json.Unmarshal([]byte(client.mustCall("get_policy", map[string]any{"id": id})), &one); e != nil {
		t.Fatal(e)
	}
	if one.ID != id || one.RuleSetUpdate == nil || !one.RuleSetUpdate.SwitchAvailable {
		t.Fatalf("MCP get_policy missing rule set update notice: %+v", one)
	}
}

// testPolicyRuleSet builds an older stored set from the bundled files plus
// one old-only rule file. The extra file can remove the blocking rule or
// block a recorded path, so traffic re-evaluation produces a visible change.
func testPolicyRuleSet(t *testing.T, a *App, suffix, extraFile, extraRule string) signatureSet {
	t.Helper()
	base, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	files := signatureFS{}
	for name, data := range base.Files {
		files[name] = append([]byte{}, data...)
	}
	files["@owasp_crs/"+extraFile] = []byte(extraRule)
	digest, count, e := validateSignatureFiles(files)
	if e != nil {
		t.Fatal(e)
	}
	set := signatureSet{ID: "owasp-crs-v4.30.0-" + suffix, Name: base.Name, Version: "v4.30.0", Digest: digest, RuleCount: count, Files: files}
	raw, e := json.Marshal(set.Files)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(context.Background(), "INSERT INTO signature_sets(id,name,version,digest,rule_count,files) VALUES($1,$2,$3,$4,$5,$6)", set.ID, set.Name, set.Version, set.Digest, set.RuleCount, raw); e != nil {
		t.Fatal(e)
	}
	return set
}

func testPolicyWithOldSet(t *testing.T, api testAPI, site int64, set signatureSet, name string) int64 {
	t.Helper()
	known := signatureIDs(set.Files)
	exclusions := []int{}
	if known[920100] {
		exclusions = append(exclusions, 920100)
	}
	if known[942999] {
		exclusions = append(exclusions, 942999)
	}
	scoped := []signatureException{}
	if known[942998] {
		scoped = append(scoped, signatureException{RuleIDs: []int{942998}, PathPrefix: "/old"})
	}
	input := policyInput{Spec: policySpecInput{
		Name: name, Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{},
		ManagedSignatures: managedSignatureOptions{
			SetID: set.ID, Mode: "block", Paranoia: 2, Threshold: 5, BodyLimit: 1 << 20,
			ResponseMode: "observe", ResponseBodyLimit: 262144, OutboundThreshold: 4,
			Exclusions: exclusions, ScopedExclusions: scoped,
		},
	}, Applications: []policyAssignment{{SiteID: site}}}
	return mustID(t, api.call("POST", "/api/policies", input, 200))
}

type ruleSetPolicyView struct {
	ID              int64                  `json:"id"`
	Revision        int64                  `json:"revision"`
	Spec            policySpec             `json:"spec"`
	RuleSetUpdate   *policyRuleSetUpdate   `json:"rule_set_update"`
	RuleSetRollback *policyRuleSetRollback `json:"rule_set_rollback"`
}

func readRuleSetPolicy(t *testing.T, api testAPI, id int64) ruleSetPolicyView {
	t.Helper()
	var view ruleSetPolicyView
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d", id), nil, 200), &view); e != nil {
		t.Fatal(e)
	}
	return view
}

func TestPolicyRuleSetSwitchPreviewRollback(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "old", "REQUEST-999-OLD-TEST.conf", `SecRuleRemoveById 949110
SecRule REQUEST_URI "@contains /old-only" "id:942999,phase:1,pass,msg:'Old only excluded',severity:'CRITICAL',tag:'paranoia-level/1',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecRule ARGS "@contains old-scope" "id:942998,phase:1,pass,msg:'Old scoped',severity:'CRITICAL',tag:'paranoia-level/1',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"`)
	id := testPolicyWithOldSet(t, api, site, oldSet, "Old set policy")

	// Reads say both versions, that the newer set carries security fixes and
	// that a switch is safe; the summary mirrors the full read.
	full := readRuleSetPolicy(t, api, id)
	if full.RuleSetUpdate == nil || full.RuleSetUpdate.CurrentVersion != "v4.30.0" || full.RuleSetUpdate.AvailableVersion != "v4.32.0" || !full.RuleSetUpdate.SecurityFixes || !full.RuleSetUpdate.SwitchAvailable || full.RuleSetUpdate.Curated {
		t.Fatalf("unexpected notice on full read: %+v", full.RuleSetUpdate)
	}
	var summaries []ruleSetPolicyView
	if e := json.Unmarshal(api.call("GET", "/api/policies?summary=true", nil, 200), &summaries); e != nil {
		t.Fatal(e)
	}
	foundSummary := false
	for _, item := range summaries {
		if item.ID == id {
			foundSummary = item.RuleSetUpdate != nil && item.RuleSetUpdate.AvailableVersion == "v4.32.0" && item.RuleSetUpdate.SecurityFixes
		}
	}
	if !foundSummary {
		t.Fatal("policy summary did not carry the rule set update notice")
	}

	// Recorded traffic: one evaluable SQL injection request blocked only by
	// the bundled set (newly blocked), and one without a captured path (unknown).
	evidence := `{"schema_version":1,"facts":{"path:":{"state":"present","values":["/search"]},"query:q":{"state":"present","values":["1' UNION SELECT password FROM users --"]}}}`
	if _, e := a.db.Exec(context.Background(), "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES('old-rule-evidence',now(),$1,now()+interval '1 hour',$2)", site, evidence); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(context.Background(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked,host,event_id) VALUES(now(),$1,'GET',200,1,'198.51.100.9',false,'bot.test','old-rule-evidence')", site); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(context.Background(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked,host) VALUES(now(),$1,'GET',200,1,'198.51.100.9',false,'bot.test')", site); e != nil {
		t.Fatal(e)
	}
	var preview policyRuleSetPreview
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/rule-set-update", id), nil, 200), &preview); e != nil {
		t.Fatal(e)
	}
	if !preview.SwitchAvailable || len(preview.IncompatibleExclusions) != 2 {
		t.Fatalf("preview switch or dropped exclusions wrong: %+v", preview)
	}
	for _, dropped := range preview.IncompatibleExclusions {
		if dropped.RuleID != 942999 && dropped.RuleID != 942998 {
			t.Fatalf("unexpected dropped exclusion: %+v", dropped)
		}
	}
	if preview.RecordedTraffic == nil || preview.RecordedTraffic.SampledRequests != 2 || preview.RecordedTraffic.EvaluatedRequests != 1 ||
		preview.RecordedTraffic.NewlyBlocked != 1 || preview.RecordedTraffic.UnknownRequests != 1 ||
		preview.RecordedTraffic.UnknownPathNotRecorded != 1 || len(preview.RecordedTraffic.Warnings) == 0 {
		t.Fatalf("recorded traffic preview wrong: %+v", preview.RecordedTraffic)
	}

	// Switch in one step: keeps sensitivity, limits, mode and fitting
	// exclusions, drops the old-only ones, and leaves rollback state.
	body := api.call("POST", fmt.Sprintf("/api/policies/%d/rule-set/switch", id), map[string]any{"revision": full.Revision}, 200)
	var switched struct {
		Revision int64                 `json:"revision"`
		Switched bool                  `json:"switched"`
		Version  string                `json:"version"`
		Dropped  []policyExclusionDrop `json:"dropped_exclusions"`
	}
	if e := json.Unmarshal(body, &switched); e != nil {
		t.Fatal(e)
	}
	if !switched.Switched || switched.Version != "v4.32.0" || len(switched.Dropped) != 2 {
		t.Fatalf("switch response wrong: %+v", switched)
	}
	after := readRuleSetPolicy(t, api, id)
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	if after.Spec.ManagedSignatures.SetID != bundled.ID {
		t.Fatalf("switch did not select the bundled set: %+v", after.Spec.ManagedSignatures)
	}
	if after.Spec.ManagedSignatures.Paranoia != 2 || after.Spec.ManagedSignatures.Threshold != 5 || after.Spec.ManagedSignatures.ResponseMode != "observe" || after.Spec.Mode != "block" {
		t.Fatalf("switch lost settings: %+v", after.Spec.ManagedSignatures)
	}
	if len(after.Spec.ManagedSignatures.Exclusions) != 1 || after.Spec.ManagedSignatures.Exclusions[0] != 920100 || len(after.Spec.ManagedSignatures.ScopedExclusions) != 0 {
		t.Fatalf("switch kept or lost wrong exclusions: %+v", after.Spec.ManagedSignatures)
	}
	if after.RuleSetUpdate != nil || after.RuleSetRollback == nil || after.RuleSetRollback.FromVersion != "v4.30.0" || after.RuleSetRollback.ToVersion != "v4.32.0" {
		t.Fatalf("post-switch notice or rollback wrong: %+v / %+v", after.RuleSetUpdate, after.RuleSetRollback)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_switched"); n != 1 {
		t.Fatalf("policy.rule_set_switched audit rows = %d, want 1", n)
	}

	// One step back restores the old set and its previous settings.
	rolled := api.call("POST", fmt.Sprintf("/api/policies/%d/rule-set/rollback", id), map[string]any{"revision": after.Revision}, 200)
	if !strings.Contains(string(rolled), `"rolled_back":true`) {
		t.Fatalf("rollback response wrong: %s", rolled)
	}
	restored := readRuleSetPolicy(t, api, id)
	if restored.Spec.ManagedSignatures.SetID != oldSet.ID || len(restored.Spec.ManagedSignatures.Exclusions) != 2 || len(restored.Spec.ManagedSignatures.ScopedExclusions) != 1 {
		t.Fatalf("rollback did not restore the previous set and settings: %+v", restored.Spec.ManagedSignatures)
	}
	if restored.RuleSetUpdate == nil || restored.RuleSetRollback != nil {
		t.Fatalf("rollback notice state wrong: %+v / %+v", restored.RuleSetUpdate, restored.RuleSetRollback)
	}
	if n := adminAuditCount(t, a, "policy.rule_set_rolled_back"); n != 1 {
		t.Fatalf("policy.rule_set_rolled_back audit rows = %d, want 1", n)
	}
}

// TestPolicyRuleSetSwitchPreviewDroppedCategory pins that a category-scoped
// exception the target set no longer carries is reported in the switch
// preview and the switch answer, not dropped silently.
func TestPolicyRuleSetSwitchPreviewDroppedCategory(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "category", "REQUEST-999-OLD-CATEGORY.conf", `SecRule REQUEST_URI "@contains /old-category" "id:942999,phase:1,pass,msg:'Old category rule',severity:'CRITICAL',tag:'paranoia-level/1',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"`)
	input := policyInput{Spec: policySpecInput{
		Name: "Old category policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{},
		ManagedSignatures: managedSignatureOptions{
			SetID: oldSet.ID, Mode: "block", Paranoia: 2, Threshold: 5, BodyLimit: 1 << 20,
			ResponseMode: "observe", ResponseBodyLimit: 262144, OutboundThreshold: 4,
			ScopedExclusions: []signatureException{{RuleCategories: []string{"OLD CATEGORY"}, PathPrefix: "/search", Parameters: []string{"q"}}},
		},
	}, Applications: []policyAssignment{{SiteID: site}}}
	id := mustID(t, api.call("POST", "/api/policies", input, 200))

	var preview policyRuleSetPreview
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/rule-set-update", id), nil, 200), &preview); e != nil {
		t.Fatal(e)
	}
	if !preview.SwitchAvailable || len(preview.IncompatibleExclusions) != 1 {
		t.Fatalf("preview switch or dropped categories wrong: %+v", preview)
	}
	dropped := preview.IncompatibleExclusions[0]
	if dropped.RuleID != 0 || dropped.Category != "OLD CATEGORY" || dropped.PathPrefix != "/search" || len(dropped.Parameters) != 1 || dropped.Parameters[0] != "q" {
		t.Fatalf("preview dropped category entry = %+v", dropped)
	}

	before := readRuleSetPolicy(t, api, id)
	var switched struct {
		Switched bool                  `json:"switched"`
		Dropped  []policyExclusionDrop `json:"dropped_exclusions"`
	}
	if e := json.Unmarshal(api.call("POST", fmt.Sprintf("/api/policies/%d/rule-set/switch", id), map[string]any{"revision": before.Revision}, 200), &switched); e != nil {
		t.Fatal(e)
	}
	if !switched.Switched || len(switched.Dropped) != 1 || switched.Dropped[0].RuleID != 0 || switched.Dropped[0].Category != "OLD CATEGORY" {
		t.Fatalf("switch dropped categories wrong: %+v", switched)
	}
	after := readRuleSetPolicy(t, api, id)
	if len(after.Spec.ManagedSignatures.ScopedExclusions) != 0 {
		t.Fatalf("switch kept a category the new set does not carry: %+v", after.Spec.ManagedSignatures.ScopedExclusions)
	}
}

// TestPolicyRuleSetSwitchNewlyBlocked checks the new set finding an attack the
// old set no longer enforced.
func TestPolicyRuleSetSwitchNewlyBlocked(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	// The old set cannot enforce its anomaly score (949110 is removed), so a
	// recorded SQL injection request is newly blocked by the bundled set.
	oldSet := testPolicyRuleSet(t, a, "allow-all", "REQUEST-999-OLD-NOBLOCK.conf", "SecRuleRemoveById 949110\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Old no-block policy")
	evidence := `{"schema_version":1,"facts":{"path:":{"state":"present","values":["/search"]},"query:q":{"state":"present","values":["1' UNION SELECT password FROM users --"]}}}`
	if _, e := a.db.Exec(context.Background(), "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES('sql-evidence',now(),$1,now()+interval '1 hour',$2)", site, evidence); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(context.Background(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked,host,event_id) VALUES(now(),$1,'GET',200,1,'198.51.100.7',false,'bot.test','sql-evidence')", site); e != nil {
		t.Fatal(e)
	}
	var preview policyRuleSetPreview
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/rule-set-update", id), nil, 200), &preview); e != nil {
		t.Fatal(e)
	}
	if preview.RecordedTraffic == nil || preview.RecordedTraffic.NewlyBlocked != 1 {
		t.Fatalf("expected one newly blocked request, got %+v", preview.RecordedTraffic)
	}
}

func TestPolicyRuleSetCuratedNeedsReview(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "curated-source", "REQUEST-999-OLD-CURATED.conf", "SecRuleRemoveById 942100\n")
	var curated signatureSet
	body := map[string]any{"name": "Old curated", "source_set_id": oldSet.ID, "selected_rule_ids": []int{941100}}
	if e := json.Unmarshal(api.call("POST", "/api/signature-sets", body, 200), &curated); e != nil {
		t.Fatal(e)
	}
	id := testPolicyWithOldSet(t, api, site, curated, "Curated policy")
	view := readRuleSetPolicy(t, api, id)
	if view.RuleSetUpdate == nil || !view.RuleSetUpdate.Curated || !view.RuleSetUpdate.NeedsReview || view.RuleSetUpdate.SwitchAvailable || !strings.Contains(view.RuleSetUpdate.ReviewReason, "Curated sets need a review") {
		t.Fatalf("curated notice wrong: %+v", view.RuleSetUpdate)
	}
	var preview policyRuleSetPreview
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/rule-set-update", id), nil, 200), &preview); e != nil {
		t.Fatal(e)
	}
	if preview.SwitchAvailable || !preview.NeedsReview || !strings.Contains(preview.ReviewReason, "Curated") {
		t.Fatalf("curated preview wrong: %+v", preview)
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/rule-set/switch", id), map[string]any{"revision": view.Revision}, 409)
}

// TestPolicyRuleSetPreviewCapacity pins the bounded preview work slot: once
// every slot is occupied the preview refuses with 429 instead of compiling
// another pair of snapshots in the gateway process.
func TestPolicyRuleSetPreviewCapacity(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "capacity", "REQUEST-999-OLD-CAP.conf", "SecRuleRemoveById 942100\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Capacity policy")
	if got := cap(a.ruleSetPreviewWork); got != ruleSetPreviewWorkLimit {
		t.Fatalf("rule set preview concurrency limit = %d, want %d", got, ruleSetPreviewWorkLimit)
	}
	for i := 0; i < ruleSetPreviewWorkLimit; i++ {
		a.ruleSetPreviewWork <- struct{}{}
	}
	defer func() {
		for i := 0; i < ruleSetPreviewWorkLimit; i++ {
			<-a.ruleSetPreviewWork
		}
	}()
	body := api.call("GET", fmt.Sprintf("/api/policies/%d/rule-set-update", id), nil, 429)
	if !strings.Contains(string(body), "rule set preview capacity busy") {
		t.Fatalf("refusal body = %q, want rule set preview capacity busy", body)
	}
}

// TestPolicyRuleSetPreviewDoesNotLockPolicy proves the preview is a read: while
// another transaction holds the policy row lock the preview still answers 200
// instead of blocking on a write it should never issue.
func TestPolicyRuleSetPreviewDoesNotLockPolicy(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "nolock", "REQUEST-999-OLD-LOCK.conf", "SecRuleRemoveById 942100\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "No lock policy")
	ctx := context.Background()
	lockTx, e := a.db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := lockTx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			t.Error("rollback lock transaction:", e)
		}
	}()
	if _, e = lockTx.Exec(ctx, "UPDATE policies SET spec=spec WHERE id=$1", id); e != nil {
		t.Fatal(e)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(reqCtx, "GET", api.base+fmt.Sprintf("/api/policies/%d/rule-set-update", id), nil)
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("X-Requested-With", "aegis-waf")
	req.Header.Set("X-CSRF-Token", api.csrf)
	res, e := api.client.Do(req)
	if e != nil {
		t.Fatalf("preview blocked on the policy row lock: %v", e)
	}
	defer func() {
		if e := res.Body.Close(); e != nil {
			t.Error(e)
		}
	}()
	if res.StatusCode != 200 {
		t.Fatalf("preview status = %d, want 200", res.StatusCode)
	}
}
