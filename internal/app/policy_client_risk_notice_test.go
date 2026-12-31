package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
)

type clientRiskNoticePolicy struct {
	ID               int64      `json:"id"`
	Revision         int64      `json:"revision"`
	Spec             policySpec `json:"spec"`
	ClientRiskNotice bool       `json:"client_risk_zero_weights_notice"`
}

func clientRiskNoticeFixture(t *testing.T) (Config, *App, *httptest.Server, testAPI) {
	t.Helper()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	return cfg, a, s, owner
}

// saveFiveKeyClientRiskPolicy saves a policy the way the earlier five-field
// editor did: a client_risk.weights object with only the five original keys,
// so trap_path and canary_trip decode as zero.
func saveFiveKeyClientRiskPolicy(t *testing.T, api testAPI, name string) int64 {
	t.Helper()
	body := fmt.Sprintf(`{"spec":{"name":%q,"mode":"observe","requests_per_second":20,"burst":60,"site_requests_per_second":1000,"site_burst":2000,"groups":[],"client_risk":{"mode":"observe","weights":{"managed_rule_hit":2,"scanner_path":1,"upstream_4xx":1,"challenge_failure":8,"rate_denial":1},"half_life_s":3600,"thresholds":{"log":11,"challenge":26,"block":51,"long_block":101},"block_minutes":12,"escalation_factor":3}},"applications":[]}`, name)
	return mustID(t, []byte(rawCall(api, "POST", "/api/policies", body, 200)))
}

func readClientRiskNoticePolicy(t *testing.T, api testAPI, id int64) clientRiskNoticePolicy {
	t.Helper()
	var rows []clientRiskNoticePolicy
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	for _, row := range rows {
		if row.ID == id {
			return row
		}
	}
	t.Fatalf("policy %d missing from GET /api/policies", id)
	return clientRiskNoticePolicy{}
}

func storedPolicySpecText(t *testing.T, a *App, id int64) string {
	t.Helper()
	var raw string
	if e := a.db.QueryRow(context.Background(), "SELECT spec::text FROM policies WHERE id=$1", id).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	return raw
}

// TestClientRiskZeroWeightsNoticeAndKeepOff covers a policy saved with the
// five-key weights object: the notice appears, Keep them off leaves the stored
// policy and its revision untouched, and the remembered choice hides the
// notice for another administrator and after a restart.
func TestClientRiskZeroWeightsNoticeAndKeepOff(t *testing.T) {
	t.Parallel()
	cfg, a, s, owner := clientRiskNoticeFixture(t)
	id := saveFiveKeyClientRiskPolicy(t, owner, "Five key policy")

	row := readClientRiskNoticePolicy(t, owner, id)
	if row.Revision != 1 || row.Spec.ClientRisk == nil || row.Spec.ClientRisk.Weights == nil {
		t.Fatalf("five-key save did not store normalized settings: %+v", row)
	}
	if row.Spec.ClientRisk.Weights.TrapPath != 0 || row.Spec.ClientRisk.Weights.CanaryTrip != 0 {
		t.Fatalf("five-key save did not store zero deception weights: %+v", row.Spec.ClientRisk.Weights)
	}
	if !row.ClientRiskNotice {
		t.Fatal("policy saved with zero trap_path and canary_trip must show the notice")
	}
	rawBefore := storedPolicySpecText(t, a, id)
	path := fmt.Sprintf("/api/policies/%d/client-risk-zero-weights/keep-off", id)

	// A stale revision is refused, and a policy without both zeros has no notice to decide.
	owner.call("POST", path, map[string]any{"revision": 99}, 409)
	other := mustID(t, owner.call("POST", "/api/policies", adminTestPolicy("Not zeroed"), 200))
	owner.call("POST", fmt.Sprintf("/api/policies/%d/client-risk-zero-weights/keep-off", other), map[string]any{"revision": 1}, 409)
	owner.call("POST", "/api/policies/999999/client-risk-zero-weights/keep-off", map[string]any{"revision": 1}, 404)

	if body := string(owner.call("POST", path, map[string]any{"revision": 1}, 200)); body != "{\"kept_off\":true}\n" {
		t.Fatalf("keep-off response = %q", body)
	}
	if got := storedPolicySpecText(t, a, id); got != rawBefore {
		t.Fatal("keep-off changed the stored policy spec")
	}
	if got := readClientRiskNoticePolicy(t, owner, id); got.Revision != 1 || got.ClientRiskNotice {
		t.Fatalf("keep-off must leave revision at 1 and hide the notice: %+v", got)
	}
	if n := adminAuditCount(t, a, "policy.client_risk_zero_kept"); n != 1 {
		t.Fatalf("policy.client_risk_zero_kept audit rows = %d, want 1", n)
	}

	// Another administrator sees the remembered choice.
	owner.call("POST", "/api/administrators", map[string]string{"username": "second-admin", "password": adminOperatorPW, "role": "operator"}, 201)
	second := adminClient(t, s)
	second.csrf = adminScopeCSRF(t, adminLogin(t, second, "second-admin", adminOperatorPW))
	if got := readClientRiskNoticePolicy(t, second, id); got.ClientRiskNotice || got.Revision != 1 {
		t.Fatalf("another administrator saw the notice again: %+v", got)
	}
	// A read-only administrator cannot record the choice.
	owner.call("POST", "/api/administrators", map[string]string{"username": "notice-viewer", "password": adminViewerPW, "role": "read_only"}, 201)
	viewer := adminClient(t, s)
	viewer.csrf = adminScopeCSRF(t, adminLogin(t, viewer, "notice-viewer", adminViewerPW))
	viewer.call("POST", path, map[string]any{"revision": 1}, 403)

	// A fresh replica against the same database behaves like a restart.
	restarted := newTestReplica(t, cfg)
	restartedServer := httptest.NewServer(restarted.Management())
	t.Cleanup(restartedServer.Close)
	afterRestart := adminClient(t, restartedServer)
	afterRestart.csrf = adminScopeCSRF(t, adminLogin(t, afterRestart, "second-admin", adminOperatorPW))
	if got := readClientRiskNoticePolicy(t, afterRestart, id); got.ClientRiskNotice || got.Revision != 1 {
		t.Fatalf("notice returned after restart: %+v", got)
	}
	if got := storedPolicySpecText(t, restarted, id); got != rawBefore {
		t.Fatal("restart changed the stored policy spec")
	}
	if n := adminAuditCount(t, restarted, "policy.saved"); n != 2 {
		t.Fatalf("policy.saved audit rows after keep-off and restart = %d, want 2 (the two created policies)", n)
	}
}

// TestClientRiskZeroWeightsRestoreDefaultsThroughNormalSave covers the other
// choice: Restore defaults changes only the two weights through the ordinary
// policy save, with its revision bump, history row and policy.saved audit.
func TestClientRiskZeroWeightsRestoreDefaultsThroughNormalSave(t *testing.T) {
	t.Parallel()
	_, a, _, owner := clientRiskNoticeFixture(t)
	id := saveFiveKeyClientRiskPolicy(t, owner, "Restore defaults policy")
	row := readClientRiskNoticePolicy(t, owner, id)
	if !row.ClientRiskNotice {
		t.Fatal("notice missing before restore")
	}
	// Read the exact spec through the list response so the normal save accepts
	// the complete object unchanged apart from the two weights.
	var listed []struct {
		ID           int64              `json:"id"`
		Revision     int64              `json:"revision"`
		Spec         map[string]any     `json:"spec"`
		Applications []policyAssignment `json:"applications"`
	}
	if e := json.Unmarshal(owner.call("GET", "/api/policies", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	var policy struct {
		Revision     int64
		Spec         map[string]any
		Applications []policyAssignment
	}
	found := false
	for _, item := range listed {
		if item.ID == id {
			policy.Revision, policy.Spec, policy.Applications = item.Revision, item.Spec, item.Applications
			found = true
			break
		}
	}
	if !found {
		t.Fatal("policy missing from listing")
	}
	risk, ok := policy.Spec["client_risk"].(map[string]any)
	if !ok {
		t.Fatal("policy listing has no client_risk object")
	}
	weights, ok := risk["weights"].(map[string]any)
	if !ok {
		t.Fatal("policy listing has no client_risk weights")
	}
	weights["trap_path"] = 8
	weights["canary_trip"] = 100

	body := map[string]any{"revision": policy.Revision, "spec": policy.Spec, "applications": policy.Applications}
	owner.call("PUT", fmt.Sprintf("/api/policies/%d", id), body, 200)

	restored := readClientRiskNoticePolicy(t, owner, id)
	if restored.Revision != 2 || restored.ClientRiskNotice {
		t.Fatalf("restore did not bump revision and clear the notice: %+v", restored)
	}
	got := restored.Spec.ClientRisk
	if got == nil || got.Weights == nil {
		t.Fatal("restored policy lost client_risk settings")
	}
	if got.Weights.TrapPath != 8 || got.Weights.CanaryTrip != 100 || got.Weights.ManagedRuleHit != 2 || got.Weights.ChallengeFailure != 8 {
		t.Fatalf("restore changed the wrong weights: %+v", got.Weights)
	}
	if got.HalfLifeS != 3600 || got.BlockMinutes != 12 || got.EscalationFactor != 3 || got.Thresholds == nil || got.Thresholds.Log != 11 || got.Thresholds.LongBlock != 101 {
		t.Fatalf("restore changed unrelated client-risk settings: %+v", got)
	}
	if n := adminAuditCount(t, a, "policy.saved"); n != 2 {
		t.Fatalf("policy.saved audit rows = %d, want 2", n)
	}
	var history []struct {
		Revision int64  `json:"revision"`
		Actor    string `json:"actor"`
	}
	if e := json.Unmarshal(owner.call("GET", fmt.Sprintf("/api/policies/%d/history", id), nil, 200), &history); e != nil || len(history) != 2 || history[0].Revision != 2 || history[0].Actor != "owner-admin" {
		t.Fatalf("history rows = %+v, err %v", history, e)
	}
	var choice, decidedBy string
	if e := a.db.QueryRow(context.Background(), "SELECT choice,decided_by FROM policy_notice_decisions WHERE policy_id=$1 AND notice=$2", id, policyNoticeClientRiskZeroWeights).Scan(&choice, &decidedBy); e != nil || choice != "restore_defaults" || decidedBy != "owner-admin" {
		t.Fatalf("remembered restore choice = %q by %q, err %v", choice, decidedBy, e)
	}
	// The notice is remembered: a later rollback to the zero-weight revision
	// does not bring it back.
	owner.call("POST", fmt.Sprintf("/api/policies/%d/rollback", id), map[string]any{"revision": 2, "target_revision": 1}, 200)
	if afterRollback := readClientRiskNoticePolicy(t, owner, id); afterRollback.ClientRiskNotice {
		t.Fatal("remembered choice did not survive a rollback to the zero-weight revision")
	}
}

// TestClientRiskZeroWeightsUpgradeLeavesPoliciesUnchanged simulates an upgrade
// from the previous schema: the new schema version only adds the decision
// table, and every stored policy spec and revision stays exactly as it was.
func TestClientRiskZeroWeightsUpgradeLeavesPoliciesUnchanged(t *testing.T) {
	t.Parallel()
	_, a, _, owner := clientRiskNoticeFixture(t)
	id := saveFiveKeyClientRiskPolicy(t, owner, "Stored before upgrade")
	ctx := context.Background()
	type snapshot struct {
		id       int64
		revision int64
		spec     string
	}
	readSnapshots := func() []snapshot {
		rows, e := a.db.Query(ctx, "SELECT id,revision,spec::text FROM policies ORDER BY id")
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		var out []snapshot
		for rows.Next() {
			var s snapshot
			if e := rows.Scan(&s.id, &s.revision, &s.spec); e != nil {
				t.Fatal(e)
			}
			out = append(out, s)
		}
		if e := rows.Err(); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := readSnapshots()
	auditsBefore := adminAuditCount(t, a, "policy.saved")
	var revisionsBefore int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM policy_revisions").Scan(&revisionsBefore); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "DROP TABLE policy_notice_decisions; DELETE FROM schema_version WHERE version=49"); e != nil {
		t.Fatal(e)
	}
	if e := a.initialize(ctx); e != nil {
		t.Fatal("upgrade initialize failed", e)
	}
	after := readSnapshots()
	if len(after) != len(before) {
		t.Fatalf("policy count changed on upgrade: %d -> %d", len(before), len(after))
	}
	for i := range before {
		if after[i] != before[i] {
			t.Fatalf("policy changed on upgrade: %+v -> %+v", before[i], after[i])
		}
	}
	if n := adminAuditCount(t, a, "policy.saved"); n != auditsBefore {
		t.Fatalf("upgrade produced policy.saved audit rows: %d -> %d", auditsBefore, n)
	}
	var revisionsAfter, version int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM policy_revisions").Scan(&revisionsAfter); e != nil || revisionsAfter != revisionsBefore {
		t.Fatalf("upgrade changed policy history: %d -> %d, err %v", revisionsBefore, revisionsAfter, e)
	}
	if e := a.db.QueryRow(ctx, "SELECT max(version) FROM schema_version").Scan(&version); e != nil || version != 75 {
		t.Fatalf("schema version = %d, err %v; want 75", version, e)
	}
	if row := readClientRiskNoticePolicy(t, owner, id); !row.ClientRiskNotice {
		t.Fatal("upgrade must leave the stored zero weights flagged for the operator's choice")
	}
}
