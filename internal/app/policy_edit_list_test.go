package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// policyEditListFixture creates one policy with managed signatures so batch
// edits can change several spec fields in one request.
func policyEditListFixture(t *testing.T) (testAPI, boundaryClient, int64) {
	t.Helper()
	_, api, session, site := refusalFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	input := policyInput{Spec: policySpecInput{
		Name: "Batch edit policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60,
		SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 2, Threshold: 5, BodyLimit: 65536},
		Groups:            []policyGroupInput{},
	}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	id := mustID(t, api.call("POST", "/api/policies", input, 200))
	return api, session, id
}

func TestPolicyNamedEditListAppliesTogether(t *testing.T) {
	t.Parallel()
	api, _, id := policyEditListFixture(t)
	path := fmt.Sprintf("/api/policies/%d/edits", id)
	row := findRoundTripPolicy(t, readPolicyList(t, api), id)
	body := map[string]any{"revision": row.Revision, "edits": []any{
		map[string]any{"kind": "set_enforcement_mode", "mode": "block"},
		map[string]any{"kind": "set_paranoia_level", "value": 3},
		map[string]any{"kind": "set_detection_pack", "enabled": true},
	}}
	response := api.call("POST", path, body, 200)
	var result policyEditResponse
	if e := json.Unmarshal(response, &result); e != nil {
		t.Fatal(e)
	}
	if result.ID != id || result.Revision != row.Revision+1 {
		t.Fatalf("batch edit response = %+v, want id %d revision %d", result, id, row.Revision+1)
	}
	if strings.Join(result.Changed, ",") != "managed_signatures,mode" {
		t.Fatalf("batch edit changed = %v", result.Changed)
	}
	next := findRoundTripPolicy(t, readPolicyList(t, api), id)
	var spec policySpec
	if e := json.Unmarshal(next.Spec, &spec); e != nil {
		t.Fatal(e)
	}
	if next.Revision != row.Revision+1 || spec.Mode != "block" || spec.ManagedSignatures.Mode != "block" || spec.ManagedSignatures.Paranoia != 3 || !spec.ManagedSignatures.DetectionPack {
		t.Fatalf("batch edit stored revision=%d spec=%+v", next.Revision, spec)
	}
}

func TestPolicyNamedEditListIsAtomicAndBounded(t *testing.T) {
	t.Parallel()
	api, _, id := policyEditListFixture(t)
	path := fmt.Sprintf("/api/policies/%d/edits", id)
	row := findRoundTripPolicy(t, readPolicyList(t, api), id)
	bad := map[string]any{"revision": row.Revision, "edits": []any{
		map[string]any{"kind": "set_mode", "mode": "observe"},
		map[string]any{"kind": "set_paranoia_level", "value": 9},
	}}
	raw := api.call("POST", path, bad, 400)
	refusal := decodeRefusalBody(t, string(raw))
	if refusal.Code != codeOutOfRange || refusal.Field != "edits[1].value" || refusal.Received != float64(9) || refusal.Limit == nil || refusal.Limit.Maximum != float64(4) {
		t.Fatalf("batch refusal = %+v", refusal)
	}
	if after := findRoundTripPolicy(t, readPolicyList(t, api), id); after.Revision != row.Revision {
		t.Fatalf("refused batch changed revision to %d", after.Revision)
	}

	singleBad := map[string]any{"revision": row.Revision, "edits": []any{
		map[string]any{"kind": "set_paranoia_level", "value": 9},
	}}
	if refusal = decodeRefusalBody(t, string(api.call("POST", path, singleBad, 400))); refusal.Field != "edits[0].value" {
		t.Fatalf("single list refusal field = %q", refusal.Field)
	}

	tooMany := make([]any, maxPolicyEdits+1)
	for n := range tooMany {
		tooMany[n] = map[string]any{"kind": "set_mode", "mode": "observe"}
	}
	over := decodeRefusalBody(t, string(api.call("POST", path, map[string]any{"revision": row.Revision, "edits": tooMany}, 400)))
	if over.Code != codeTooMany || over.Field != "edits" || over.Limit == nil || over.Limit.Maximum != float64(maxPolicyEdits) || over.Limit.Unit != "edits" {
		t.Fatalf("too many edits refusal = %+v", over)
	}

	both := decodeRefusalBody(t, string(api.call("POST", path, map[string]any{
		"revision": row.Revision,
		"edit":     map[string]any{"kind": "set_mode", "mode": "observe"},
		"edits":    []any{map[string]any{"kind": "set_mode", "mode": "observe"}},
	}, 400)))
	if both.Code != codeInvalidValue || both.Field != "edits" {
		t.Fatalf("both edit and edits refusal = %+v", both)
	}
	empty := decodeRefusalBody(t, string(api.call("POST", path, map[string]any{"revision": row.Revision, "edits": []any{}}, 400)))
	if empty.Code != codeInvalidValue || empty.Field != "edits" {
		t.Fatalf("empty edits refusal = %+v", empty)
	}
	missing := decodeRefusalBody(t, string(api.call("POST", path, map[string]any{"revision": row.Revision}, 400)))
	if missing.Code != codeMissingField || missing.Field != "edit" {
		t.Fatalf("missing edit refusal = %+v", missing)
	}
	if after := findRoundTripPolicy(t, readPolicyList(t, api), id); after.Revision != row.Revision {
		t.Fatalf("refused bodies changed revision to %d", after.Revision)
	}
}

func TestPolicyNamedEditListMCP(t *testing.T) {
	t.Parallel()
	_, session, id := policyEditListFixture(t)
	path := fmt.Sprintf("/api/policies/%d/edits", id)
	edit := map[string]any{"revision": 1, "edits": []any{
		map[string]any{"kind": "set_mode", "mode": "block"},
		map[string]any{"kind": "set_paranoia_level", "value": 4},
	}}
	simulate := map[string]any{
		"method": "POST", "path": path, "input": edit,
		"test_payloads": []any{map[string]any{"host": "refusal.test", "path": "/", "expected": "allow"}},
	}
	text, isErr := session.call("simulate_rule_impact", simulate)
	if isErr {
		t.Fatalf("batch simulation refused: %s", text)
	}
	var receipt struct {
		ID       string `json:"simulation_id"`
		Eligible bool   `json:"eligible_for_enforcement"`
	}
	if e := json.Unmarshal([]byte(text), &receipt); e != nil || !receipt.Eligible || receipt.ID == "" {
		t.Fatalf("batch simulation receipt: %v %s", e, text)
	}
	text, isErr = session.call("edit_policy", map[string]any{"id": id, "input": edit, "simulation_id": receipt.ID})
	if isErr {
		t.Fatalf("batch edit_policy refused: %s", text)
	}
	var result policyEditResponse
	if e := json.Unmarshal([]byte(text), &result); e != nil || result.Revision != 2 || strings.Join(result.Changed, ",") != "managed_signatures,mode" {
		t.Fatalf("batch edit_policy answer = %s (%v)", text, e)
	}
}
