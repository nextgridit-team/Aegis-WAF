package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// Named policy edits (issue #613): a caller names only the change and its
// base revision; the stored policy is rebuilt and saved through the full-save
// code path, and every other field keeps its stored value.

// fullPolicySpec builds one policy with every policySpec input field set, so
// an edit test can prove no untouched field was lost or rewritten.
func fullPolicySpec(t *testing.T, a *App, setID string, rule1 int64) policySpecInput {
	t.Helper()
	var communityRule int64
	if e := a.db.QueryRow(context.Background(), "SELECT id FROM rule_catalog WHERE available ORDER BY id LIMIT 1").Scan(&communityRule); e != nil {
		t.Fatalf("catalogue rule: %v", e)
	}
	return policySpecInput{
		Name: "Named edits full policy", Description: "Every field set for edit tests.",
		Mode: "observe", FloodEnabled: true, BotEnabled: true, BlockEmptyUA: true,
		RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		ConnectionLimits: &connectionLimitSettings{Enabled: true, MaxConcurrent: 30, MaxPerClient: 5, MaxDurationSeconds: 300, IdleTimeoutSeconds: 45},
		Community:        &policyCommunityInput{Enabled: true, Mode: "inherit", UpdateMode: "pinned", RuleIDs: []int64{communityRule}, Technologies: []string{"php"}},
		ClientRisk: &clientRiskSettings{
			Mode:             "observe",
			Weights:          &clientRiskWeights{ManagedRuleHit: 2, ScannerPath: 1, Upstream4xx: 1, ChallengeFailure: 8, RateDenial: 1, TrapPath: 8, CanaryTrip: 100},
			HalfLifeS:        1800,
			Thresholds:       &clientRiskThresholds{Log: 10, Challenge: 25, Block: 50, LongBlock: 100},
			BlockMinutes:     10,
			EscalationFactor: 2,
		},
		FieldLearning: &fieldLearningSettings{Mode: "observe"},
		Deception:     &deceptionSettingsInput{Traps: []trapRuleInput{{Method: "GET", PathPattern: "/.env", Match: "prefix"}}, DecoyResponse: "not_found"},
		DeceptionActions: &deceptionActionSettings{
			DivertUpstream: "https://example.com/decoy", DivertSeconds: 30, TarpitSeconds: 10,
			TarpitMaxConcurrent: 8, TarpitMaxPerClient: 2, DecoyBytes: 512,
		},
		BotChallenge: botChallengeSettings{Enabled: true, Threshold: 60, ClearanceMinutes: 30, RequestsPerSecond: 25, Burst: 50, VerifiedCrawlerMode: "signal"},
		NetworkAccess: networkAccessSettings{
			BlockCIDRs: []string{"203.0.113.0/24"}, AllowCIDRs: []string{"198.51.100.0/24"},
			AllowScope: "all", GeoMode: "off", GeoStrategy: "allow_selected", UnknownCountry: "block", Countries: []string{"US"},
		},
		ManagedSignatures: managedSignatureOptions{
			SetID: setID, Mode: "observe", Paranoia: 2, Threshold: 5, BodyLimit: 65536, BodyLimitAction: "reject",
			ResponseMode: "observe", ResponseBodyLimit: 262144, ResponseBodyLimitAction: "reject",
			OutboundThreshold: 4, ArgumentLimit: 1000, AllowedMethods: []string{"GET", "POST"},
			AllowedContentTypes: []string{"application/json"}, StreamWindowBytes: 8192,
			ScopedExclusions: []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", Parameters: []string{"q"}}},
			DecodeInspection: "on", ProseConfirmation: "on", ProseDecoded: "on", ProseStructured: "on",
			GraphQLConfirmation: "on", MarkupConfirmation: "on", UploadNames: "on", ImageConfirmation: "on",
			TemplateConfirmation: "on", ODataConfirmation: "on", DomainConfirmation: "on",
			ApplicationPresets: []string{"wordpress"}, Declarations: "on", DeclarationContentTypes: []string{"markdown", "rich-text"},
			SAMLConfirmation: "on", XMLMediaTypes: "on", TextMediaTypes: "on", HeaderInspection: "on", PathInspection: "on",
			XMLInspection: "on", XMLInspectionStrict: "on", Exclusions: []int{920100},
		},
		EndpointRates: []endpointRateRuleInput{{PathPattern: "/login", Match: "prefix", RequestsPerSecond: 5, Burst: 10, Scope: "per-client"}},
		Groups:        []policyGroupInput{{Name: "Scoped rules", PathPrefix: "/api/", Methods: []string{"GET", "POST"}, RuleIDs: []int64{rule1}}},
	}
}

// flattenPolicyJSON renders a JSON value as leaf paths to string values.
func flattenPolicyJSON(value any, prefix string, out map[string]string) {
	switch v := value.(type) {
	case map[string]any:
		if len(v) == 0 {
			out[prefix] = "{}"
			return
		}
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			next := key
			if prefix != "" {
				next = prefix + "." + key
			}
			flattenPolicyJSON(v[key], next, out)
		}
	case []any:
		if len(v) == 0 {
			out[prefix+"[]"] = "[]"
			return
		}
		for n, item := range v {
			flattenPolicyJSON(item, fmt.Sprintf("%s[%d]", prefix, n), out)
		}
	default:
		out[prefix] = fmt.Sprintf("%v", v)
	}
}

func policyLeaves(t *testing.T, raw json.RawMessage) map[string]string {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var value any
	if e := decoder.Decode(&value); e != nil {
		t.Fatal(e)
	}
	out := map[string]string{}
	flattenPolicyJSON(value, "", out)
	return out
}

// policyEditResponse is the POST /api/policies/{id}/edits answer.
type policyEditResponse struct {
	ID       int64    `json:"id"`
	Revision int64    `json:"revision"`
	Changed  []string `json:"changed"`
}

func policyFullDiff(before, after map[string]string) []string {
	changed := []string{}
	for key, value := range after {
		if before[key] != value {
			changed = append(changed, key)
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	return changed
}

// policyEditExpectation declares which part of the stored spec may change
// and verifies the named target took effect.
type policyEditExpectation struct {
	prefix   string
	prefixes []string
	changed  []string
	check    func(t *testing.T, spec policySpec)
}

func runPolicyEdit(t *testing.T, api testAPI, id int64, edit map[string]any, want policyEditExpectation) {
	t.Helper()
	row := findRoundTripPolicy(t, readPolicyList(t, api), id)
	before := policyLeaves(t, row.Spec)
	response := api.call("POST", fmt.Sprintf("/api/policies/%d/edits", id), map[string]any{"revision": row.Revision, "edit": edit}, 200)
	var result map[string]json.RawMessage
	if e := json.Unmarshal(response, &result); e != nil {
		t.Fatal(e)
	}
	if len(result) != 3 || result["id"] == nil || result["revision"] == nil || result["changed"] == nil {
		t.Fatalf("edit response should carry only id, revision and changed: %s", response)
	}
	var parsed policyEditResponse
	if e := json.Unmarshal(response, &parsed); e != nil {
		t.Fatal(e)
	}
	if parsed.ID != id || parsed.Revision != row.Revision+1 {
		t.Fatalf("edit response = %+v, want id %d revision %d", parsed, id, row.Revision+1)
	}
	if fmt.Sprint(parsed.Changed) != fmt.Sprint(want.changed) {
		t.Fatalf("changed = %v, want %v", parsed.Changed, want.changed)
	}
	next := findRoundTripPolicy(t, readPolicyList(t, api), id)
	if next.Revision != row.Revision+1 {
		t.Fatalf("stored revision = %d, want %d", next.Revision, row.Revision+1)
	}
	if string(mustJSON(t, next.Applications)) != string(mustJSON(t, row.Applications)) {
		t.Fatalf("edit changed assignments: %v -> %v", row.Applications, next.Applications)
	}
	diff := policyFullDiff(before, policyLeaves(t, next.Spec))
	allowed := want.prefixes
	if len(allowed) == 0 {
		allowed = []string{want.prefix}
	}
	for _, path := range diff {
		if !editPathAllowed(path, allowed) {
			t.Fatalf("edit %v changed %q outside %v", edit, path, allowed)
		}
	}
	var spec policySpec
	if e := json.Unmarshal(next.Spec, &spec); e != nil {
		t.Fatal(e)
	}
	want.check(t, spec)
}

// editPathAllowed reports whether one changed leaf path lies under one of the
// prefixes an edit may change.
func editPathAllowed(path string, allowed []string) bool {
	for _, prefix := range allowed {
		if path == prefix || strings.HasPrefix(path, prefix+".") || strings.HasPrefix(path, prefix+"[") {
			return true
		}
	}
	return false
}

func TestPolicyNamedEditsPreserveEveryOtherField(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	createRule := func(suffix string) int64 {
		t.Helper()
		spec := probeRule("path", "", "equals", "/edit-"+suffix)
		spec.Scope.SiteID = site
		return mustID(t, api.call("POST", "/api/rules", spec, 200))
	}
	rule1, rule2 := createRule("one"), createRule("two")
	full := fullPolicySpec(t, a, set.ID, rule1)
	input := policyInput{Spec: full, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	id := mustID(t, api.call("POST", "/api/policies", input, 200))
	path := fmt.Sprintf("/api/policies/%d/edits", id)

	row := findRoundTripPolicy(t, readPolicyList(t, api), id)
	var stored map[string]json.RawMessage
	if e := json.Unmarshal(row.Spec, &stored); e != nil {
		t.Fatal(e)
	}
	for _, field := range []string{
		"connection_limits", "community_mitigations", "client_risk", "field_learning", "deception",
		"deception_actions", "bot_challenge", "network_access", "managed_signatures", "endpoint_rates",
		"name", "description", "mode", "flood_enabled", "bot_enabled", "block_empty_user_agent",
		"requests_per_second", "burst", "site_requests_per_second", "site_burst", "groups",
	} {
		if _, ok := stored[field]; !ok {
			t.Fatalf("full policy fixture lacks top-level spec field %q", field)
		}
	}

	exclusion := map[string]any{"rule_ids": []int{920120}, "path_prefix": "/upload", "parameters": []string{"file"}, "client_cidrs": []string{"192.0.2.0/24"}}
	runPolicyEdit(t, api, id, map[string]any{"kind": "add_scoped_exclusion", "scoped_exclusion": exclusion}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			entries := spec.ManagedSignatures.ScopedExclusions
			if len(entries) != 2 || len(entries[1].RuleIDs) != 1 || entries[1].RuleIDs[0] != 920120 || entries[1].PathPrefix != "/upload" {
				t.Fatalf("scoped exclusion not added: %+v", entries)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "remove_scoped_exclusion", "scoped_exclusion": exclusion}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			entries := spec.ManagedSignatures.ScopedExclusions
			if len(entries) != 1 || entries[0].RuleIDs[0] != 942100 {
				t.Fatalf("scoped exclusion not removed: %+v", entries)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold", "value": 4}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			if spec.ManagedSignatures.Threshold != 4 || spec.ManagedSignatures.OutboundThreshold != 4 {
				t.Fatalf("inbound threshold = %d/%d", spec.ManagedSignatures.Threshold, spec.ManagedSignatures.OutboundThreshold)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_threshold", "threshold": "outbound_threshold", "value": 3}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			if spec.ManagedSignatures.Threshold != 4 || spec.ManagedSignatures.OutboundThreshold != 3 {
				t.Fatalf("outbound threshold = %d/%d", spec.ManagedSignatures.Threshold, spec.ManagedSignatures.OutboundThreshold)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_mode", "mode": "block"}, policyEditExpectation{
		prefix: "mode", changed: []string{"mode"},
		check: func(t *testing.T, spec policySpec) {
			if spec.Mode != "block" {
				t.Fatalf("mode = %q", spec.Mode)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_signature_mode", "mode": "block"}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			if spec.ManagedSignatures.Mode != "block" || spec.Mode != "block" {
				t.Fatalf("signature mode = %q, policy mode = %q", spec.ManagedSignatures.Mode, spec.Mode)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_enforcement_mode", "mode": "observe"}, policyEditExpectation{
		prefixes: []string{"mode", "managed_signatures"}, changed: []string{"managed_signatures", "mode"},
		check: func(t *testing.T, spec policySpec) {
			if spec.Mode != "observe" || spec.ManagedSignatures.Mode != "observe" {
				t.Fatalf("enforcement modes = %q/%q", spec.Mode, spec.ManagedSignatures.Mode)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_paranoia_level", "value": 3}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			if spec.ManagedSignatures.Paranoia != 3 {
				t.Fatalf("paranoia = %d", spec.ManagedSignatures.Paranoia)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_body_limit", "value": 131072, "action": "process_partial"}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			if spec.ManagedSignatures.BodyLimit != 131072 || spec.ManagedSignatures.BodyLimitAction != "process_partial" {
				t.Fatalf("body limit = %d %q", spec.ManagedSignatures.BodyLimit, spec.ManagedSignatures.BodyLimitAction)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_flood_limits", "requests_per_second": 25, "burst": 75, "site_requests_per_second": 1500, "site_burst": 2500}, policyEditExpectation{
		prefixes: []string{"requests_per_second", "burst", "site_requests_per_second", "site_burst"},
		changed:  []string{"burst", "requests_per_second", "site_burst", "site_requests_per_second"},
		check: func(t *testing.T, spec policySpec) {
			if spec.RequestsPerSecond != 25 || spec.Burst != 75 || spec.SiteRequestsPerSecond != 1500 || spec.SiteBurst != 2500 {
				t.Fatalf("flood limits = %d/%d/%d/%d", spec.RequestsPerSecond, spec.Burst, spec.SiteRequestsPerSecond, spec.SiteBurst)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_detection_pack", "enabled": true}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			if !spec.ManagedSignatures.DetectionPack {
				t.Fatal("detection pack not enabled")
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "add_rule", "group": "Scoped rules", "rule_id": rule2}, policyEditExpectation{
		prefix: "groups", changed: []string{"groups"},
		check: func(t *testing.T, spec policySpec) {
			ids := groupRuleIDs(spec.Groups[0])
			if len(ids) != 2 || ids[0] != rule1 || ids[1] != rule2 {
				t.Fatalf("group rules after add = %v", ids)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "remove_rule", "group": "Scoped rules", "rule_id": rule1}, policyEditExpectation{
		prefix: "groups", changed: []string{"groups"},
		check: func(t *testing.T, spec policySpec) {
			ids := groupRuleIDs(spec.Groups[0])
			if len(ids) != 1 || ids[0] != rule2 {
				t.Fatalf("group rules after remove = %v", ids)
			}
		},
	})
	// Removing the last rule must empty the group, not resurrect it from the
	// read-only expanded rules echo.
	runPolicyEdit(t, api, id, map[string]any{"kind": "remove_rule", "group": "Scoped rules", "rule_id": rule2}, policyEditExpectation{
		prefix: "groups", changed: []string{"groups"},
		check: func(t *testing.T, spec policySpec) {
			if len(groupRuleIDs(spec.Groups[0])) != 0 {
				t.Fatalf("group rules after removing last = %v", groupRuleIDs(spec.Groups[0]))
			}
		},
	})
	// An edit that sets the current value still saves a revision and reports
	// an empty change list.
	runPolicyEdit(t, api, id, map[string]any{"kind": "set_mode", "mode": "observe"}, policyEditExpectation{
		prefix: "mode", changed: []string{},
		check: func(t *testing.T, spec policySpec) {
			if spec.Mode != "observe" {
				t.Fatalf("mode = %q", spec.Mode)
			}
		},
	})

	// Stale and invalid edits are refused without storing a revision.
	current := findRoundTripPolicy(t, readPolicyList(t, api), id)
	api.call("POST", path, map[string]any{"revision": current.Revision - 1, "edit": map[string]any{"kind": "set_mode", "mode": "observe"}}, 409)
	if after := findRoundTripPolicy(t, readPolicyList(t, api), id); after.Revision != current.Revision {
		t.Fatalf("stale edit changed revision to %d", after.Revision)
	}
	for name, body := range map[string]any{
		"unknown kind":       map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "rename"}},
		"signature mode":     map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_signature_mode", "mode": "enabled"}},
		"enforcement mode":   map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_enforcement_mode"}},
		"paranoia range":     map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_paranoia_level", "value": 5}},
		"paranoia missing":   map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_paranoia_level"}},
		"body limit range":   map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_body_limit", "value": 1024}},
		"body limit action":  map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_body_limit", "action": "drop"}},
		"body limit neither": map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_body_limit"}},
		"flood limit range":  map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_flood_limits", "requests_per_second": 1000000}},
		"flood burst below":  map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_flood_limits", "requests_per_second": 100}},
		"flood limits empty": map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_flood_limits"}},
		"detection missing":  map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_detection_pack"}},
		"extra field":        map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_mode", "mode": "observe", "rule_id": 5}},
		"missing value":      map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold"}},
		"threshold range":    map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold", "value": 0}},
		"missing exclusion":  map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "add_scoped_exclusion"}},
		"unknown exclusion":  map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "remove_scoped_exclusion", "scoped_exclusion": map[string]any{"rule_ids": []int{942100}, "path_prefix": "/missing"}}},
		"missing group":      map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "add_rule", "group": "Absent", "rule_id": rule1}},
		"rule not in group":  map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "remove_rule", "group": "Scoped rules", "rule_id": rule2}},
		"unknown edit field": map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "set_mode", "mode": "observe", "mystery": true}},
		"scoped unknown key": map[string]any{"revision": current.Revision, "edit": map[string]any{"kind": "add_scoped_exclusion", "scoped_exclusion": map[string]any{"rule_ids": []int{942100}, "path_prefix": "/x", "client_cidr": "192.0.2.0/24"}}},
	} {
		api.call("POST", path, body, 400)
		if after := findRoundTripPolicy(t, readPolicyList(t, api), id); after.Revision != current.Revision {
			t.Fatalf("%s changed revision to %d", name, after.Revision)
		}
	}
	api.call("POST", "/api/policies/999999/edits", map[string]any{"revision": 1, "edit": map[string]any{"kind": "set_mode", "mode": "observe"}}, 404)

	// The edit wrote through the ordinary save audit.
	var audited int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action='policy.saved' AND resource=$1", fmt.Sprint(id)).Scan(&audited); e != nil || audited == 0 {
		t.Fatalf("policy.saved audit rows = %d, err=%v", audited, e)
	}
}

// groupRuleIDs reads the rule ids stored in a policy group view.
func groupRuleIDs(group policyGroup) []int64 {
	ids := make([]int64, 0, len(group.Rules))
	for _, rule := range group.Rules {
		ids = append(ids, rule.RuleID)
	}
	return ids
}

func TestPolicyNamedEditMCP(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	input := policyInput{Spec: policySpecInput{
		Name: "MCP named edit", Mode: "off", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "off"}, Groups: []policyGroupInput{},
	}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	id := mustID(t, api.call("POST", "/api/policies", input, 200))
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Edit agent", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, api, map[string]any{
		"name": "Edit agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}},
		"scopes": []string{"read", "enforce"},
	})
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	agent := boundaryKeySession(t, srv, secret)
	catalog := agent.mustCall("list_management_operations", map[string]any{})
	if !strings.Contains(catalog, `"POST /api/policies/{id}/edits"`) || !strings.Contains(catalog, `"required_scope":"enforce"`) {
		t.Fatalf("operation catalog lacks the named-edit route: %.400s", catalog)
	}
	tools, e := mcpListTools(agent.session)
	if e != nil {
		t.Fatal(e)
	}
	foundTool := false
	for _, tool := range tools.Tools {
		if tool.Name == "edit_policy" {
			foundTool = true
		}
	}
	if !foundTool {
		t.Fatal("enforce key has no edit_policy tool")
	}
	path := fmt.Sprintf("/api/policies/%d/edits", id)
	edit := map[string]any{"revision": 1, "edit": map[string]any{"kind": "set_mode", "mode": "observe"}}
	simulate := map[string]any{
		"method": "POST", "path": path, "input": edit,
		"test_payloads": []any{map[string]any{"host": "bot.test", "path": "/", "expected": "allow"}},
	}
	var receipt struct {
		ID       string `json:"simulation_id"`
		Eligible bool   `json:"eligible_for_enforcement"`
	}
	if e := json.Unmarshal([]byte(agent.mustCall("simulate_rule_impact", simulate)), &receipt); e != nil || !receipt.Eligible || receipt.ID == "" {
		t.Fatalf("simulation receipt: %v %+v", e, receipt)
	}
	// The edit needs the simulation receipt, like every other policy mutation.
	agent.mustRefuse("edit_policy", map[string]any{"id": id, "input": edit}, "simulate_rule_impact")
	text := agent.mustCall("edit_policy", map[string]any{"id": id, "input": edit, "simulation_id": receipt.ID})
	var result policyEditResponse
	if e := json.Unmarshal([]byte(text), &result); e != nil {
		t.Fatalf("edit_policy answer is not JSON: %v %.200s", e, text)
	}
	if result.ID != id || result.Revision != 2 || len(result.Changed) != 1 || result.Changed[0] != "mode" {
		t.Fatalf("edit_policy answer = %+v", result)
	}
	if strings.Contains(text, "requests_per_second") || strings.Contains(text, "applications") {
		t.Fatalf("edit answer returned the whole policy: %.300s", text)
	}
	rows := readPolicyList(t, api)
	stored := findRoundTripPolicy(t, rows, id)
	var spec policySpec
	if e := json.Unmarshal(stored.Spec, &spec); e != nil || spec.Mode != "observe" || stored.Revision != 2 {
		t.Fatalf("stored policy after MCP edit: revision=%d mode=%q err=%v", stored.Revision, spec.Mode, e)
	}
	// The same route is reachable through management_operation with a receipt.
	revision := stored.Revision
	edit2 := map[string]any{"revision": revision, "edit": map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold", "value": 3}}
	simulate2 := map[string]any{
		"method": "POST", "path": path, "input": edit2,
		"test_payloads": []any{map[string]any{"host": "bot.test", "path": "/", "expected": "allow"}},
	}
	if e := json.Unmarshal([]byte(agent.mustCall("simulate_rule_impact", simulate2)), &receipt); e != nil || !receipt.Eligible || receipt.ID == "" {
		t.Fatalf("second simulation receipt: %v %+v", e, receipt)
	}
	text = agent.mustCall("management_operation", map[string]any{"method": "POST", "path": path, "input": edit2, "simulation_id": receipt.ID})
	var result2 policyEditResponse
	if e := json.Unmarshal([]byte(text), &result2); e != nil || result2.Revision != revision+1 {
		t.Fatalf("management_operation edit = %.200s (%v)", text, e)
	}
}

func TestPolicyNamedEditScopeAndTightenOnly(t *testing.T) {
	t.Parallel()
	// A scoped administrator may edit only a policy assigned inside its scope.
	f := scopeBodyFixture(t)
	policyB := mustID(t, f.owner.call("POST", "/api/policies", adminTestPolicyWithSite("Scoped edit B", f.siteB), 200))
	policyA := mustID(t, f.owner.call("POST", "/api/policies", adminTestPolicyWithSite("Scoped edit A", f.siteA), 200))
	edit := map[string]any{"revision": 1, "edit": map[string]any{"kind": "set_mode", "mode": "block"}}
	f.limited.call("POST", fmt.Sprintf("/api/policies/%d/edits", policyB), edit, 403)
	f.limited.call("POST", fmt.Sprintf("/api/policies/%d/edits", policyA), edit, 200)
	// A tighten-only key may tighten through the named-edit route and may not
	// loosen or add a standing exclusion.
	tf := newTightenFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	shape := policyInput{Spec: policySpecInput{
		Name: "Tighten named edit", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, OutboundThreshold: 4, BodyLimit: 65536, ResponseBodyLimit: 4096, ScopedExclusions: []signatureException{}},
		Groups:            []policyGroupInput{},
	}, Applications: []policyAssignment{{SiteID: tf.site, SourceCIDRs: []string{}}}}
	id := mustID(t, tf.owner.call("POST", "/api/policies", shape, 200))
	runKeyEdit := func(edit map[string]any) (string, bool) {
		t.Helper()
		var view policyView
		for _, candidate := range tf.policyViews(t) {
			if candidate.ID == id {
				view = candidate
			}
		}
		path := fmt.Sprintf("/api/policies/%d/edits", id)
		body := map[string]any{"revision": view.Revision, "edit": edit}
		text, isErr := tf.key.call("simulate_rule_impact", map[string]any{
			"method": "POST", "path": path, "input": body,
			"test_payloads": []any{map[string]any{"host": "tighten-policy.test", "path": "/x", "expected": "allow"}},
		})
		if isErr {
			return text, true
		}
		var summary simulationSummary
		if e := json.Unmarshal([]byte(text), &summary); e != nil || summary.ID == "" {
			t.Fatalf("simulation receipt: %v %s", e, text)
		}
		return tf.key.call("management_operation", map[string]any{"method": "POST", "path": path, "input": body, "simulation_id": summary.ID})
	}
	if text, refused := runKeyEdit(map[string]any{"kind": "set_threshold", "threshold": "inbound_threshold", "value": 4}); refused {
		t.Fatalf("tighten-only named threshold edit refused: %.300s", text)
	}
	if got := tf.specString(t, id, "managed_signatures,inbound_threshold"); got != "4" {
		t.Fatalf("threshold = %q, want 4", got)
	}
	if text, refused := runKeyEdit(map[string]any{"kind": "set_mode", "mode": "observe"}); !refused || !strings.Contains(text, "cannot change the policy outside its managed signature settings") {
		t.Fatalf("tighten-only set_mode: refused=%v %.300s", refused, text)
	}
	if text, refused := runKeyEdit(map[string]any{"kind": "set_enforcement_mode", "mode": "observe"}); !refused || !strings.Contains(text, "cannot change the policy outside its managed signature settings") {
		t.Fatalf("tighten-only set_enforcement_mode: refused=%v %.300s", refused, text)
	}
	if text, refused := runKeyEdit(map[string]any{"kind": "add_scoped_exclusion", "scoped_exclusion": map[string]any{"rule_ids": []int{942100}, "path_prefix": "/search"}}); !refused || !strings.Contains(text, "must give every added scoped exclusion an expiry") {
		t.Fatalf("tighten-only standing exclusion: refused=%v %.300s", refused, text)
	}
}

// A removal body matches the stored scope even when the caller sends client
// CIDRs in a different order or spelling than the save stored them.
func TestPolicyNamedEditExclusionScopeOrder(t *testing.T) {
	t.Parallel()
	_, _, api, site, _ := captchaFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	input := policyInput{Spec: policySpecInput{
		Name: "Ordered exclusion edits", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
		ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "off", ScopedExclusions: []signatureException{}},
		Groups:            []policyGroupInput{},
	}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	id := mustID(t, api.call("POST", "/api/policies", input, 200))
	exclusion := map[string]any{
		"rule_ids":     []int{942100, 920120},
		"path_prefix":  "/search",
		"parameters":   []string{"z", "a"},
		"client_cidrs": []string{"203.0.113.9/24", "198.51.100.0/24"},
	}
	runPolicyEdit(t, api, id, map[string]any{"kind": "add_scoped_exclusion", "scoped_exclusion": exclusion}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			entries := spec.ManagedSignatures.ScopedExclusions
			if len(entries) != 1 || len(entries[0].ClientCIDRs) != 2 || entries[0].ClientCIDRs[0] != "198.51.100.0/24" || entries[0].ClientCIDRs[1] != "203.0.113.0/24" {
				t.Fatalf("scoped exclusion not stored normalized: %+v", entries)
			}
		},
	})
	runPolicyEdit(t, api, id, map[string]any{"kind": "remove_scoped_exclusion", "scoped_exclusion": exclusion}, policyEditExpectation{
		prefix: "managed_signatures", changed: []string{"managed_signatures"},
		check: func(t *testing.T, spec policySpec) {
			if len(spec.ManagedSignatures.ScopedExclusions) != 0 {
				t.Fatalf("scoped exclusion not removed: %+v", spec.ManagedSignatures.ScopedExclusions)
			}
		},
	})
}

// adminTestPolicyWithSite builds one minimal policy assigned to a site.
func adminTestPolicyWithSite(name string, site int64) policyInput {
	return policyInput{Spec: policySpecInput{Name: name, Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}}, Applications: []policyAssignment{{SiteID: site}}}
}
