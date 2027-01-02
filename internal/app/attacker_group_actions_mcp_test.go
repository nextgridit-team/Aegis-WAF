package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Management API and MCP tests for attacker-view group actions (issue #1432).

func TestAttackerGroupActionMCPFlow(t *testing.T) {
	t.Parallel()
	f := newBlockFixture(t, 1, nil, nil)
	host, site := f.hosts[0], f.siteIDs[0]
	previewText := f.key.mustCall("management_operation", map[string]any{
		"method": "POST", "path": "/api/attacker-group-actions/preview",
		"input": map[string]any{"action": "block", "addresses": []string{"203.0.113.50"}, "site_ids": []int64{site}, "minutes": 30},
	})
	if !strings.Contains(previewText, "address_limit") || !strings.Contains(previewText, "203.0.113.50") {
		t.Fatalf("preview through MCP = %.400s", previewText)
	}
	input := map[string]any{"action": "block", "addresses": []string{"203.0.113.50"}, "site_ids": []int64{site}, "ttl_seconds": 300, "reason": "agent group"}
	text, refused := f.key.call("management_operation", map[string]any{"method": "POST", "path": "/api/attacker-group-actions", "input": input})
	if !refused || !strings.Contains(text, "run simulate_rule_impact") {
		t.Fatalf("create without receipt: refused=%v %.300s", refused, text)
	}
	applied, refused := f.apply("/api/attacker-group-actions", input, temporaryBlockApplyPayloads(host))
	if refused {
		t.Fatalf("group action apply refused: %.300s", applied)
	}
	var view attackerGroupActionView
	if e := json.Unmarshal([]byte(applied), &view); e != nil || view.ID == 0 {
		t.Fatalf("apply response = %.300s (%v)", applied, e)
	}
	code, event := f.probe(host, "203.0.113.50")
	if code != http.StatusForbidden || !containsSignal(event.signals, attackerGroupActionSignal(view.ID)) {
		t.Fatalf("agent group action not enforced: code=%d signals=%v", code, event.signals)
	}
	report := f.key.mustCall("get_action_report", map[string]any{"input": map[string]any{"kind": "group_action", "id": view.ID}})
	if !strings.Contains(report, "group_action") || !strings.Contains(report, "block") {
		t.Fatalf("get_action_report for group action = %.300s", report)
	}
	readOnly := readOnlyGroupKey(t, f)
	readOnly.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/attacker-group-actions", "input": input}, "unavailable or requires")
	readOnly.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/attacker-group-actions/preview", "input": map[string]any{"action": "block", "addresses": []string{"203.0.113.50"}, "site_ids": []int64{site}}}, "unavailable or requires")
}

// readOnlyGroupKey creates and connects a key that holds only Read permission.
func readOnlyGroupKey(t *testing.T, f blockFixture) boundaryClient {
	t.Helper()
	peer := mustID(t, f.owner.call("POST", "/api/address-objects", map[string]string{"name": "Read only group peer", "value": "127.0.0.1"}, 200))
	secret := boundaryKey(t, f.owner, map[string]any{
		"name": "Read only group key", "scopes": []string{"read"},
		"allowed_addresses": addressSelection{ObjectIDs: []int64{peer}},
	})
	return boundaryKeySession(t, f.srv, secret)
}

func TestAttackerGroupActionTightenOnlyAndScope(t *testing.T) {
	t.Parallel()
	f := newBlockFixture(t, 2, []int{0}, map[string]any{
		"tighten_only": true, "caps": map[string]any{"max_active_blocks": 2, "max_exclusion_seconds": 600},
	})
	host, site := f.hosts[0], f.siteIDs[0]
	payloads := temporaryBlockApplyPayloads(host)
	base := func(ttl int, addresses []string) map[string]any {
		return map[string]any{"action": "block", "addresses": addresses, "site_ids": []int64{site}, "ttl_seconds": ttl, "reason": "tighten group"}
	}
	if _, text, refused := f.simulate("/api/attacker-group-actions", base(900, []string{"203.0.113.50"}), payloads); !refused || !strings.Contains(text, "at most 600 seconds") {
		t.Fatalf("over-lifetime group action: refused=%v %.300s", refused, text)
	}
	if _, text, refused := f.simulate("/api/attacker-group-actions", base(300, []string{"203.0.113.50", "203.0.113.51", "203.0.113.52"}), payloads); !refused || !strings.Contains(text, "at most 2 active blocking rules") {
		t.Fatalf("over-cap group action: refused=%v %.300s", refused, text)
	}
	applied, refused := f.apply("/api/attacker-group-actions", base(300, []string{"203.0.113.50", "203.0.113.51"}), payloads)
	if refused {
		t.Fatalf("within-cap group action refused: %.300s", applied)
	}
	var owned attackerGroupActionView
	if e := json.Unmarshal([]byte(applied), &owned); e != nil || owned.ID == 0 {
		t.Fatalf("within-cap apply view = %.300s (%v)", applied, e)
	}
	extendPath := fmt.Sprintf("/api/attacker-group-actions/%d/extend", owned.ID)
	if ext, refused := f.apply(extendPath, map[string]any{"ttl_seconds": 300}, payloads); refused {
		t.Fatalf("within-cap extend refused: %.300s", ext)
	}
	if _, text, refused := f.simulate(extendPath, map[string]any{"ttl_seconds": 300}, payloads); !refused || !strings.Contains(text, "at most 600 seconds") {
		t.Fatalf("extend past tighten lifetime: refused=%v %.300s", refused, text)
	}
	// A second action that would exceed the cap counting each address is refused.
	if _, text, refused := f.simulate("/api/attacker-group-actions", base(300, []string{"203.0.113.52"}), payloads); !refused || !strings.Contains(text, "at most 2 active blocking rules") {
		t.Fatalf("second over-cap group action: refused=%v %.300s", refused, text)
	}
	// Out-of-scope application is refused before any simulation receipt.
	foreign := base(300, []string{"203.0.113.53"})
	foreign["site_ids"] = []int64{f.siteIDs[1]}
	if _, text, refused := f.simulate("/api/attacker-group-actions", foreign, temporaryBlockApplyPayloads(f.hosts[1])); !refused || !strings.Contains(text, "outside this key's application scope") {
		t.Fatalf("out-of-scope group action: refused=%v %.300s", refused, text)
	}
	// The key cannot end the owner's group action.
	ownerView := groupActionCreate(t, f.owner, map[string]any{"action": "block", "addresses": []string{"203.0.113.60"}, "site_ids": []int64{site}, "reason": "owner group"})
	endPath := fmt.Sprintf("/api/attacker-group-actions/%d/end", ownerView.ID)
	if _, text, refused := f.simulate(endPath, map[string]any{}, payloads); !refused || !strings.Contains(text, "only end their own group actions") {
		t.Fatalf("foreign group action end: refused=%v %.300s", refused, text)
	}
}
