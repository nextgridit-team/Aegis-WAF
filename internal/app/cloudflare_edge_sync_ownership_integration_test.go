package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCloudflareEdgeBlocklistLeavesRuleWithAegisRefAlone(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	selected, blocked, allowed := cloudflareBlocklistSetup(t, f, upstream.URL)
	f.mock.addRule(cloudflareBlocklistTestZone, cloudflareRuleRef, "Owner rule")
	cloudflareBlocklistConnect(t, f, []int64{selected})
	view := cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false, "revision": 1}, 200)
	if view.BlocklistSyncError != "" {
		t.Fatalf("save sync error = %q", view.BlocklistSyncError)
	}
	ruleset, ok := f.mock.zoneRuleset(cloudflareBlocklistTestZone)
	if !ok || len(ruleset.Rules) != 2 {
		t.Fatalf("rules after save = %+v ok=%t, want the owner rule and the Aegis rule", ruleset.Rules, ok)
	}
	owner := ruleset.Rules[0]
	if owner.Ref != cloudflareRuleRef || owner.Description != "Owner rule" || owner.Expression != "true" {
		t.Fatalf("owner rule was changed: %+v", owner)
	}
	aegis := ruleset.Rules[1]
	if aegis.Description != cloudflareRuleDescription || aegis.Expression != `(ip.src in $aegis_blocklist and http.host in {"edge.example.com"})` {
		t.Fatalf("Aegis rule = %+v", aegis)
	}
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": view.Revision}, 200)
	ruleset, ok = f.mock.zoneRuleset(cloudflareBlocklistTestZone)
	if !ok || len(ruleset.Rules) != 1 || ruleset.Rules[0].ID != owner.ID || ruleset.Rules[0].Expression != "true" {
		t.Fatalf("rules after disconnect = %+v ok=%t, want only the owner rule", ruleset.Rules, ok)
	}
}
