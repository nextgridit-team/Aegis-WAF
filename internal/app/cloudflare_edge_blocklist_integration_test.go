package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

const cloudflareBlocklistTestZone = "zone0000000000000000000000000001"

func cloudflareBlocklistSite(t *testing.T, f cloudflareFixture, name, host, upstream string) int64 {
	t.Helper()
	f.mock.addRecord(cloudflareBlocklistTestZone, host, true)
	return mustID(t, f.api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": name, "hostnames": []string{host}, "upstream": upstream, "enabled": true, "redirect_https": false}, 200))
}

func cloudflareBlocklistObject(t *testing.T, api testAPI, name, value string) int64 {
	t.Helper()
	return mustID(t, api.call("POST", "/api/address-objects", map[string]any{"name": name, "value": value}, 200))
}

func cloudflareBlocklistGroup(t *testing.T, api testAPI, name string, ids []int64) int64 {
	t.Helper()
	return mustID(t, api.call("POST", "/api/address-groups", map[string]any{"name": name, "object_ids": ids}, 200))
}

func cloudflareBlocklistSetup(t *testing.T, f cloudflareFixture, upstream string) (int64, []int64, []int64) {
	t.Helper()
	selected := cloudflareBlocklistSite(t, f, "Edge portal", "edge.example.com", upstream)
	cloudflareBlocklistSite(t, f, "Unselected", "unselected.example.com", upstream)
	blockedNet := cloudflareBlocklistObject(t, f.api, "Blocked network", "198.51.100.0/30")
	blockedHost := cloudflareBlocklistObject(t, f.api, "Blocked host", "203.0.113.10")
	allowInside := cloudflareBlocklistObject(t, f.api, "Allow inside", "198.51.100.1")
	allowOther := cloudflareBlocklistObject(t, f.api, "Allow other", "192.0.2.20")
	blocked := cloudflareBlocklistGroup(t, f.api, "Blocked group", []int64{blockedNet, blockedHost})
	allowed := cloudflareBlocklistGroup(t, f.api, "Allowed group", []int64{allowInside, allowOther})
	return selected, []int64{blocked}, []int64{allowed}
}

func cloudflareBlocklistConnect(t *testing.T, f cloudflareFixture, ids []int64) cloudflareConnectionView {
	t.Helper()
	return decodeCloudflareView(t, f.api.call("PUT", "/api/cloudflare", map[string]any{"api_token": cloudflareTestToken, "application_ids": ids, "revision": 0}, 200))
}

func cloudflareBlocklistPreviewCall(t *testing.T, api testAPI, input map[string]any) cloudflareBlocklistPreview {
	t.Helper()
	var out cloudflareBlocklistPreview
	if e := json.Unmarshal(api.call("POST", "/api/cloudflare/blocklist/preview", input, 200), &out); e != nil {
		t.Fatal(e)
	}
	return out
}

func cloudflareBlocklistSave(t *testing.T, api testAPI, input map[string]any, status int) cloudflareConnectionView {
	t.Helper()
	return decodeCloudflareView(t, api.call("PUT", "/api/cloudflare/blocklist", input, status))
}

func cloudflareTestRequest(t *testing.T, a *App, host, peer string, headers map[string]string) int {
	t.Helper()
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequestWithContext(context.Background(), "GET", "http://"+host+"/", nil)
	req.RemoteAddr = peer + ":12345"
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	a.Public(rec, req)
	return rec.Code
}

func cloudflareOwnedListItems(t *testing.T, mock *cloudflareMock) []string {
	t.Helper()
	items := []string{}
	for _, list := range mock.listSnapshot() {
		if list.Name != cloudflareListName || list.Description != cloudflareListDescription {
			continue
		}
		for _, ip := range list.Items {
			items = append(items, ip)
		}
	}
	sort.Strings(items)
	return items
}

func cloudflareOwnedRule(t *testing.T, mock *cloudflareMock) mockCloudflareRuleState {
	t.Helper()
	ruleset, ok := mock.zoneRuleset(cloudflareBlocklistTestZone)
	if !ok {
		t.Fatal("mock has no zone ruleset")
	}
	for _, rule := range ruleset.Rules {
		if rule.Ref == cloudflareRuleRef {
			return rule
		}
	}
	t.Fatalf("mock ruleset has no Aegis rule: %+v", ruleset.Rules)
	return mockCloudflareRuleState{}
}

func TestCloudflareEdgeBlocklistPreviewSaveEnforceAndRepair(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	selected, blocked, allowed := cloudflareBlocklistSetup(t, f, upstream.URL)
	view := cloudflareBlocklistConnect(t, f, []int64{selected, f.second})
	if !view.Configured || view.Revision != 1 {
		t.Fatalf("connected view = %+v", view)
	}
	preview := cloudflareBlocklistPreviewCall(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false})
	for _, want := range []string{"198.51.100.0", "198.51.100.2/31", "203.0.113.10"} {
		if !strings.Contains(","+strings.Join(preview.Entries, ",")+",", ","+want+",") {
			t.Fatalf("preview entries %v lack %s", preview.Entries, want)
		}
	}
	if strings.Contains(strings.Join(preview.Entries, ","), "198.51.100.1") {
		t.Fatalf("allowlist address was sent in preview entries: %v", preview.Entries)
	}
	if preview.AddedCount != preview.EntryCount || preview.RemovedCount != 0 || preview.AllowlistOnly {
		t.Fatalf("initial preview = %+v", preview)
	}
	if lists, rules, _ := f.mock.counts(); lists != 0 || rules != 0 {
		t.Fatalf("preview created resources: lists=%d rules=%d", lists, rules)
	}
	view = cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false, "revision": 1}, 200)
	if view.Revision != 2 || view.BlocklistEntryCount != preview.EntryCount || len(view.BlockGroupIDs) != 1 || view.BlockGroupIDs[0] != blocked[0] || view.AllowlistOnly {
		t.Fatalf("saved view = %+v", view)
	}
	if view.BlocklistSyncedAt == nil || view.BlocklistSyncError != "" {
		t.Fatalf("saved sync state = synced:%v error:%q", view.BlocklistSyncedAt, view.BlocklistSyncError)
	}
	synced := cloudflareOwnedListItems(t, f.mock)
	wantItems := append([]string(nil), preview.Entries...)
	sort.Strings(wantItems)
	if strings.Join(synced, ",") != strings.Join(wantItems, ",") {
		t.Fatalf("remote list = %v want %v", synced, wantItems)
	}
	rule := cloudflareOwnedRule(t, f.mock)
	wantExpr := `(ip.src in $aegis_blocklist and http.host in {"edge.example.com" "second.example.com"})`
	if rule.Expression != wantExpr || rule.Action != "block" || !rule.Enabled {
		t.Fatalf("remote rule = %+v want expression %q", rule, wantExpr)
	}
	if lists, rules, _ := f.mock.counts(); lists != 1 || rules != 1 {
		t.Fatalf("resource creates lists=%d rules=%d", lists, rules)
	}

	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "203.0.113.10", nil); code != 403 {
		t.Fatalf("blocked address status %d want 403", code)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "198.51.100.1", nil); code != 200 {
		t.Fatalf("allowlisted address status %d want 200", code)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "198.51.100.2", nil); code != 403 {
		t.Fatalf("blocked subnet address status %d want 403", code)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "192.0.2.20", nil); code != 200 {
		t.Fatalf("allowlist-only address status %d want 200", code)
	}
	if code := cloudflareTestRequest(t, f.a, "unselected.example.com", "203.0.113.10", nil); code != 200 {
		t.Fatalf("unselected application status %d want 200", code)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "192.0.2.99", map[string]string{"X-Forwarded-For": "203.0.113.10"}); code != 200 {
		t.Fatalf("forged client header block status %d want 200", code)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "203.0.113.10", map[string]string{"X-Forwarded-For": "192.0.2.20"}); code != 403 {
		t.Fatalf("forged client header unblock status %d want 403", code)
	}

	again := cloudflareBlocklistPreviewCall(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false})
	if again.AddedCount != 0 || again.RemovedCount != 0 || again.EntryCount != preview.EntryCount {
		t.Fatalf("unchanged preview = %+v", again)
	}

	f.mock.corruptList()
	f.mock.corruptRule(cloudflareBlocklistTestZone)
	view = decodeCloudflareView(t, f.api.call("POST", "/api/cloudflare/blocklist/sync", map[string]any{}, 200))
	if view.BlocklistSyncError != "" {
		t.Fatalf("sync left error %q", view.BlocklistSyncError)
	}
	if got := cloudflareOwnedListItems(t, f.mock); strings.Join(got, ",") != strings.Join(wantItems, ",") {
		t.Fatalf("repaired list = %v want %v", got, wantItems)
	}
	if repaired := cloudflareOwnedRule(t, f.mock); repaired.Expression != wantExpr {
		t.Fatalf("repaired rule expression = %q", repaired.Expression)
	}
	if lists, rules, updates := f.mock.counts(); lists != 1 || rules != 1 || updates != 1 {
		t.Fatalf("repair counts lists=%d rules=%d updates=%d", lists, rules, updates)
	}
	f.api.call("POST", "/api/cloudflare/blocklist/sync", map[string]any{}, 200)
	if lists, rules, updates := f.mock.counts(); lists != 1 || rules != 1 || updates != 1 {
		t.Fatalf("second sync churned resources lists=%d rules=%d updates=%d", lists, rules, updates)
	}
	cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false, "revision": 1}, 409)
	f.api.call("PUT", "/api/cloudflare/blocklist", map[string]any{"block_group_ids": []int64{999999}, "allow_group_ids": allowed, "allowlist_only": false, "revision": 2}, 400)
	f.api.call("PUT", "/api/cloudflare/blocklist", map[string]any{"block_group_ids": blocked, "allow_group_ids": []int64{}, "allowlist_only": true, "revision": 2}, 400)
	f.api.call("POST", "/api/cloudflare/blocklist/preview", map[string]any{"block_group_ids": blocked, "allow_group_ids": []int64{}, "allowlist_only": true}, 400)
}

func TestCloudflareEdgeBlocklistAllowlistOnlyAndGroupDelete(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	selected, blocked, allowed := cloudflareBlocklistSetup(t, f, upstream.URL)
	cloudflareBlocklistConnect(t, f, []int64{selected})
	preview := cloudflareBlocklistPreviewCall(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": true})
	if preview.Warning == "" || strings.Contains(strings.Join(preview.Entries, ","), "203.0.113.10") {
		t.Fatalf("allowlist-only preview = %+v", preview)
	}
	want := []string{"192.0.2.20", "198.51.100.1"}
	if strings.Join(preview.Entries, ",") != strings.Join(want, ",") {
		t.Fatalf("allowlist-only entries = %v want %v", preview.Entries, want)
	}
	view := cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": true, "revision": 1}, 200)
	if !view.AllowlistOnly || view.BlocklistEntryCount != 2 || view.BlocklistSyncError != "" {
		t.Fatalf("allowlist-only view = %+v", view)
	}
	rule := cloudflareOwnedRule(t, f.mock)
	if !strings.HasPrefix(rule.Expression, "(not ip.src in $aegis_blocklist and http.host in ") {
		t.Fatalf("allowlist-only rule expression = %q", rule.Expression)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "198.51.100.1", nil); code != 200 {
		t.Fatalf("allowlisted visitor status %d want 200", code)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "192.0.2.99", nil); code != 403 {
		t.Fatalf("other visitor in allowlist-only mode status %d want 403", code)
	}
	data := f.api.call("DELETE", fmt.Sprintf("/api/address-groups/%d", blocked[0]), nil, 409)
	if !strings.Contains(string(data), "Cloudflare blocklist") {
		t.Fatalf("referenced group delete refusal = %s", data)
	}
	view = cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": []int64{}, "allow_group_ids": []int64{}, "allowlist_only": false, "revision": 2}, 200)
	if view.BlocklistEntryCount != 0 || view.BlocklistSyncError != "" || view.AllowlistOnly {
		t.Fatalf("cleared view = %+v", view)
	}
	if items := cloudflareOwnedListItems(t, f.mock); len(items) != 0 {
		t.Fatalf("cleared list still has items %v", items)
	}
	f.api.call("DELETE", fmt.Sprintf("/api/address-groups/%d", blocked[0]), nil, 200)
}

func TestCloudflareEdgeBlocklistRefusesExistingListAndReportsOutage(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	f.mock.addOwnerList("Owner list")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	selected, blocked, allowed := cloudflareBlocklistSetup(t, f, upstream.URL)
	cloudflareBlocklistConnect(t, f, []int64{selected})
	view := cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false, "revision": 1}, 200)
	if !strings.Contains(view.BlocklistSyncError, "already has a filter list") {
		t.Fatalf("existing list error = %q", view.BlocklistSyncError)
	}
	lists := f.mock.listSnapshot()
	if len(lists) != 1 || lists[0].Name != "Owner list" {
		t.Fatalf("owner list changed: %+v", lists)
	}
	if created, rules, _ := f.mock.counts(); created != 0 || rules != 0 {
		t.Fatalf("refused save created resources lists=%d rules=%d", created, rules)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "203.0.113.10", nil); code != 403 {
		t.Fatalf("local enforcement after refused sync status %d want 403", code)
	}
	data := f.api.call("POST", "/api/cloudflare/blocklist/sync", map[string]any{}, 409)
	if !strings.Contains(string(data), "already has a filter list") {
		t.Fatalf("sync refusal = %s", data)
	}
}

func TestCloudflareEdgeBlocklistOutageKeepsLocalBlock(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	selected, blocked, allowed := cloudflareBlocklistSetup(t, f, upstream.URL)
	cloudflareBlocklistConnect(t, f, []int64{selected})
	cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false, "revision": 1}, 200)
	extra := cloudflareBlocklistObject(t, f.api, "Extra blocked", "203.0.113.20")
	extraGroup := cloudflareBlocklistGroup(t, f.api, "Extra group", []int64{extra})
	f.mock.setUnreachable(true)
	view := cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": []int64{blocked[0], extraGroup}, "allow_group_ids": allowed, "allowlist_only": false, "revision": 2}, 200)
	if view.BlocklistSyncError == "" || !strings.Contains(view.BlocklistSyncError, "Cloudflare API") {
		t.Fatalf("outage sync error = %q", view.BlocklistSyncError)
	}
	if view.BlocklistEntryCount == 0 {
		t.Fatalf("outage lost applied entry count: %+v", view)
	}
	if code := cloudflareTestRequest(t, f.a, "edge.example.com", "203.0.113.20", nil); code != 403 {
		t.Fatalf("local block during outage status %d want 403", code)
	}
	f.mock.setUnreachable(false)
	view = decodeCloudflareView(t, f.api.call("POST", "/api/cloudflare/blocklist/sync", map[string]any{}, 200))
	if view.BlocklistSyncError != "" {
		t.Fatalf("sync after outage error = %q", view.BlocklistSyncError)
	}
	if !strings.Contains(strings.Join(cloudflareOwnedListItems(t, f.mock), ","), "203.0.113.20") {
		t.Fatalf("sync after outage did not repair list: %v", cloudflareOwnedListItems(t, f.mock))
	}
	f.mock.setWriteStatus(400)
	view = cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": []int64{blocked[0]}, "allow_group_ids": allowed, "allowlist_only": false, "revision": view.Revision}, 200)
	if view.BlocklistSyncError == "" {
		t.Fatal("write refusal did not record a sync error")
	}
	f.mock.setWriteStatus(0)
}

func TestCloudflareEdgeBlocklistDisconnectRemovesOwnedResources(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	selected, blocked, allowed := cloudflareBlocklistSetup(t, f, upstream.URL)
	cloudflareBlocklistConnect(t, f, []int64{selected})
	view := cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false, "revision": 1}, 200)
	f.mock.addOwnerList("Owner list")
	f.mock.addOwnerRule(cloudflareBlocklistTestZone)
	f.mock.setUnreachable(true)
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": view.Revision}, 502)
	if current := decodeCloudflareView(t, f.api.call("GET", "/api/cloudflare", nil, 200)); !current.Configured {
		t.Fatal("failed cleanup removed the connection")
	}
	if len(cloudflareOwnedListItems(t, f.mock)) == 0 {
		t.Fatal("failed cleanup unexpectedly removed owned list")
	}
	f.mock.setUnreachable(false)
	f.api.call("DELETE", "/api/cloudflare", map[string]int64{"revision": view.Revision}, 200)
	if lists := f.mock.listSnapshot(); len(lists) != 1 || lists[0].Name != "Owner list" {
		t.Fatalf("disconnect touched the owner's list: %+v", lists)
	}
	ruleset, ok := f.mock.zoneRuleset(cloudflareBlocklistTestZone)
	if !ok || len(ruleset.Rules) != 1 || ruleset.Rules[0].Ref != "owner_rule" {
		t.Fatalf("disconnect rule cleanup = %+v ok=%t, want only the owner's rule", ruleset.Rules, ok)
	}
	ctx := context.Background()
	for _, table := range []string{"cloudflare_connections", "cloudflare_applications", "cloudflare_blocklist_entries", "cloudflare_zone_rules"} {
		var count int
		if e := f.a.db.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count); e != nil || count != 0 {
			t.Fatalf("%s rows after disconnect = %d err=%v", table, count, e)
		}
	}
}

func TestCloudflareEdgeBlocklistConcurrentSyncNoDuplicates(t *testing.T) {
	t.Parallel()
	f := newCloudflareFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	selected, blocked, allowed := cloudflareBlocklistSetup(t, f, upstream.URL)
	cloudflareBlocklistConnect(t, f, []int64{selected})
	cloudflareBlocklistSave(t, f.api, map[string]any{"block_group_ids": blocked, "allow_group_ids": allowed, "allowlist_only": false, "revision": 1}, 200)
	replica := newTestReplica(t, f.cfg)
	replica.cloudflareAPIBase = f.mock.server.URL
	var wg sync.WaitGroup
	errs := make([]error, 2)
	apps := []*App{f.a, replica}
	for i := range apps {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			errs[index] = apps[index].syncCloudflareBlocklist(context.Background(), "admin")
		}(i)
	}
	wg.Wait()
	successes := 0
	for _, e := range errs {
		if e == nil {
			successes++
		}
	}
	if successes == 0 {
		t.Fatalf("no sync succeeded: %v", errs)
	}
	if lists, rules, _ := f.mock.counts(); lists != 1 || rules != 1 {
		t.Fatalf("concurrent sync duplicated resources lists=%d rules=%d", lists, rules)
	}
	if got := cloudflareOwnedListItems(t, f.mock); len(got) == 0 {
		t.Fatal("concurrent sync lost the list entries")
	}
}
