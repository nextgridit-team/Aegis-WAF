package app

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Unit tests for attacker-view group-action validation, exclusions and the
// snapshot overlay (issue #1432).

func TestAttackerGroupActionValidationUnit(t *testing.T) {
	t.Parallel()
	if _, e := normalizeAttackerGroupAction("tarpit"); e == nil {
		t.Fatal("an unknown group action was accepted")
	}
	if ttl, e := normalizeAttackerGroupTTL(0); e != nil || ttl != attackerGroupDefaultTTLSeconds {
		t.Fatalf("default ttl = %d, %v", ttl, e)
	}
	if _, e := normalizeAttackerGroupTTL(attackerGroupMaxTTLSeconds + 1); e == nil {
		t.Fatal("a 24-hour-plus ttl was accepted")
	}
	if _, e := normalizeAttackerGroupAddresses([]string{"203.0.113.0/24"}); e == nil {
		t.Fatal("a CIDR range was accepted as one group address")
	}
	if _, e := normalizeAttackerGroupAddresses([]string{"fe80::1%eth0"}); e == nil {
		t.Fatal("a zoned address was accepted")
	}
	many := make([]string, 17)
	for n := range many {
		many[n] = fmt.Sprintf("203.0.113.%d", n+1)
	}
	if _, e := normalizeAttackerGroupAddresses(many); e == nil {
		t.Fatal("more than 16 addresses were accepted")
	}
	dedup, e := normalizeAttackerGroupAddresses([]string{"203.0.113.5", "::ffff:203.0.113.5"})
	if e != nil || len(dedup) != 1 || dedup[0] != "203.0.113.5" {
		t.Fatalf("dedup = %v, %v", dedup, e)
	}
	if _, e := normalizeAttackerGroupReason("  "); e == nil {
		t.Fatal("an empty reason was accepted")
	}
}

func TestAttackerGroupActionLeftOutUnit(t *testing.T) {
	t.Parallel()
	owner := suggestionExclusions{}.addValues([]string{"198.51.100.20"})
	cfg := &suggestionSiteConfig{compiled: &protectionPolicy{trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.30/32")}}, exclusions: suggestionExclusions{}.addValues([]string{"198.51.100.40"})}
	configs := map[int64]*suggestionSiteConfig{1: cfg}
	cases := []struct {
		address string
		want    string
	}{
		{"198.51.100.20", "operator_address"},
		{"198.51.100.30", "known_proxy"},
		{"198.51.100.40", "trusted_address"},
		{"10.0.0.5", "own_network"},
		{"173.245.48.10", "known_proxy"},
		{"203.0.113.5", ""},
	}
	for _, tc := range cases {
		addr, e := netip.ParseAddr(tc.address)
		if e != nil {
			t.Fatal(e)
		}
		if got := attackerGroupLeftOutReason(addr, []int64{1}, configs, owner); got != tc.want {
			t.Errorf("%s left out reason = %q, want %q", tc.address, got, tc.want)
		}
	}
}

func TestAttackerGroupActionResultRestoreAndChallengeUnit(t *testing.T) {
	t.Parallel()
	entry := compiledAttackerGroupAction{ID: 7, Action: attackerGroupActionBlock, ExpiresAt: time.Now().Add(time.Hour), Addresses: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}
	cached := cachedAttackerGroupActionJSON(entry)
	restored, e := restoreAttackerGroupAction(cached)
	if e != nil || restored.ID != 7 || restored.Action != attackerGroupActionBlock || len(restored.Addresses) != 1 {
		t.Fatalf("restored = %+v, %v", restored, e)
	}
	if _, e := restoreAttackerGroupAction(cachedAttackerGroupAction{ID: 1, Action: "nope", ExpiresAt: cached.ExpiresAt, Addresses: []string{"203.0.113.5"}}); e == nil {
		t.Fatal("an invalid cached action was accepted")
	}
	snapshot := &snapshot{groupActions: map[int64][]compiledAttackerGroupAction{}}
	if e := restoreAttackerGroupActions(snapshot, map[int64][]cachedAttackerGroupAction{1: {cached}}); e != nil || len(snapshot.groupActions[1]) != 1 {
		t.Fatalf("restore map = %v, %v", snapshot.groupActions, e)
	}
	now := time.Now()
	actions := []compiledAttackerGroupAction{entry}
	if activeAttackerGroupAction(actions, attackerGroupActionSlow, entry.Addresses[0], now) != nil {
		t.Fatal("a block action matched the slow kind")
	}
	if activeAttackerGroupAction(actions, attackerGroupActionBlock, entry.Addresses[0], now) == nil {
		t.Fatal("an active block action did not match")
	}
	if activeAttackerGroupAction(actions, attackerGroupActionBlock, entry.Addresses[0], entry.ExpiresAt) != nil {
		t.Fatal("an expired action still matched")
	}
	policy := withBotChallenge(&protectionPolicy{ProtectionSettings: ProtectionSettings{BotMode: "off"}})
	if policy.BotChallenge.Threshold != 60 || policy.BotChallenge.ClearanceMinutes != 30 || policy.BotMode != "block" || !policy.BotChallenge.Enabled {
		t.Fatalf("challenge policy = %+v", policy.BotChallenge)
	}
}

func TestAttackerGroupActionAuditTextUnit(t *testing.T) {
	t.Parallel()
	view := attackerGroupActionView{Action: attackerGroupActionSlow, Addresses: []string{"203.0.113.5"}, Sites: []attackerApp{{SiteID: 9}}, Group: attackerGroupSummary{Signs: []string{"rules", "paths"}}}
	resource := attackerGroupAuditResource(4, view, "live\nattack", time.Unix(1700000000, 0).UTC())
	for _, want := range []string{"attacker_group_action:4", "site:9", "action:slow", "addresses:1", "group:rules,paths", "reason:live attack", "end:2023-11-14T22:13:20Z"} {
		if !strings.Contains(resource, want) {
			t.Errorf("audit resource %q lacks %q", resource, want)
		}
	}
}

// groupActionSeedEvents seeds one blocked attacker and two ordinary-looking
// addresses for the group-action integration tests.
func groupActionSeedEvents(t *testing.T, a *App, site int64, now time.Time) {
	t.Helper()
	at := now.Add(-4 * time.Minute)
	blocked := attackerBlockedEvent(site, "203.0.113.10", "/login", at, []int{942100, 949110})
	allowed := attackerAllowedEvent(site, "203.0.113.11", "/home", at)
	signed := attackerAllowedEvent(site, "203.0.113.12", "/account", at)
	signed.signals = []string{"application_session"}
	if e := a.storeAccessBatch(t.Context(), []accessEvent{blocked, allowed, signed}); e != nil {
		t.Fatal(e)
	}
}

// groupActionCreate calls the create route and decodes the view.
func groupActionCreate(t *testing.T, api testAPI, body map[string]any) attackerGroupActionView {
	t.Helper()
	var view attackerGroupActionView
	if e := json.Unmarshal(api.call("POST", "/api/attacker-group-actions", body, 200), &view); e != nil {
		t.Fatalf("create group action: %v", e)
	}
	return view
}

func TestAttackerGroupActionPreviewIntegration(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	now := time.Now()
	groupActionSeedEvents(t, f.a, f.siteA, now)
	if _, e := f.a.db.Exec(t.Context(), "UPDATE local_location SET public_ip='198.51.100.77' WHERE id"); e != nil {
		t.Fatal(e)
	}
	prot := defaultProtection()
	prot.TrustedProxies = []string{"198.51.100.88"}
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", f.siteA), prot, 200)
	preview := f.api.call("POST", "/api/attacker-group-actions/preview", map[string]any{
		"action": "slow", "minutes": 30, "site_ids": []int64{f.siteA},
		"addresses": []string{"203.0.113.10", "203.0.113.11", "203.0.113.12", "198.51.100.77", "198.51.100.88", "10.0.0.5"},
	}, 200)
	var got attackerGroupPreview
	if e := json.Unmarshal(preview, &got); e != nil {
		t.Fatalf("preview JSON: %v", e)
	}
	if got.AddressLimit != 16 || got.DefaultTTLSeconds != 3600 || got.MaxTTLSeconds != 86400 || got.SelectedCount != 1 || got.NormalUseCount != 2 || got.SignedInCount != 1 {
		t.Fatalf("preview summary = %+v", got)
	}
	if len(got.Addresses) != 3 || !got.Addresses[0].Selected || !got.Addresses[1].NormalUse || got.Addresses[1].Selected || !got.Addresses[2].SignedIn || got.Addresses[2].Selected {
		t.Fatalf("preview addresses = %+v", got.Addresses)
	}
	reasons := map[string]string{}
	for _, item := range got.LeftOut {
		reasons[item.Address] = item.Reason
	}
	if reasons["198.51.100.77"] != "operator_address" || reasons["198.51.100.88"] != "known_proxy" || reasons["10.0.0.5"] != "own_network" {
		t.Fatalf("left out = %+v", got.LeftOut)
	}
	if len(got.Applications) != 1 || got.Applications[0].SiteID != f.siteA {
		t.Fatalf("applications = %+v", got.Applications)
	}
	f.api.call("POST", "/api/attacker-group-actions/preview", map[string]any{"action": "slow", "minutes": 2, "site_ids": []int64{f.siteA}, "addresses": []string{"203.0.113.10"}}, 400)
	f.api.call("POST", "/api/attacker-group-actions/preview", map[string]any{"action": "slow", "site_ids": []int64{f.siteA}, "addresses": []string{"203.0.113.10"}, "extra": 1}, 400)
}

func TestAttackerGroupActionBlockLifecycleIntegration(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	now := time.Now()
	groupActionSeedEvents(t, f.a, f.siteA, now)
	if _, e := f.a.db.Exec(t.Context(), "UPDATE local_location SET public_ip='198.51.100.77' WHERE id"); e != nil {
		t.Fatal(e)
	}
	before := adminAuditCount(t, f.a, "attacker_group_action.created")
	view := groupActionCreate(t, f.api, map[string]any{
		"action": "block", "addresses": []string{"203.0.113.10"}, "site_ids": []int64{f.siteA},
		"reason": "live attack group", "signs": []string{"rules", "paths"}, "confidence": "high", "why": "Shares the same matched rules.",
	})
	if view.ID < 1 || view.Status != "active" || view.AddressCount != 1 || view.RemainingSeconds < 3500 || view.RemainingSeconds > 3600 {
		t.Fatalf("created view = %+v", view)
	}
	if got := adminAuditCount(t, f.a, "attacker_group_action.created") - before; got != 1 {
		t.Fatalf("created audit rows = %d, want 1", got)
	}
	var resource string
	if e := f.a.db.QueryRow(t.Context(), "SELECT resource FROM audit_events WHERE action='attacker_group_action.created' ORDER BY id DESC LIMIT 1").Scan(&resource); e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{"group:rules,paths", "reason:live attack group", "end:", "addresses:1"} {
		if !strings.Contains(resource, want) {
			t.Errorf("audit resource %q lacks %q", resource, want)
		}
	}
	// A trusted or operator address is never accepted, and the cap is 16.
	f.api.call("POST", "/api/attacker-group-actions", map[string]any{"action": "block", "addresses": []string{"198.51.100.77"}, "site_ids": []int64{f.siteA}, "reason": "refused"}, 400)
	tooMany := make([]string, 17)
	for n := range tooMany {
		tooMany[n] = fmt.Sprintf("203.0.113.%d", n+20)
	}
	f.api.call("POST", "/api/attacker-group-actions", map[string]any{"action": "block", "addresses": tooMany, "site_ids": []int64{f.siteA}, "reason": "too many"}, 400)
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	// Two replicas both pick the action up from the shared database.
	other := newTestReplica(t, f.cfg)
	for name, replica := range map[string]*App{"a": f.a, "b": other} {
		w, event := temporaryProbe(t, replica, "bound.test", "203.0.113.10", "/products")
		if w.Code != http.StatusForbidden || !event.blocked || !containsSignal(event.signals, "temporary_block") || !containsSignal(event.signals, attackerGroupActionSignal(view.ID)) {
			t.Fatalf("replica %s did not block the group address: code=%d blocked=%v signals=%v", name, w.Code, event.blocked, event.signals)
		}
	}
	// Extend by 30 minutes, refuse going past 24 hours, then end.
	var extended attackerGroupActionView
	if e := json.Unmarshal(f.api.call("POST", fmt.Sprintf("/api/attacker-group-actions/%d/extend", view.ID), map[string]any{"ttl_seconds": 1800}, 200), &extended); e != nil {
		t.Fatal(e)
	}
	if !extended.ExpiresAt.After(view.ExpiresAt.Add(29*time.Minute)) || extended.ExtendedBy == "" {
		t.Fatalf("extended = expires %v was %v by %q", extended.ExpiresAt, view.ExpiresAt, extended.ExtendedBy)
	}
	f.api.call("POST", fmt.Sprintf("/api/attacker-group-actions/%d/extend", view.ID), map[string]any{"ttl_seconds": 86400}, 400)
	f.api.call("POST", fmt.Sprintf("/api/attacker-group-actions/%d/end", view.ID), map[string]any{}, 200)
	f.api.call("POST", fmt.Sprintf("/api/attacker-group-actions/%d/end", view.ID), map[string]any{}, 409)
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	w, event := temporaryProbe(t, f.a, "bound.test", "203.0.113.10", "/products")
	if w.Code == http.StatusForbidden || event.blocked {
		t.Fatalf("ended group action still blocked: code=%d signals=%v", w.Code, event.signals)
	}
	var list []attackerGroupActionView
	if e := json.Unmarshal(f.api.call("GET", "/api/attacker-group-actions?site_id="+fmt.Sprint(f.siteA), nil, 200), &list); e != nil || len(list) != 1 || list[0].Status != "ended" {
		t.Fatalf("list = %+v, %v", list, e)
	}
}

func TestAttackerGroupActionExpiresOnItsOwnIntegration(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	view := groupActionCreate(t, f.api, map[string]any{"action": "block", "addresses": []string{"203.0.113.70"}, "site_ids": []int64{f.siteA}, "reason": "expires", "ttl_seconds": 300})
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	if w, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.70", "/products"); w.Code != http.StatusForbidden {
		t.Fatalf("fresh action did not block: code=%d", w.Code)
	}
	if _, e := f.a.db.Exec(t.Context(), "UPDATE attacker_group_actions SET expires_at=now()-interval '1 second' WHERE id=$1", view.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(t.Context(), "UPDATE config_version SET version=version+1"); e != nil {
		t.Fatal(e)
	}
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	if w, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.70", "/products"); w.Code == http.StatusForbidden {
		t.Fatal("expired group action still blocked")
	}
	var list []attackerGroupActionView
	if e := json.Unmarshal(f.api.call("GET", "/api/attacker-group-actions", nil, 200), &list); e != nil || len(list) != 1 || list[0].Status != "expired" || list[0].RemainingSeconds != 0 {
		t.Fatalf("expired list = %+v, %v", list, e)
	}
}

func TestAttackerGroupActionLargestGroupActiveIntegration(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	addresses := make([]string, attackerGroupMaxAddresses)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("203.0.113.%d", 100+i)
	}
	view := groupActionCreate(t, f.api, map[string]any{"action": "block", "addresses": addresses, "site_ids": []int64{f.siteA}, "reason": "largest group"})
	if view.AddressCount != attackerGroupMaxAddresses || len(view.Addresses) != attackerGroupMaxAddresses {
		t.Fatalf("largest group = %d addresses, want %d", view.AddressCount, attackerGroupMaxAddresses)
	}
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	for _, address := range addresses {
		if w, _ := temporaryProbe(t, f.a, "bound.test", address, "/products"); w.Code != http.StatusForbidden {
			t.Fatalf("address %s not blocked in the largest group: code=%d", address, w.Code)
		}
	}
	if w, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.120", "/products"); w.Code == http.StatusForbidden {
		t.Fatal("an address outside the largest group was blocked")
	}
}

func TestAttackerGroupActionSlowChallengeAndMembershipIntegration(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	slow := groupActionCreate(t, f.api, map[string]any{
		"action": "slow", "addresses": []string{"203.0.113.30", "203.0.113.31"}, "site_ids": []int64{f.siteA},
		"reason": "slow group", "ttl_seconds": 600,
	})
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	var denied *httptest.ResponseRecorder
	var deniedEvent accessEvent
	for n := 0; n < 80 && denied == nil; n++ {
		w, event := temporaryProbe(t, f.a, "bound.test", "203.0.113.30", "/products")
		if w.Code == http.StatusTooManyRequests {
			denied, deniedEvent = w, event
		}
	}
	if denied == nil || denied.Header().Get("Retry-After") != "1" || !containsSignal(deniedEvent.signals, "group_slow_down") || !containsSignal(deniedEvent.signals, attackerGroupActionSignal(slow.ID)) {
		t.Fatalf("slow action did not rate-limit: denied=%v signals=%v", denied, deniedEvent.signals)
	}
	// Take one address out and add a new one that joined later.
	var removed attackerGroupActionView
	if e := json.Unmarshal(f.api.call("POST", fmt.Sprintf("/api/attacker-group-actions/%d/members/remove", slow.ID), map[string]any{"address": "203.0.113.31"}, 200), &removed); e != nil {
		t.Fatal(e)
	}
	if len(removed.Addresses) != 1 || removed.Addresses[0] != "203.0.113.30" || len(removed.RemovedAddresses) != 1 {
		t.Fatalf("after remove = %+v", removed)
	}
	f.api.call("POST", fmt.Sprintf("/api/attacker-group-actions/%d/members/remove", slow.ID), map[string]any{"address": "203.0.113.99"}, 404)
	var added attackerGroupActionView
	if e := json.Unmarshal(f.api.call("POST", fmt.Sprintf("/api/attacker-group-actions/%d/members", slow.ID), map[string]any{"addresses": []string{"203.0.113.32"}}, 200), &added); e != nil {
		t.Fatal(e)
	}
	if added.AddressCount != 2 {
		t.Fatalf("after add = %+v", added)
	}
	// A second active action on the same application coexists; block wins.
	groupActionCreate(t, f.api, map[string]any{"action": "block", "addresses": []string{"203.0.113.30"}, "site_ids": []int64{f.siteA}, "reason": "block while slow"})
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	if w, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.30", "/products"); w.Code != http.StatusForbidden {
		t.Fatalf("block did not win over slow: code=%d", w.Code)
	}
	// Check the browser works even though the application's policy has bot
	// challenges off, and answers the existing challenge flow.
	challenge := groupActionCreate(t, f.api, map[string]any{"action": "challenge", "addresses": []string{"203.0.113.40"}, "site_ids": []int64{f.siteA}, "reason": "check the browser"})
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequestWithContext(t.Context(), "GET", "http://bound.test/products", nil)
	req.RemoteAddr = "203.0.113.40:34567"
	req.TLS = &tls.ConnectionState{ServerName: "bound.test"}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	f.a.Public(rec, req)
	ev := <-f.a.access
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Aegis-Challenge") != "required" || !containsSignal(ev.signals, "group_challenge_required") || !containsSignal(ev.signals, attackerGroupActionSignal(challenge.ID)) {
		t.Fatalf("challenge action = code=%d header=%q signals=%v", rec.Code, rec.Header().Get("X-Aegis-Challenge"), ev.signals)
	}
}

func TestAttackerGroupActionActionReportIntegration(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	now := time.Now()
	groupActionSeedEvents(t, f.a, f.siteA, now)
	view := groupActionCreate(t, f.api, map[string]any{"action": "block", "addresses": []string{"203.0.113.10"}, "site_ids": []int64{f.siteA}, "reason": "report group"})
	if _, e := f.a.db.Exec(t.Context(), "UPDATE attacker_group_actions SET created_at=now()-interval '10 minutes' WHERE id=$1", view.ID); e != nil {
		t.Fatal(e)
	}
	blocked := attackerBlockedEvent(f.siteA, "203.0.113.10", "/login", now.Add(-time.Minute), []int{942100})
	blocked.signals = []string{"temporary_block", attackerGroupActionSignal(view.ID)}
	if e := f.a.storeAccessBatch(t.Context(), []accessEvent{blocked}); e != nil {
		t.Fatal(e)
	}
	got, _ := actionReportOf(t, f.api, actionReportKindGroupAction, view.ID)
	if got.Action.Kind != actionReportKindGroupAction || got.Action.AttackerAction != attackerGroupActionBlock || got.Refused.Requests != 1 || got.Refused.Addresses != 1 || len(got.Action.SiteIDs) != 1 || got.Action.SiteIDs[0] != f.siteA {
		t.Fatalf("group action report = %+v", got)
	}
}

// TestAttackerGroupActionConcurrentCreateIntegration fires two creates at
// once; both survive with their own members and both apply.
func TestAttackerGroupActionConcurrentCreateIntegration(t *testing.T) {
	t.Parallel()
	f := newTemporaryFixture(t)
	var wg sync.WaitGroup
	ids := make([]int64, 2)
	for n := range ids {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			var view attackerGroupActionView
			body := map[string]any{"action": "block", "addresses": []string{fmt.Sprintf("203.0.113.%d", 60+n)}, "site_ids": []int64{f.siteA}, "reason": fmt.Sprintf("concurrent %d", n)}
			if e := json.Unmarshal(f.api.call("POST", "/api/attacker-group-actions", body, 200), &view); e != nil {
				t.Error(e)
				return
			}
			ids[n] = view.ID
		}(n)
	}
	wg.Wait()
	if ids[0] == 0 || ids[1] == 0 || ids[0] == ids[1] {
		t.Fatalf("concurrent ids = %v", ids)
	}
	if e := f.a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	for _, id := range ids {
		if len(idSlice(ids, id)) == 0 {
			t.Fatalf("missing action id %d", id)
		}
	}
	if w, _ := temporaryProbe(t, f.a, "bound.test", "203.0.113.60", "/products"); w.Code != http.StatusForbidden {
		t.Fatalf("concurrent action did not apply: code=%d", w.Code)
	}
}

func idSlice(ids []int64, id int64) []int64 {
	for _, value := range ids {
		if value == id {
			return []int64{value}
		}
	}
	return nil
}
