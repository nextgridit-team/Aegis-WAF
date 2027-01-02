package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// attackerBaseEvent builds one stored request for the attacker-view tests.
func attackerBaseEvent(site int64, peer, path string, at time.Time, status int) accessEvent {
	return accessEvent{site: site, at: at, method: "GET", status: status, duration: 1,
		peer: peer, host: "attack.example.com", pathClass: path,
		responseSource: "upstream", signals: []string{}}
}

// attackerBlockedEvent builds one blocked request matching managed rules.
func attackerBlockedEvent(site int64, peer, path string, at time.Time, rules []int) accessEvent {
	event := attackerBaseEvent(site, peer, path, at, 403)
	event.blocked = true
	event.responseSource = "waf"
	event.managed = managedSignatureResult{SetID: "test-set", Version: "1", Mode: "block", RuleIDs: rules}
	return event
}

// attackerAllowedEvent builds one allowed request the application answered.
func attackerAllowedEvent(site int64, peer, path string, at time.Time) accessEvent {
	return attackerBaseEvent(site, peer, path, at, 200)
}

// attackerEventsForTest seeds one linked attacker group and ordinary visitors.
func attackerEventsForTest(site int64, now time.Time) []accessEvent {
	base := now.Add(-5 * time.Minute)
	events := []accessEvent{}
	for n := range 50 {
		peer := fmt.Sprintf("198.51.100.%d", n+1)
		at := base.Add(time.Duration(n) * 10 * time.Millisecond)
		events = append(events, attackerBlockedEvent(site, peer, "/login", at, []int{942100, 949110}))
		events = append(events, attackerAllowedEvent(site, peer, "/account", at.Add(2*time.Second)))
	}
	for n := range 50 {
		events = append(events, attackerAllowedEvent(site, "198.51.100.200", fmt.Sprintf("/page/%d", n%7),
			base.Add(time.Duration(n)*time.Second)))
	}
	for n := range 50 {
		peer := fmt.Sprintf("203.0.113.%d", n+1)
		first := attackerAllowedEvent(site, peer, "/", base)
		first.signals = []string{"automation_user_agent"}
		second := attackerAllowedEvent(site, peer, "/home", base.Add(2*time.Second))
		second.signals = []string{"automation_user_agent"}
		events = append(events, first, second)
	}
	return events
}

func TestAttackerViewIntegration(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Attacker app")
	now := time.Now()
	if e := f.a.storeAccessBatch(context.Background(), attackerEventsForTest(site, now)); e != nil {
		t.Fatal(e)
	}
	body := f.api.call("GET", fmt.Sprintf("/api/attackers?minutes=30&site_id=%d", site), nil, 200)
	var view attackerView
	if e := json.Unmarshal(body, &view); e != nil {
		t.Fatalf("attacker view is not JSON: %v: %.300s", e, body)
	}
	if view.Minutes != attackerDefaultMinutes || !view.Complete || len(view.IncompleteReasons) != 0 {
		t.Fatalf("view header = minutes=%d complete=%v reasons=%v", view.Minutes, view.Complete, view.IncompleteReasons)
	}
	if view.Limits.RowLimit != attackerRowLimit || view.Limits.AddressLimit != attackerAddressLimit || view.Limits.TimeLimitMS != int(attackerReadTimeout/time.Millisecond) {
		t.Fatalf("limits = %+v", view.Limits)
	}
	if view.Filters.SiteID != site || len(view.Groups) != 1 {
		t.Fatalf("groups = %d filters = %+v", len(view.Groups), view.Filters)
	}
	group := view.Groups[0]
	if group.AddressCount != 50 || len(group.Addresses) != 50 || group.AddressesOmitted != 0 {
		t.Fatalf("addresses = %d shown %d omitted %d", group.AddressCount, len(group.Addresses), group.AddressesOmitted)
	}
	for _, address := range group.Addresses {
		if address == "198.51.100.200" {
			t.Fatalf("ordinary company address joined the attacker group")
		}
		if !strings.HasPrefix(address, "198.51.100.") {
			t.Fatalf("unexpected address in attacker group: %q", address)
		}
	}
	if group.GotThrough != 50 || group.Blocked != 50 || group.Observed != 0 || group.Requests != 100 {
		t.Fatalf("group counts = %+v", group)
	}
	if len(group.Applications) != 1 || group.Applications[0].SiteID != site || group.Applications[0].Name != "Attacker app" {
		t.Fatalf("applications = %+v", group.Applications)
	}
	span := group.LastSeen.Sub(group.FirstSeen)
	if span < 2*time.Second || span > 4*time.Second {
		t.Fatalf("first/last span = %s, want about 2.5s", span)
	}
	if len(group.Tried.Rules) != 2 || group.Tried.Rules[0].RuleID != 942100 || group.Tried.Rules[0].Count != 50 {
		t.Fatalf("tried rules = %+v", group.Tried.Rules)
	}
	if len(group.Tried.Paths) != 2 || len(group.Tried.Methods) != 1 || group.Tried.Methods[0] != "GET" {
		t.Fatalf("tried = %+v", group.Tried)
	}
	if group.Confidence != "high" || group.ConfidenceText != "High confidence" || !strings.HasPrefix(group.Why, "Shares ") {
		t.Fatalf("confidence = %s %q %q", group.Confidence, group.ConfidenceText, group.Why)
	}
	if strings.Contains(group.Why, group.ConfidenceText) {
		t.Fatalf("why repeats the confidence label: %q", group.Why)
	}
	// The application-scoped filter hides everything else and the invalid query
	// is refused rather than silently widened.
	f.api.call("GET", "/api/attackers?minutes=2", nil, 400)
	f.api.call("GET", "/api/attackers?unknown=1", nil, 400)
}

func TestAttackerViewScopeAndErrorsIntegration(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	now := time.Now()
	base := now.Add(-time.Minute)
	events := []accessEvent{}
	for n := range 2 {
		peer := fmt.Sprintf("203.0.113.%d", n+1)
		events = append(events,
			attackerBlockedEvent(f.siteA, peer, "/login", base.Add(time.Duration(n)*10*time.Millisecond), []int{942100, 949110}),
			attackerAllowedEvent(f.siteA, peer, "/account", base.Add(time.Duration(n)*10*time.Millisecond+2*time.Second)),
		)
		other := fmt.Sprintf("203.0.113.%d", n+11)
		events = append(events,
			attackerBlockedEvent(f.siteB, other, "/admin", base, []int{941100, 949110}),
			attackerAllowedEvent(f.siteB, other, "/account", base.Add(2*time.Second)),
		)
	}
	if e := f.a.storeAccessBatch(context.Background(), events); e != nil {
		t.Fatal(e)
	}
	ownerBody := f.owner.call("GET", fmt.Sprintf("/api/attackers?minutes=30&site_id=%d", f.siteA), nil, 200)
	var ownerView attackerView
	if e := json.Unmarshal(ownerBody, &ownerView); e != nil {
		t.Fatalf("owner view: %v", e)
	}
	if len(ownerView.Groups) != 1 || ownerView.Groups[0].AddressCount != 2 {
		t.Fatalf("owner groups = %+v", ownerView.Groups)
	}
	limitedBody := f.limited.call("GET", "/api/attackers?minutes=30", nil, 200)
	var limited attackerView
	if e := json.Unmarshal(limitedBody, &limited); e != nil {
		t.Fatalf("limited view: %v", e)
	}
	if len(limited.Groups) != 1 || limited.Groups[0].AddressCount != 2 {
		t.Fatalf("limited groups = %+v", limited.Groups)
	}
	for _, group := range limited.Groups {
		for _, address := range group.Addresses {
			if address == "203.0.113.11" || address == "203.0.113.12" {
				t.Fatalf("scoped administrator saw another application's address %q", address)
			}
		}
		for _, app := range group.Applications {
			if app.SiteID != f.siteA {
				t.Fatalf("scoped administrator saw application %+v", app)
			}
		}
	}
	f.limited.call("GET", fmt.Sprintf("/api/attackers?minutes=30&site_id=%d", f.siteB), nil, 403)
	// The scoped key reaches the same handler and sees only its application.
	keyText, failed := f.key.call("get_attacker_view", map[string]any{"input": map[string]any{"minutes": 30}})
	if failed {
		t.Fatalf("scoped key attacker view failed: %s", keyText)
	}
	var keyView attackerView
	if e := json.Unmarshal([]byte(keyText), &keyView); e != nil {
		t.Fatalf("scoped key view: %v", e)
	}
	if len(keyView.Groups) != 1 || keyView.Groups[0].AddressCount != 2 || len(keyView.Groups[0].Addresses) != 2 || keyView.Groups[0].Addresses[0] != "203.0.113.1" {
		t.Fatalf("scoped key groups = %+v", keyView.Groups)
	}
	keyOutOfScope, failed := f.key.call("get_attacker_view", map[string]any{"input": map[string]any{"site_id": f.siteB}})
	if !failed || !strings.Contains(keyOutOfScope, "outside this key's application scope") {
		t.Fatalf("scoped key out-of-scope answer failed=%v: %s", failed, keyOutOfScope)
	}
	f.key.mustRefuse("management_read", map[string]any{"method": "GET", "path": "/api/attackers?site_id=" + fmt.Sprint(f.siteB)}, "outside this key's application scope")
}

func TestAttackerViewTimeLimitAnswersIncomplete(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	view, e := f.a.attackerViewFor(ctx, attackerDefaultMinutes, liveTrafficFilter{})
	if e != nil {
		t.Fatalf("expired time limit returned an error instead of an incomplete answer: %v", e)
	}
	if view.Complete || !attackerReasonsContain(view.IncompleteReasons, "time_limit") || view.Groups == nil || len(view.Groups) != 0 {
		t.Fatalf("time-limited view = %+v", view)
	}
	if view.Limits.TimeLimitMS != int(attackerReadTimeout/time.Millisecond) {
		t.Fatalf("time limit = %d ms", view.Limits.TimeLimitMS)
	}
}
