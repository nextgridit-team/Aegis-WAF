package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// TestLiveAttackDrillOneCallIntegration replays the live-attack drill's
// request shape: one attacker peer sends six scanner probes and three classic
// attack requests; one legitimate client sends four benign requests. One
// summary call must give the blocked groups with their rule ids, the attacker
// address, and the count of allowed requests from the blocked addresses.
func TestLiveAttackDrillOneCallIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live attack drill summary password")
	portal := liveSummarySite(t, c, "Portal", "portal.example.com")
	docs := liveSummarySite(t, c, "Docs", "docs.example.com")
	now := time.Now()
	attacker, legit := "198.51.100.50", "198.51.100.60"
	event := func(site int64, path, peer string, ruleIDs []int) accessEvent {
		return accessEvent{site: site, at: now, method: "GET", status: 403, pathClass: path, host: "portal.example.com",
			peer: peer, country: "NL", blocked: true, managed: managedSignatureResult{SetID: "test-set", Version: "1", Mode: "block", RuleIDs: ruleIDs}}
	}
	allowed := func(site int64, path, peer, host, country string) accessEvent {
		return accessEvent{site: site, at: now, method: "GET", status: 404, pathClass: path, host: host, peer: peer, country: country, blocked: false}
	}
	batch := []accessEvent{
		// Five blocked shapes across four path classes and four rule sets.
		event(portal, "/file", attacker, []int{930100, 930110, 930120, 932160, 949110}),
		event(portal, "/search", attacker, []int{941100, 941110, 941160, 941390, 949110}),
		event(portal, "/.env", attacker, []int{930130, 949110}),
		event(portal, "/config.json", attacker, []int{930130, 949110}),
		event(portal, "/item", attacker, []int{942100, 949110}),
		// Four allowed scanner probes from the same attacker address.
		allowed(portal, "/admin", attacker, "portal.example.com", "NL"),
		allowed(portal, "/phpmyadmin", attacker, "portal.example.com", "NL"),
		allowed(portal, "/server-status", attacker, "portal.example.com", "NL"),
		allowed(portal, "/wp-login.php", attacker, "portal.example.com", "NL"),
		// Legitimate traffic on both applications.
		allowed(portal, "/", legit, "portal.example.com", "US"),
		allowed(portal, "/search", legit, "portal.example.com", "US"),
		allowed(docs, "/", legit, "docs.example.com", "US"),
		allowed(docs, "/guide", legit, "docs.example.com", "US"),
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	body := c.call("GET", "/api/live-traffic/summary?minutes=5&site_id="+itoa(portal), nil, 200)
	if len(body) > liveSummaryByteBudget {
		t.Fatalf("drill summary is %d bytes, want at most %d", len(body), liveSummaryByteBudget)
	}
	summary := liveSummaryOf(t, body)
	if summary.Totals.Requests != 11 || summary.Totals.Blocked != 5 || summary.Totals.Allowed != 6 {
		t.Fatalf("drill totals = %+v", summary.Totals)
	}
	if summary.Totals.Internet.Requests != 11 || summary.Totals.LAN.Requests != 0 {
		t.Fatalf("drill source split = %+v", summary.Totals)
	}
	if len(summary.Groups.Items) == 0 || summary.Groups.AllowedFromBlockedPeers != 4 {
		t.Fatalf("drill groups = %+v", summary.Groups)
	}
	foundRuleSets := map[string]bool{}
	for _, group := range summary.Groups.Items {
		foundRuleSets[group.RuleSet] = true
		if group.Blocked == 0 || len(group.TopClients) == 0 {
			t.Fatalf("empty group = %+v", group)
		}
		if group.TopClients[0].Address != attacker {
			t.Fatalf("group's main client = %+v", group.TopClients[0])
		}
	}
	for _, want := range []string{"930100,930110,930120,932160,949110", "941100,941110,941160,941390,949110", "930130,949110", "942100,949110"} {
		if !foundRuleSets[want] {
			t.Errorf("rule set %q missing from the grouped answer: %v", want, foundRuleSets)
		}
	}
	if len(summary.Top.StoppedAddresses) == 0 || summary.Top.StoppedAddresses[0].Address != attacker || summary.Top.StoppedAddresses[0].Blocked != 5 {
		t.Fatalf("stopped addresses = %+v", summary.Top.StoppedAddresses)
	}
	sources := map[string]liveSummaryCountry{}
	for _, country := range summary.Sources.Countries {
		sources[country.Country] = country
	}
	if nl := sources["NL"]; nl.Allowed != 4 || nl.Blocked != 5 {
		t.Fatalf("NL source = %+v", nl)
	}
	if us := sources["US"]; us.Allowed != 2 || us.Blocked != 0 {
		t.Fatalf("US source = %+v", us)
	}
	if summary.Status.State != liveStatusStateQuiet || summary.Status.Code != liveStatusQuiet {
		t.Fatalf("five small-kind blocks are below the status limits: %+v", summary.Status)
	}
	if summary.Status.Message != "5 attack attempts from 1 address were blocked; 4 other requests from the same address were answered." {
		t.Fatalf("drill quiet message = %q", summary.Status.Message)
	}
	// The one call also names the blocked peer and what got through from it
	// through the text search, without reading raw rows.
	bysummary := liveSummaryOf(t, c.call("GET", "/api/live-traffic/summary?minutes=5&site_id="+itoa(portal)+"&q=198.51.100.50", nil, 200))
	if bysummary.Totals.Requests != 9 || bysummary.Totals.Blocked != 5 || bysummary.Totals.Allowed != 4 {
		t.Fatalf("attacker view = %+v", bysummary.Totals)
	}
	var raw map[string]json.RawMessage
	if e := json.Unmarshal(body, &raw); e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"status", "incidents", "totals", "applications", "sources", "timeline", "top", "groups", "coverage"} {
		if _, ok := raw[part]; !ok {
			t.Errorf("summary part %q missing", part)
		}
	}
}
