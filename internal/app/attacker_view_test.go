package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// attackerTestRow builds one synthetic stored request for the grouping tests.
func attackerTestRow(peer, path string, at time.Time, status int, rules ...int64) attackerRow {
	blocked := status == 403
	row := attackerRow{
		at: at, peer: peer, siteID: 1, siteName: "Cloud", method: "GET",
		pathClass: path, blocked: blocked, responseSource: "upstream",
	}
	if blocked {
		row.responseSource = "waf"
	}
	for _, id := range rules {
		row.addRule(id)
	}
	return row
}

// attackerTestBounds are the shipped defaults with small limits.
func attackerTestBounds() attackerBounds {
	return attackerBounds{RowLimit: attackerRowLimit, AddressLimit: attackerAddressLimit,
		GroupLimit: attackerGroupLimit, AddressListLimit: attackerAddressListLimit}
}

func TestAttackerViewOneAttackerWithFiftyAddressesIsOneGroup(t *testing.T) {
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	rows := []attackerRow{}
	for n := range 50 {
		peer := fmt.Sprintf("198.51.100.%d", n+1)
		at := base.Add(time.Duration(n) * time.Second)
		rows = append(rows,
			attackerTestRow(peer, "/login", at, 403, 942100, 949110),
			attackerTestRow(peer, "/account", at.Add(2*time.Second), 200),
		)
	}
	got := aggregateAttackerRows(rows, attackerTestBounds())
	if len(got.groups) != 1 {
		t.Fatalf("groups = %d, want one group for 50 linked addresses", len(got.groups))
	}
	group := got.groups[0]
	if group.AddressCount != 50 || len(group.Addresses) != 50 || group.AddressesOmitted != 0 {
		t.Fatalf("addresses = %d shown %d omitted %d", group.AddressCount, len(group.Addresses), group.AddressesOmitted)
	}
	if group.GotThrough != 50 || group.Blocked != 50 || group.Observed != 0 || group.Requests != 100 {
		t.Fatalf("counts = %+v", group)
	}
	if len(group.Applications) != 1 || group.Applications[0].SiteID != 1 || group.Applications[0].Name != "Cloud" {
		t.Fatalf("applications = %+v", group.Applications)
	}
	if group.FirstSeen != base || group.LastSeen != base.Add(49*time.Second+2*time.Second) {
		t.Fatalf("span = %s .. %s", group.FirstSeen, group.LastSeen)
	}
	if len(group.Tried.Rules) != 2 || group.Tried.Rules[0].RuleID != 942100 || group.Tried.Rules[0].Count != 50 {
		t.Fatalf("tried rules = %+v", group.Tried.Rules)
	}
	if len(group.Tried.Rules) != 2 || group.Tried.Rules[1].RuleID != 949110 || group.Tried.Rules[1].Count != 50 {
		t.Fatalf("tried rules = %+v", group.Tried.Rules)
	}
	if len(group.Tried.Paths) != 2 || len(group.Tried.Methods) != 1 || group.Tried.Methods[0] != "GET" {
		t.Fatalf("tried = %+v", group.Tried)
	}
	if strings.Join(group.Signs, ",") != "rules,paths,timing" {
		t.Fatalf("signs = %v", group.Signs)
	}
	if group.Confidence != "high" || group.ConfidenceText != "High confidence" {
		t.Fatalf("confidence = %s %q", group.Confidence, group.ConfidenceText)
	}
	if group.Why != "Shares the same matched rules, the same path order and a similar request timing." {
		t.Fatalf("why = %q", group.Why)
	}
	if strings.Contains(group.Why, group.ConfidenceText) {
		t.Fatalf("why repeats the confidence label: %q", group.Why)
	}
	if len(got.reasons) != 0 {
		t.Fatalf("incomplete reasons = %v", got.reasons)
	}
}

func TestAttackerViewOneSharedSignNeverGroups(t *testing.T) {
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	rows := []attackerRow{}
	for n := range 50 {
		rows = append(rows, attackerTestRow(fmt.Sprintf("198.51.100.%d", n+1),
			fmt.Sprintf("/probe/%d", n), base, 403, 942100))
	}
	got := aggregateAttackerRows(rows, attackerTestBounds())
	if len(got.groups) != 0 {
		t.Fatalf("one shared rule alone formed %d groups: %+v", len(got.groups), got.groups)
	}
}

func TestAttackerViewOrdinaryVisitorsDoNotGroup(t *testing.T) {
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	company := []attackerRow{}
	for n := range 50 {
		company = append(company, attackerTestRow("198.51.100.7",
			fmt.Sprintf("/page/%d", n%9), base.Add(time.Duration(n)*time.Second), 200))
	}
	if got := aggregateAttackerRows(company, attackerTestBounds()); len(got.groups) != 0 {
		t.Fatalf("50 ordinary visitors behind one company address formed %d groups", len(got.groups))
	}
	sameBrowser := []attackerRow{}
	for n := range 50 {
		peer := fmt.Sprintf("198.51.100.%d", n+1)
		first := attackerTestRow(peer, "/", base, 200)
		first.signals = []string{"automation_user_agent"}
		second := attackerTestRow(peer, "/home", base.Add(2*time.Second), 200)
		second.signals = []string{"automation_user_agent"}
		sameBrowser = append(sameBrowser, first, second)
	}
	if got := aggregateAttackerRows(sameBrowser, attackerTestBounds()); len(got.groups) != 0 {
		t.Fatalf("50 ordinary visitors with the same browser signal formed %d groups: %+v", len(got.groups), got.groups)
	}
}

func TestAttackerViewFingerprintSign(t *testing.T) {
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	rows := []attackerRow{}
	for _, peer := range []string{"198.51.100.1", "198.51.100.2"} {
		row := attackerTestRow(peer, "/login", base, 403)
		row.fingerprint = "hmac-fingerprint-value"
		rows = append(rows, row)
	}
	got := aggregateAttackerRows(rows, attackerTestBounds())
	if len(got.groups) != 1 {
		t.Fatalf("fingerprint and path group count = %d", len(got.groups))
	}
	group := got.groups[0]
	if strings.Join(group.Signs, ",") != "fingerprint,paths" || group.Confidence != "high" {
		t.Fatalf("fingerprint group signs=%v confidence=%s", group.Signs, group.Confidence)
	}
	if group.Why != "Shares the connection fingerprint and the same path order." {
		t.Fatalf("fingerprint why = %q", group.Why)
	}
	// A shared fingerprint alone, with distinct paths and no timing, is one
	// shared sign and must not form a group.
	single := []attackerRow{}
	for n, peer := range []string{"198.51.100.1", "198.51.100.2"} {
		row := attackerTestRow(peer, fmt.Sprintf("/one/%d", n), base, 403)
		row.fingerprint = "hmac-fingerprint-value"
		single = append(single, row)
	}
	if got := aggregateAttackerRows(single, attackerTestBounds()); len(got.groups) != 0 {
		t.Fatalf("a shared fingerprint alone formed %d groups", len(got.groups))
	}
}

func TestAttackerViewLimitsMarkTheAnswerIncomplete(t *testing.T) {
	base := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	rows := []attackerRow{
		attackerTestRow("198.51.100.1", "/a", base, 403, 942100),
		attackerTestRow("198.51.100.2", "/a", base, 403, 942100),
		attackerTestRow("198.51.100.3", "/a", base, 403, 942100),
	}
	rowBounds := attackerTestBounds()
	rowBounds.RowLimited = true
	rowLimited := aggregateAttackerRows(rows[:2], rowBounds)
	if !attackerReasonsContain(rowLimited.reasons, "row_limit") {
		t.Fatalf("row-limited reasons = %v", rowLimited.reasons)
	}
	addressBounds := attackerTestBounds()
	addressBounds.AddressLimit = 1
	addressLimited := aggregateAttackerRows(rows, addressBounds)
	if addressLimited.addressesConsidered != 1 || !attackerReasonsContain(addressLimited.reasons, "address_limit") || len(addressLimited.groups) != 0 {
		t.Fatalf("address-limited aggregate = %+v", addressLimited)
	}
	twoGroups := []attackerRow{}
	for n := range 4 {
		peer := fmt.Sprintf("198.51.100.%d", n+1)
		path := "/a"
		rule := int64(942100)
		if n >= 2 {
			path, rule = "/b", 941100
		}
		twoGroups = append(twoGroups, attackerTestRow(peer, path, base, 403, rule))
	}
	groupBounds := attackerTestBounds()
	groupBounds.GroupLimit = 1
	groupLimited := aggregateAttackerRows(twoGroups, groupBounds)
	if len(groupLimited.groups) != 1 || groupLimited.groupOmitted != 1 || !attackerReasonsContain(groupLimited.reasons, "group_limit") {
		t.Fatalf("group-limited aggregate = %+v", groupLimited)
	}
}

// attackerReasonsContain reports whether a reason code is listed once.
func attackerReasonsContain(reasons []string, want string) bool {
	for _, reason := range reasons {
		if reason == want {
			return true
		}
	}
	return false
}

func TestAttackerViewQueryParsing(t *testing.T) {
	for _, tc := range []struct {
		target  string
		minutes int
	}{
		{"/api/attackers", attackerDefaultMinutes},
		{"/api/attackers?minutes=60&site_id=3&result=blocked", 60},
		{"/api/attackers?minutes=1&client_ip=198.51.100.0%2F24&exclude_local=true", 1},
	} {
		request := httptest.NewRequestWithContext(context.Background(), "GET", tc.target, nil)
		got, e := parseAttackerViewQuery(request)
		if e != nil || got.minutes != tc.minutes {
			t.Fatalf("parseAttackerViewQuery(%s) = %+v, %v", tc.target, got, e)
		}
	}
	for _, target := range []string{
		"/api/attackers?minutes=2", "/api/attackers?minutes=abc", "/api/attackers?parts=top",
		"/api/attackers?site_id=abc", "/api/attackers?unknown=1", "/api/attackers?source=space",
	} {
		request := httptest.NewRequestWithContext(context.Background(), "GET", target, nil)
		if _, e := parseAttackerViewQuery(request); e == nil {
			t.Fatalf("parseAttackerViewQuery(%s) accepted an invalid query", target)
		}
	}
}

func TestAttackerViewToolRegistrationAndInput(t *testing.T) {
	var tool *agentTool
	for _, candidate := range (&App{}).agentTools() {
		if candidate.name == "get_attacker_view" {
			copied := candidate
			tool = &copied
			break
		}
	}
	if tool == nil {
		t.Fatal("get_attacker_view is not registered")
	}
	if tool.scope != "evidence" || tool.method != "GET" || !tool.body || tool.needsID {
		t.Fatalf("get_attacker_view tool = %+v", *tool)
	}
	spec := agentToolInput("get_attacker_view")
	if !spec.optional || spec.schema == nil {
		t.Fatalf("get_attacker_view input schema = %+v", spec)
	}
	properties, ok := spec.schema["properties"].(map[string]any)
	if !ok || len(properties) != len(attackerViewInputKeys) {
		t.Fatalf("get_attacker_view input properties = %#v", spec.schema["properties"])
	}
	if _, hasParts := properties["parts"]; hasParts {
		t.Fatal("get_attacker_view input must not accept parts")
	}
	query, e := attackerViewQueryFromInput(json.RawMessage(`{"minutes":15,"site_id":7,"result":"blocked"}`))
	if e != nil || !strings.Contains(query, "minutes=15") || !strings.Contains(query, "site_id=7") || !strings.Contains(query, "result=blocked") {
		t.Fatalf("attackerViewQueryFromInput = %q, %v", query, e)
	}
	for _, input := range []string{`{"extra":1}`, `{"parts":["top"]}`, `{"minutes":"fifteen"}`} {
		if _, e := attackerViewQueryFromInput(json.RawMessage(input)); e == nil {
			t.Fatalf("attackerViewQueryFromInput(%s) accepted invalid input", input)
		}
	}
	if query, e := attackerViewQueryFromInput(nil); e != nil || query != "" {
		t.Fatalf("empty attacker input = %q, %v", query, e)
	}
}
