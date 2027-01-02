package app

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestUpdateCheckPostgresVersionFindings(t *testing.T) {
	tooOld := UpdateCheckReport{}
	recordUpdateCheckPostgresVersion(&tooOld, 14)
	if tooOld.PostgresMajor != 14 || len(tooOld.Problems) != 1 || !strings.Contains(tooOld.Problems[0], "too old") {
		t.Fatalf("major 14 findings = %+v", tooOld)
	}
	older := UpdateCheckReport{}
	recordUpdateCheckPostgresVersion(&older, 17)
	if len(older.Problems) != 0 || len(older.Notes) != 1 || !older.Attention || !strings.Contains(older.Notes[0], "older than the supported") {
		t.Fatalf("major 17 findings = %+v", older)
	}
	supported := UpdateCheckReport{}
	recordUpdateCheckPostgresVersion(&supported, 18)
	if len(supported.Problems) != 0 || len(supported.Notes) != 0 || supported.Attention {
		t.Fatalf("major 18 findings = %+v", supported)
	}
}

func TestUpdateCheckRequiredHeadroom(t *testing.T) {
	if got := requiredUpdateHeadroomBytes(0); got != updateCheckMinHeadroomBytes {
		t.Fatalf("empty database headroom = %d, want %d", got, updateCheckMinHeadroomBytes)
	}
	large := int64(4) << 30
	if got := requiredUpdateHeadroomBytes(large); got != large/updateCheckHeadroomFraction {
		t.Fatalf("large database headroom = %d, want %d", got, large/updateCheckHeadroomFraction)
	}
}

func mustPolicyRow(t *testing.T, id int64, spec policySpec) storedPolicyRow {
	t.Helper()
	raw, e := json.Marshal(spec)
	if e != nil {
		t.Fatal(e)
	}
	return storedPolicyRow{ID: id, Revision: 1, Raw: raw, Spec: spec}
}

func TestUpdateCheckPolicyRuleAndSettingDiff(t *testing.T) {
	beforeSpec := policySpec{
		Name: "Follower", Mode: "observe", Groups: []policyGroup{},
		Community: &policyCommunity{Enabled: true, Mode: "inherit", UpdateMode: "follow", Rules: []policyRule{{RuleID: 10}, {RuleID: 11}}},
	}
	afterSpec := policySpec{
		Name: "Follower", Mode: "observe", Groups: []policyGroup{},
		Community: &policyCommunity{Enabled: true, Mode: "inherit", UpdateMode: "follow", Selection: "recommended", Rules: []policyRule{{RuleID: 10}, {RuleID: 12}}},
	}
	change, changed, e := policyChangeFor(7, &[]storedPolicyRow{mustPolicyRow(t, 7, beforeSpec)}[0], &[]storedPolicyRow{mustPolicyRow(t, 7, afterSpec)}[0])
	if e != nil || !changed {
		t.Fatalf("changed=%t err=%v", changed, e)
	}
	if change.RulesBefore != 2 || change.RulesAfter != 2 {
		t.Fatalf("rule counts = %d -> %d", change.RulesBefore, change.RulesAfter)
	}
	if !reflect.DeepEqual(change.AddedRuleIDs, []int64{12}) || !reflect.DeepEqual(change.RemovedRuleIDs, []int64{11}) {
		t.Fatalf("rule ids added=%v removed=%v", change.AddedRuleIDs, change.RemovedRuleIDs)
	}
	selection := false
	for _, setting := range change.Settings {
		if strings.Contains(setting.Path, "rules") {
			t.Fatalf("rule list reported as a setting: %+v", setting)
		}
		if setting.Path == "community_mitigations.selection" && setting.Before == "(not set)" && setting.After == "recommended" {
			selection = true
		}
	}
	if !selection {
		t.Fatalf("selection setting not reported: %+v", change.Settings)
	}
}

func TestUpdateCheckUnknownJSONFieldsNested(t *testing.T) {
	raw, e := json.Marshal(map[string]any{
		"name":          "Policy",
		"mode":          "block",
		"legacy_option": true,
		"community_mitigations": map[string]any{
			"enabled": true, "old_switch": "x",
			"rules": []any{},
		},
		"managed_signatures": map[string]any{"mode": "off", "ancient": 1},
	})
	if e != nil {
		t.Fatal(e)
	}
	paths, e := unknownJSONFields(reflect.TypeOf(policySpec{}), raw)
	if e != nil {
		t.Fatal(e)
	}
	want := []string{"community_mitigations.old_switch", "legacy_option", "managed_signatures.ancient"}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("unknown paths = %v, want %v", paths, want)
	}
}

func TestUpdateCheckSettingsHideUnsafeValues(t *testing.T) {
	if got := describeSetting(settingValue{Value: "http://203.0.113.7/", Present: true}); got != "(value not shown)" {
		t.Fatalf("URL setting rendered as %q", got)
	}
	if got := describeSetting(settingValue{Value: "recommended", Present: true}); got != "recommended" {
		t.Fatalf("safe token rendered as %q", got)
	}
	if got := describeSettingList([]any{"wordpress", "application/json"}); got != "2 items" {
		t.Fatalf("unsafe list rendered as %q", got)
	}
}

func TestUpdateCheckSanitizedText(t *testing.T) {
	cfg := Config{DatabaseURL: "postgres://aegis_waf:supersecret@db.internal:5432/aegis_waf?sslmode=disable"}
	message := "connect to db.internal:5432 as aegis_waf with supersecret failed for 203.0.113.9 via postgres://aegis_waf:supersecret@db.internal:5432/aegis_waf, dial tcp [::1]:15432 from 2001:db8::5 and fe80::1%eth0 refused"
	got := SanitizeUpdateCheckText(message, cfg)
	for _, hidden := range []string{"db.internal", "supersecret", "aegis_waf", "203.0.113.9", "::1", "2001:db8::5", "fe80::1"} {
		if strings.Contains(got, hidden) {
			t.Fatalf("sanitized text still contains %q: %s", hidden, got)
		}
	}
	if !strings.Contains(got, "[address]:15432") {
		t.Fatalf("bracketed IPv6 form not redacted as [address]: %s", got)
	}
	if plain := SanitizeUpdateCheckText("the added value failed", cfg); plain != "the added value failed" {
		t.Fatalf("ordinary text changed to %q", plain)
	}
	if safePolicyDisplayName("ordinary.example.com") != "" {
		t.Fatal("a host-name-shaped policy name was kept")
	}
	if got := policyLabel("ordinary.example.com", 4); got != "#4" {
		t.Fatalf("unsafe policy label = %q", got)
	}
}

func TestUpdateCheckUnknownSettingsReported(t *testing.T) {
	cfg := testDB(t)
	conn := updateCheckTestConn(t, cfg)
	baseline := updateCheckBaselinePolicyID(t, conn)
	updateCheckTestExec(t, conn, `INSERT INTO policies(spec)
SELECT jsonb_set(spec,'{community_mitigations,old_choice}','"secretvalue"') || '{"legacy_option":true}'::jsonb
FROM policies WHERE id=$1`, baseline)
	before := updateCheckDatabaseFingerprint(t, conn)
	report, e := CheckUpdate(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	after := updateCheckDatabaseFingerprint(t, conn)
	if before != after {
		t.Fatalf("the database changed during the check:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	rendered := RenderUpdateCheck(report)
	if report.Result != UpdateCheckLookFirst {
		t.Fatalf("result = %q, want look at this first:\n%s", report.Result, rendered)
	}
	for _, want := range []string{"legacy_option", "community_mitigations.old_choice"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("unknown setting %q not reported:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "secretvalue") {
		t.Fatalf("unknown setting value leaked:\n%s", rendered)
	}
}
