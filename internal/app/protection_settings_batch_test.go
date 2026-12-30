package app

import (
	"encoding/json"
	"fmt"
	"testing"
)

type protectionSettingsBatchTestAnswer struct {
	Saved   bool                         `json:"saved"`
	Results []protectionSettingsBatchRow `json:"results"`
}

func fetchProtectionSettingsRows(t *testing.T, f protectionTestFixture) map[int64]protectionSettingsListRow {
	t.Helper()
	var rows []protectionSettingsListRow
	if e := json.Unmarshal(f.api.call("GET", "/api/protection-settings", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	out := map[int64]protectionSettingsListRow{}
	for _, row := range rows {
		out[row.SiteID] = row
	}
	return out
}

func TestProtectionSettingsBatchAppliesOverlayToEachApplication(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	savedSite := f.site(t, "Batch saved")
	defaultSite := f.site(t, "Batch default")
	existing := defaultProtection()
	existing.Mode = "block"
	existing.RequestsPerSecond = 25
	existing.Burst = 50
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", savedSite), existing, 200)

	change := map[string]any{
		"site_ids": []int64{savedSite, defaultSite},
		"settings": map[string]any{"trusted_proxies": []string{"198.51.100.0/24"}, "client_ip_header": "x-real-ip"},
	}
	raw := f.api.call("POST", "/api/protection-settings/batch", change, 200)
	var answer protectionSettingsBatchTestAnswer
	if e := json.Unmarshal(raw, &answer); e != nil {
		t.Fatal(e)
	}
	if !answer.Saved || len(answer.Results) != 2 || answer.Results[0].SiteID != savedSite || answer.Results[1].SiteID != defaultSite {
		t.Fatalf("batch answer = %s", raw)
	}
	saved := answer.Results[0].Settings
	if saved.Mode != "block" || saved.RequestsPerSecond != 25 || len(saved.TrustedProxies) != 1 || saved.TrustedProxies[0] != "198.51.100.0/24" || saved.ClientIPHeader != "x-real-ip" {
		t.Fatalf("saved application settings did not keep stored values beside the overlay: %+v", saved)
	}
	fresh := answer.Results[1].Settings
	if fresh.Mode != "off" || fresh.RequestsPerSecond != 20 || len(fresh.TrustedProxies) != 1 || fresh.TrustedProxies[0] != "198.51.100.0/24" || fresh.ClientIPHeader != "x-real-ip" {
		t.Fatalf("default application settings did not start from the defaults: %+v", fresh)
	}
	rows := fetchProtectionSettingsRows(t, f)
	for _, id := range []int64{savedSite, defaultSite} {
		row, ok := rows[id]
		if !ok || row.Default || len(row.Settings.TrustedProxies) != 1 || row.Settings.TrustedProxies[0] != "198.51.100.0/24" {
			t.Fatalf("stored row %d = %+v present=%v", id, row, ok)
		}
	}
}

func TestProtectionSettingsBatchIsAllOrNothingAndValidated(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	first := f.site(t, "Batch first")
	second := f.site(t, "Batch second")
	initial := map[string]any{
		"site_ids": []int64{first, second},
		"settings": map[string]any{"trusted_proxies": []string{"198.51.100.0/24"}},
	}
	f.api.call("POST", "/api/protection-settings/batch", initial, 200)

	// A missing application refuses the whole change: the first stays as it was.
	missing := map[string]any{
		"site_ids": []int64{first, 999999},
		"settings": map[string]any{"trusted_proxies": []string{"203.0.113.0/24"}, "client_ip_header": "cf-connecting-ip"},
	}
	raw := f.api.call("POST", "/api/protection-settings/batch", missing, 404)
	body := decodeRefusalBody(t, string(raw))
	if body.Code != codeNotFound || body.Field != "site_ids[1]" {
		t.Fatalf("missing application refusal = %+v", body)
	}
	rows := fetchProtectionSettingsRows(t, f)
	if got := rows[first].Settings.TrustedProxies; len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Fatalf("partial batch change was stored: %+v", rows[first].Settings)
	}
	if rows[second].Settings.ClientIPHeader != "x-forwarded-for" {
		t.Fatalf("second application changed by refused batch: %+v", rows[second].Settings)
	}

	// One application's stored burst conflicts with the shared overlay rate;
	// the refusal names both the application and the settings field.
	limited := map[string]any{
		"site_ids": []int64{first},
		"settings": map[string]any{"mode": "block", "requests_per_second": 80, "burst": 80},
	}
	f.api.call("POST", "/api/protection-settings/batch", limited, 200)
	conflict := map[string]any{
		"site_ids": []int64{second, first},
		"settings": map[string]any{"requests_per_second": 100},
	}
	raw = f.api.call("POST", "/api/protection-settings/batch", conflict, 400)
	body = decodeRefusalBody(t, string(raw))
	if body.Code != codeOutOfRange || body.Field != "settings.burst" || body.Received != float64(60) {
		t.Fatalf("conflict refusal = %+v", body)
	}
	rows = fetchProtectionSettingsRows(t, f)
	if rows[second].Settings.RequestsPerSecond != 20 || rows[first].Settings.RequestsPerSecond != 80 {
		t.Fatalf("refused batch changed stored settings: first=%+v second=%+v", rows[first].Settings, rows[second].Settings)
	}

	// List shape, unknown settings fields and empty overlays carry stable codes.
	raw = f.api.call("POST", "/api/protection-settings/batch", map[string]any{"site_ids": []int64{first, first}, "settings": map[string]any{"mode": "observe"}}, 400)
	body = decodeRefusalBody(t, string(raw))
	if body.Code != codeDuplicate || body.Field != "site_ids[1]" {
		t.Fatalf("duplicate site refusal = %+v", body)
	}
	raw = f.api.call("POST", "/api/protection-settings/batch", map[string]any{"site_ids": []int64{first}, "settings": map[string]any{"bogus_setting": true}}, 400)
	body = decodeRefusalBody(t, string(raw))
	if body.Code != codeUnknownField || body.Field != "settings.bogus_setting" || len(body.Allowed) == 0 {
		t.Fatalf("unknown settings refusal = %+v", body)
	}
	raw = f.api.call("POST", "/api/protection-settings/batch", map[string]any{"site_ids": []int64{first}, "settings": map[string]any{}}, 400)
	body = decodeRefusalBody(t, string(raw))
	if body.Code != codeMissingField || body.Field != "settings" {
		t.Fatalf("empty settings refusal = %+v", body)
	}
	raw = f.api.call("POST", "/api/protection-settings/batch", map[string]any{"site_ids": []int64{}, "settings": map[string]any{"mode": "observe"}}, 400)
	body = decodeRefusalBody(t, string(raw))
	if body.Code != codeMissingField || body.Field != "site_ids" {
		t.Fatalf("empty site list refusal = %+v", body)
	}
}

func TestProtectionSettingsBatchSimulatesAndSavesOneReceipt(t *testing.T) {
	a, api, session, first := refusalFixture(t)
	second := mustID(t, api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "Batch second app", "hostnames": []string{"refusal2.test"},
		"upstream": "http://127.0.0.1:9", "enabled": true,
	}, 200))
	if e := a.refresh(t.Context()); e != nil {
		t.Fatal(e)
	}
	change := map[string]any{
		"site_ids": []int64{first, second},
		"settings": map[string]any{"trusted_proxies": []string{"198.51.100.0/24"}, "client_ip_header": "x-real-ip"},
	}
	simulate := map[string]any{
		"method": "POST", "path": "/api/protection-settings/batch", "input": change,
		"test_payloads": []any{map[string]any{"name": "ordinary", "host": "refusal.test", "path": "/", "expected": "allow"}},
	}
	text, isErr := session.call("simulate_rule_impact", simulate)
	if isErr {
		t.Fatalf("batch simulation failed: %s", text)
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(text), &summary); e != nil {
		t.Fatal(e)
	}
	if summary.ID == "" || len(summary.Harness) != 1 || !summary.Harness[0].Passed {
		t.Fatalf("batch simulation issued no receipt: %s", text)
	}
	reported := map[int64]bool{}
	for _, row := range summary.Applications {
		reported[row.SiteID] = true
	}
	if !reported[first] || !reported[second] {
		t.Fatalf("batch simulation did not report every changed application: %s", text)
	}
	text, isErr = session.call("management_operation", map[string]any{
		"method": "POST", "path": "/api/protection-settings/batch", "input": change, "simulation_id": summary.ID,
	})
	if isErr {
		t.Fatalf("batch save with receipt failed: %s", text)
	}
	var saved protectionSettingsBatchTestAnswer
	if e := json.Unmarshal([]byte(text), &saved); e != nil {
		t.Fatal(e)
	}
	if !saved.Saved || len(saved.Results) != 2 {
		t.Fatalf("batch save answer = %s", text)
	}
	rows := map[int64]protectionSettingsListRow{}
	var listed []protectionSettingsListRow
	if e := json.Unmarshal(api.call("GET", "/api/protection-settings", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	for _, row := range listed {
		rows[row.SiteID] = row
	}
	for _, id := range []int64{first, second} {
		if len(rows[id].Settings.TrustedProxies) != 1 || rows[id].Settings.ClientIPHeader != "x-real-ip" {
			t.Fatalf("application %d was not saved: %+v", id, rows[id].Settings)
		}
	}
}
