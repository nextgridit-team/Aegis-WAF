package app

import (
	"encoding/json"
	"fmt"
	"testing"
)

type protectionSettingsListRow struct {
	SiteID   int64              `json:"site_id"`
	Name     string             `json:"name"`
	Settings ProtectionSettings `json:"settings"`
	Default  bool               `json:"default"`
}

func TestProtectionSettingsListIncludesDefaults(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	savedSite := f.site(t, "Saved settings")
	defaultSite := f.site(t, "Default settings")
	saved := defaultProtection()
	saved.Mode = "observe"
	saved.RequestsPerSecond = 42
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", savedSite), saved, 200)

	var rows []protectionSettingsListRow
	if e := json.Unmarshal(f.api.call("GET", "/api/protection-settings", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	bySite := map[int64]protectionSettingsListRow{}
	for _, row := range rows {
		bySite[row.SiteID] = row
	}
	savedRow, ok := bySite[savedSite]
	if !ok || savedRow.Default || savedRow.Name != "Saved settings" || savedRow.Settings.RequestsPerSecond != 42 || savedRow.Settings.Mode != "observe" {
		t.Fatalf("saved row = %+v present=%v", savedRow, ok)
	}
	defaultRow, ok := bySite[defaultSite]
	if !ok || !defaultRow.Default || defaultRow.Name != "Default settings" {
		t.Fatalf("default row = %+v present=%v", defaultRow, ok)
	}
	want := defaultProtection()
	wantRaw, e := json.Marshal(want)
	if e != nil {
		t.Fatal(e)
	}
	gotRaw, e := json.Marshal(defaultRow.Settings)
	if e != nil {
		t.Fatal(e)
	}
	if string(gotRaw) != string(wantRaw) {
		t.Fatalf("default settings = %s want %s", gotRaw, wantRaw)
	}
}
