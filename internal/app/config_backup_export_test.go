package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"
)

// TestConfigExportSettingsSections proves the settings section carries the
// AI provider and geolocation sources when the deployment has them: branches
// the restore drill's empty deployment does not reach.
func TestConfigExportSettingsSections(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	c := testAPI{t, &http.Client{Jar: jar, Timeout: 10 * time.Second}, server.URL, ""}
	drillLogin(t, &c, cfg, "admin", "settings sections password")

	ctx := context.Background()
	if _, e = a.db.Exec(ctx, "INSERT INTO ai_provider(id,base_url,key_cipher,key_id,model,models,checked_at,revision) VALUES(true,$1,NULL,'',$2,$3,NULL,1)", "https://api.example.com", "drill-model", []byte(`["m-a","m-b"]`)); e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, "INSERT INTO geo_sources(kind,enabled,auto_sync,status,next_sync) VALUES('country',true,false,'queued',now())"); e != nil {
		t.Fatal(e)
	}

	exported := c.call("GET", "/api/config-export", nil, 200)
	var bundle configBundle
	if e := json.Unmarshal(exported, &bundle); e != nil {
		t.Fatal(e)
	}
	provider := bundle.Settings.AIProvider
	if provider == nil {
		t.Fatal("export omitted the AI provider")
	}
	if provider.BaseURL != "https://api.example.com" || provider.Model != "drill-model" {
		t.Fatalf("provider fields: %+v", provider)
	}
	if len(provider.Models) != 2 || provider.Models[0] != "m-a" || provider.Models[1] != "m-b" {
		t.Fatalf("provider models: %v", provider.Models)
	}
	if len(bundle.Settings.GeoSources) != 1 {
		t.Fatalf("geo sources: %+v", bundle.Settings.GeoSources)
	}
	geo := bundle.Settings.GeoSources[0]
	if geo.Kind != "country" || !geo.Enabled || geo.AutoSync {
		t.Fatalf("geo source fields: %+v", geo)
	}
}
