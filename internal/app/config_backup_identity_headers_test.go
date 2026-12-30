package app

// Configuration import tests for identity header conflicts (#1162). An import
// runs the site save path's conflict check against the identity settings the
// application keeps on the target deployment, so a bundle can never store a
// header operation that the runtime strip would silently remove.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type identityImportFixture struct {
	app  *App
	api  testAPI
	site int64
}

// newIdentityImportFixture sets up an administrator session and one
// application named "Identity import app" on host import.test.
func newIdentityImportFixture(t *testing.T) identityImportFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar, Timeout: 10 * time.Second}, server.URL, ""}
	drillLogin(t, &api, cfg, "admin", "import identity headers password")
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "Identity import app", "hostnames": []string{"import.test"},
		"upstream": "http://127.0.0.1:8080", "enabled": true, "redirect_https": false, "protection": defaultProtection(),
	}, 200))
	return identityImportFixture{app: a, api: api, site: site}
}

// seedImportIdentityHeader stores access settings whose username field names
// usernameHeader while forwarding is off and the field is not selected, the
// weakest state the runtime strip still covers.
func (f identityImportFixture) seedImportIdentityHeader(t *testing.T, usernameHeader string) {
	t.Helper()
	settings := map[string]any{
		"enabled": false, "provider_id": 0, "public_origin": "", "allowed_groups": []string{}, "session_minutes": 30,
		"identity_headers": map[string]any{
			"enabled":  false,
			"subject":  map[string]any{"enabled": false, "header": identityHeaderSubject},
			"username": map[string]any{"enabled": false, "header": usernameHeader},
			"email":    map[string]any{"enabled": false, "header": identityHeaderEmail},
			"groups":   map[string]any{"enabled": false, "header": identityHeaderGroups},
		},
	}
	raw, e := json.Marshal(settings)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.app.db.Exec(context.Background(), "INSERT INTO application_access(site_id,provider_id,settings) VALUES($1,NULL,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", f.site, raw); e != nil {
		t.Fatalf("seeding application access: %v", e)
	}
}

const (
	importFixtureSiteName = "Identity import app"
	importFixtureHostname = "import.test"
)

// importExportSite builds the fixture application's bundle entry carrying one
// header setting.
func importExportSite(t *testing.T, headers HeaderSettings) exportSite {
	t.Helper()
	raw, e := json.Marshal(headers)
	if e != nil {
		t.Fatal(e)
	}
	return exportSite{Name: importFixtureSiteName, Hostnames: []string{importFixtureHostname}, Upstream: "http://127.0.0.1:8080", Enabled: true, Headers: raw}
}

func importBundleOf(sites ...exportSite) configBundle {
	return configBundle{BundleVersion: configBundleVersion, Secrets: "excluded", SchemaVersion: 1, Sites: sites}
}

// importRefusalPayload decodes a refused import answer into its sentence and
// structured fields.
func importRefusalPayload(t *testing.T, data []byte) (string, map[string]any) {
	t.Helper()
	var payload map[string]any
	if e := json.Unmarshal(data, &payload); e != nil {
		t.Fatalf("refusal is not JSON: %v: %s", e, data)
	}
	message, ok := payload["error"].(string)
	if !ok {
		t.Fatalf("refusal has no error sentence: %s", data)
	}
	return message, payload
}

func (f identityImportFixture) siteHeaderCount(t *testing.T, name string) int {
	t.Helper()
	var n int
	if e := f.app.db.QueryRow(context.Background(), "SELECT count(*) FROM proxy_headers h JOIN sites s ON s.id=h.site_id WHERE s.name=$1", name).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func (f identityImportFixture) siteCount(t *testing.T, name string) int {
	t.Helper()
	var n int
	if e := f.app.db.QueryRow(context.Background(), "SELECT count(*) FROM sites WHERE name=$1", name).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// TestConfigImportRefusesIdentityHeaderConflict pins that a bundle header
// operation naming an application's configured identity header is refused on
// both the dry run and the apply, with the dashboard save's conflict message,
// and that the refusal stores nothing.
func TestConfigImportRefusesIdentityHeaderConflict(t *testing.T) {
	t.Parallel()
	f := newIdentityImportFixture(t)
	f.seedImportIdentityHeader(t, "Remote-User")
	collide := importExportSite(t, HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}})
	messages := []string{}
	for _, dryRun := range []bool{true, false} {
		data := f.api.call("POST", "/api/config-import", map[string]any{"bundle": importBundleOf(collide), "dry_run": dryRun}, 400)
		message, payload := importRefusalPayload(t, data)
		for _, want := range []string{"site 'Identity import app':", "conflicts with an identity header name", "Remote-User"} {
			if !strings.Contains(message, want) {
				t.Fatalf("dry_run=%v refusal %q missing %q", dryRun, message, want)
			}
		}
		if payload["code"] != codeConflict || payload["field"] != "headers.request_set" || payload["received"] != "Remote-User" {
			t.Fatalf("dry_run=%v refusal fields = %v", dryRun, payload)
		}
		messages = append(messages, message)
		if got := f.siteHeaderCount(t, "Identity import app"); got != 0 {
			t.Fatalf("dry_run=%v refusal stored %d header settings", dryRun, got)
		}
	}
	if messages[0] != messages[1] {
		t.Fatalf("dry run and apply refusals differ: %q vs %q", messages[0], messages[1])
	}
}

// TestConfigImportIdentityHeaderConflictSpellings covers the underscore
// spelling of a configured hyphen name, the mirrored direction, and the other
// header operation sides on the import path.
func TestConfigImportIdentityHeaderConflictSpellings(t *testing.T) {
	t.Parallel()
	f := newIdentityImportFixture(t)
	f.seedImportIdentityHeader(t, "Remote-User")
	underscore := importExportSite(t, HeaderSettings{RequestSet: map[string]string{"Remote_User": "fixed"}})
	if data := f.api.call("POST", "/api/config-import", map[string]any{"bundle": importBundleOf(underscore), "dry_run": false}, 400); !strings.Contains(string(data), "conflicts with an identity header name") {
		t.Fatalf("underscore spelling accepted: %s", data)
	}
	removed := importExportSite(t, HeaderSettings{RequestRemove: []string{"Remote_User"}})
	if data := f.api.call("POST", "/api/config-import", map[string]any{"bundle": importBundleOf(removed), "dry_run": false}, 400); !strings.Contains(string(data), "headers.request_remove") {
		t.Fatalf("underscore request_remove accepted: %s", data)
	}
	f.seedImportIdentityHeader(t, "Remote_User")
	mirrored := importExportSite(t, HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}})
	if data := f.api.call("POST", "/api/config-import", map[string]any{"bundle": importBundleOf(mirrored), "dry_run": false}, 400); !strings.Contains(string(data), "conflicts with an identity header name") {
		t.Fatalf("hyphen spelling of an underscore identity header accepted: %s", data)
	}
	if got := f.siteHeaderCount(t, "Identity import app"); got != 0 {
		t.Fatalf("refused imports stored %d header settings", got)
	}
}

// TestConfigImportStoresNonConflictingHeaders is the control: an operation
// naming no configured identity header imports and is stored.
func TestConfigImportStoresNonConflictingHeaders(t *testing.T) {
	t.Parallel()
	f := newIdentityImportFixture(t)
	f.seedImportIdentityHeader(t, "Remote-User")
	safe := importExportSite(t, HeaderSettings{RequestSet: map[string]string{"X-Other": "fixed"}})
	f.api.call("POST", "/api/config-import", map[string]any{"bundle": importBundleOf(safe), "dry_run": false}, 200)
	var stored []byte
	if e := f.app.db.QueryRow(context.Background(), "SELECT h.settings FROM proxy_headers h JOIN sites s ON s.id=h.site_id WHERE s.name='Identity import app'").Scan(&stored); e != nil {
		t.Fatalf("non-conflicting headers not stored: %v", e)
	}
	if !strings.Contains(string(stored), "X-Other") {
		t.Fatalf("stored headers = %s", stored)
	}
}

// TestConfigImportIdentityHeaderConflictStoresNothing pins the whole-bundle
// rollback: an import that creates another application and then refuses the
// conflict leaves neither the new application nor half of the refused one.
func TestConfigImportIdentityHeaderConflictStoresNothing(t *testing.T) {
	t.Parallel()
	f := newIdentityImportFixture(t)
	f.seedImportIdentityHeader(t, "Remote-User")
	earlier := exportSite{Name: "Bundle extra app", Hostnames: []string{"extra.test"}, Upstream: "http://127.0.0.1:8080", Enabled: true}
	collide := importExportSite(t, HeaderSettings{RequestSet: map[string]string{"Remote-User": "fixed"}})
	if data := f.api.call("POST", "/api/config-import", map[string]any{"bundle": importBundleOf(earlier, collide), "dry_run": false}, 400); !strings.Contains(string(data), "conflicts with an identity header name") {
		t.Fatalf("conflicting bundle accepted: %s", data)
	}
	if got := f.siteCount(t, "Bundle extra app"); got != 0 {
		t.Fatalf("refused import left %d applications behind", got)
	}
	if got := f.siteHeaderCount(t, "Identity import app"); got != 0 {
		t.Fatalf("refused import stored %d header settings", got)
	}
}
