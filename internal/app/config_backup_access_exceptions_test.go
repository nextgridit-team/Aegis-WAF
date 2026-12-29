package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestConfigBundleCarriesAccessExceptions proves version 3 bundles export an
// application's open-path exceptions, apply them only to an already gated
// target, remap address selections, and never restore an application more open
// than its source.
func TestConfigBundleCarriesAccessExceptions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, source := newRestoreAPI(t, "exception-source", "exception source password")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		if _, e := io.WriteString(w, "application response"); e != nil {
			return
		}
	}))
	t.Cleanup(upstream.Close)
	now := time.Now()
	chain, key := testCertificate(t, []string{"gated.example.com"}, 601, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	certID := mustID(t, source.call("POST", "/api/certificates", map[string]string{"name": "Gated TLS", "chain_pem": chain, "private_key_pem": key}, 200))
	providerID := mustID(t, source.call("POST", "/api/identity-providers", map[string]any{
		"name": "Corp login", "type": "oidc", "enabled": true, "revision": 0,
		"oidc": map[string]any{"issuer": "https://idp.example.com", "client_id": "aegis-app", "scopes": []string{"openid", "profile"}, "groups_claim": "groups"},
	}, 200))
	sourceObject := mustID(t, source.call("POST", "/api/address-objects", map[string]string{"name": "Hook source", "value": "198.51.100.7"}, 200))
	siteID := mustID(t, source.call("POST", "/api/sites", map[string]any{"name": "Gated app", "hostnames": []string{"gated.example.com"}, "upstream": upstream.URL, "certificate_id": certID, "redirect_https": true, "enabled": true}, 200))
	source.call("PUT", fmt.Sprintf("/api/application-access/%d", siteID), map[string]any{
		"revision": 0, "enabled": true, "provider_id": providerID, "public_origin": "https://gated.example.com",
		"allowed_groups": []string{"ops"}, "allow_any_authenticated": false, "session_minutes": 30,
		"exceptions": []any{
			map[string]any{"match": "prefix", "path": "/public", "methods": []string{"GET"}, "sources": map[string]any{"object_ids": []int64{}, "group_ids": []int64{}}},
			map[string]any{"match": "exact", "path": "/webhook", "methods": []string{"POST"}, "sources": map[string]any{"object_ids": []int64{sourceObject}, "group_ids": []int64{}}},
		},
	}, 200)
	var bundle configBundle
	if e := json.Unmarshal(source.call("GET", "/api/config-export", nil, 200), &bundle); e != nil {
		t.Fatal(e)
	}
	if bundle.BundleVersion != 3 || len(bundle.Sites) != 1 || !bundle.Sites[0].AccessRequired {
		t.Fatalf("bundle missing access marker or version: %+v", bundle.Sites)
	}
	exported := bundle.Sites[0].AccessExceptions
	if len(exported) != 2 || exported[0].Path != "/public" || exported[1].Path != "/webhook" || len(exported[1].Sources.ObjectIDs) != 1 {
		t.Fatalf("bundle did not carry exceptions: %+v", exported)
	}

	target, d := newRestoreAPI(t, "exception-target", "exception target password")
	mustID(t, d.call("POST", "/api/address-objects", map[string]string{"name": "Target filler", "value": "203.0.113.9"}, 200))
	d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200)
	targetSite := siteByName(t, target, "Gated app")
	var accessRows int
	if e := target.db.QueryRow(ctx, "SELECT count(*) FROM application_access WHERE site_id=$1", targetSite).Scan(&accessRows); e != nil || accessRows != 0 {
		t.Fatalf("restored gateway created without a target gate: %d %v", accessRows, e)
	}
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body, _ := restoreProbe(target, "https", "gated.example.com", ""); code == http.StatusAccepted || body == "application response" {
		t.Fatalf("application with missing gate served traffic: %d %s", code, body)
	}

	configureRestoredAccess(t, d, targetSite)
	installed, e := readApplicationAccess(ctx, target.db, targetSite)
	if e != nil {
		t.Fatal(e)
	}
	installed.Settings.Exceptions = []applicationAccessException{{Match: "prefix", Path: "/legacy", Methods: []string{"GET"}}}
	d.call("PUT", fmt.Sprintf("/api/application-access/%d", targetSite), applicationAccessInput{Revision: installed.Revision, applicationAccessSettings: installed.Settings}, 200)
	d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200)
	current, e := readApplicationAccess(ctx, target.db, targetSite)
	if e != nil {
		t.Fatal(e)
	}
	if len(current.Settings.Exceptions) != 2 || current.Settings.Exceptions[0].Path != "/public" || current.Settings.Exceptions[1].Path != "/webhook" {
		t.Fatalf("target did not restore exceptions: %+v", current.Settings.Exceptions)
	}
	var targetHookID int64
	if e := target.db.QueryRow(ctx, "SELECT id FROM address_objects WHERE name='Hook source'").Scan(&targetHookID); e != nil {
		t.Fatal(e)
	}
	if len(current.Settings.Exceptions[1].Sources.ObjectIDs) != 1 || current.Settings.Exceptions[1].Sources.ObjectIDs[0] != targetHookID || targetHookID == sourceObject {
		t.Fatalf("address selection not remapped: %+v target object %d source object %d", current.Settings.Exceptions[1].Sources, targetHookID, sourceObject)
	}

	reset := applicationAccessInput{Revision: current.Revision, applicationAccessSettings: current.Settings}
	reset.Exceptions = []applicationAccessException{}
	d.call("PUT", fmt.Sprintf("/api/application-access/%d", targetSite), reset, 200)
	publicBundle := bundle
	publicBundle.Sites = append([]exportSite{}, bundle.Sites...)
	publicBundle.Sites[0].AccessRequired = false
	d.call("POST", "/api/config-import", map[string]any{"bundle": publicBundle, "dry_run": false}, 200)
	current, e = readApplicationAccess(ctx, target.db, targetSite)
	if e != nil {
		t.Fatal(e)
	}
	if len(current.Settings.Exceptions) != 0 {
		t.Fatalf("public source bundle opened target paths: %+v", current.Settings.Exceptions)
	}

	oldBundle := bundle
	oldBundle.BundleVersion = 2
	d.call("POST", "/api/config-import", map[string]any{"bundle": oldBundle, "dry_run": false}, 200)
	current, e = readApplicationAccess(ctx, target.db, targetSite)
	if e != nil {
		t.Fatal(e)
	}
	if len(current.Settings.Exceptions) != 0 {
		t.Fatalf("version 2 bundle changed target exceptions: %+v", current.Settings.Exceptions)
	}

	badBundle := bundle
	badBundle.Sites = append([]exportSite{}, bundle.Sites...)
	badBundle.Sites[0].AccessExceptions = []applicationAccessException{{Match: "prefix", Path: "/", Methods: []string{"GET"}}}
	data := d.call("POST", "/api/config-import", map[string]any{"bundle": badBundle, "dry_run": true}, 400)
	if !strings.Contains(string(data), "root path") {
		t.Fatalf("root exception refusal did not explain the root path: %s", data)
	}
}
