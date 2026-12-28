package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"
)

// TestConfigImportCreatesCustomPoliciesWithoutCountCap proves configuration
// import creates custom policies past the old 50-policy cap, matching policy
// creation on the save route (#236).
func TestConfigImportCreatesCustomPoliciesWithoutCountCap(t *testing.T) {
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
	drillLogin(t, &c, cfg, "admin", "policy count import password")

	const imported = 51
	policies := make([]exportPolicy, 0, imported)
	for n := 0; n < imported; n++ {
		policies = append(policies, exportPolicy{
			Spec: json.RawMessage(fmt.Sprintf(`{"name":"Imported custom %02d","mode":"off","requests_per_second":50,"burst":100,"site_requests_per_second":500,"site_burst":1000}`, n)),
		})
	}
	bundle := configBundle{
		BundleVersion: configBundleVersion, Secrets: "excluded", SchemaVersion: 1,
		Policies: policies,
	}
	c.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200)

	var count int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM policies p WHERE NOT EXISTS(SELECT 1 FROM built_in_policies b WHERE b.policy_id=p.id) AND p.spec->>'name' LIKE 'Imported custom %'").Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count != imported {
		t.Fatalf("import created %d custom policies, want %d", count, imported)
	}
}
