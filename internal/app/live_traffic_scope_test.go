package app

// Live-traffic per-application reporting follows the caller's application
// scope (#588, beside #142's administrator scoping and #224's agent keys):
// the per-application aggregate fields of the live-traffic response name
// only the applications the caller may read, for scoped administrators and
// agent keys alike, while unscoped callers keep the workspace-wide view the
// flow panel is built on.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"
)

// liveScopeReport is the per-application aggregate part of a live-traffic
// response.
type liveScopeReport struct {
	Totals []liveAppTotal  `json:"application_totals"`
	Status []trafficStatus `json:"application_status"`
}

// parseLiveScopeReport decodes a live-traffic response body.
func parseLiveScopeReport(t *testing.T, data []byte) liveScopeReport {
	t.Helper()
	var report liveScopeReport
	if e := json.Unmarshal(data, &report); e != nil {
		t.Fatalf("live-traffic response is not JSON: %s", data)
	}
	return report
}

// assertSites fails unless both aggregate fields name exactly the given
// applications and nothing else.
func (r liveScopeReport) assertSites(t *testing.T, want ...int64) {
	t.Helper()
	seen := map[int64]bool{}
	for _, total := range r.Totals {
		seen[total.SiteID] = true
	}
	for _, row := range r.Status {
		seen[row.SiteID] = true
	}
	expected := map[int64]bool{}
	for _, id := range want {
		expected[id] = true
	}
	if len(seen) != len(expected) {
		t.Fatalf("live-traffic aggregates name %d applications (%v), want exactly %v", len(seen), seen, want)
	}
	for id := range seen {
		if !expected[id] {
			t.Fatalf("live-traffic aggregates name application %d, want only %v", id, want)
		}
	}
}

// storeScopeTraffic records recognizable last-minute blocked requests for
// one application so the aggregates carry a per-application count.
func storeScopeTraffic(t *testing.T, a *App, site int64, count int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < count; i++ {
		if _, e := a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) VALUES(now(),$1,'GET',403,1,'203.0.113.9:4444',true)", site); e != nil {
			t.Fatal(e)
		}
	}
}

func TestScopedLiveTrafficApplicationReports(t *testing.T) {
	t.Parallel()
	cfg, a, s := adminFixture(t)

	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))

	siteA := mustID(t, owner.call("POST", "/api/sites", map[string]any{"name": "Scoped app", "hostnames": []string{"scoped.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, owner.call("POST", "/api/sites", map[string]any{"name": "Other app", "hostnames": []string{"other.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	storeScopeTraffic(t, a, siteA, 2)
	storeScopeTraffic(t, a, siteB, 3)

	// A read-only administrator scoped to one application reads its live
	// traffic; the aggregates name that application only.
	owner.call("POST", "/api/administrators", map[string]any{"username": "scoped", "password": adminOperatorPW, "role": "read_only", "application_scope": []int64{siteA}}, 201)
	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "scoped", adminOperatorPW))
	report := parseLiveScopeReport(t, scoped.call("GET", "/api/live-traffic?site_id="+fmt.Sprint(siteA), nil, 200))
	report.assertSites(t, siteA)
	var blockedA int64
	for _, total := range report.Totals {
		if total.SiteID == siteA {
			blockedA = total.Blocked
		}
	}
	if blockedA != 2 {
		t.Fatalf("scoped application totals lost their own counts: %+v", report.Totals)
	}

	// An unscoped administrator keeps the workspace-wide aggregates the
	// flow panel is built on, selected application or not.
	parseLiveScopeReport(t, owner.call("GET", "/api/live-traffic?site_id="+fmt.Sprint(siteA), nil, 200)).assertSites(t, siteA, siteB)
	parseLiveScopeReport(t, owner.call("GET", "/api/live-traffic", nil, 200)).assertSites(t, siteA, siteB)
}

func TestScopedAgentKeyLiveTrafficApplicationReports(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "agent live scope long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "agent live scope long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	boundaryPeer := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Live scope peer", "value": "127.0.0.1"}, 200))
	siteA := mustID(t, c.call("POST", "/api/sites", map[string]any{"name": "Scoped app", "hostnames": []string{"scoped.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, c.call("POST", "/api/sites", map[string]any{"name": "Other app", "hostnames": []string{"other.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	storeScopeTraffic(t, a, siteA, 2)
	storeScopeTraffic(t, a, siteB, 3)

	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	base := map[string]any{"name": "Live scope key", "allowed_addresses": addressSelection{ObjectIDs: []int64{boundaryPeer}}}
	secret := boundaryKey(t, c, boundaryInput(base, map[string]any{"scopes": []string{"read", "evidence"}, "application_scope": []int64{siteA}}))
	bc := boundaryKeySession(t, srv, secret)

	// The generic management operation reaches the same handler and its
	// aggregates name only the key's applications.
	text := bc.mustCall("management_operation", map[string]any{"method": "GET", "path": "/api/live-traffic?site_id=" + fmt.Sprint(siteA)})
	parseLiveScopeReport(t, []byte(text)).assertSites(t, siteA)
}
