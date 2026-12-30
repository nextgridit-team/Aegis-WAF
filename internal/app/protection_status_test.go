package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type protectionTestFixture struct {
	a       *App
	api     testAPI
	server  *httptest.Server
	up      *httptest.Server
	setID   string
	cfg     Config
	adminPW string
}

func newProtectionTestFixture(t *testing.T) protectionTestFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewTLSServer(a.Management())
	t.Cleanup(server.Close)
	client := server.Client()
	jar, jarErr := cookiejar.New(nil)
	if jarErr != nil {
		t.Fatal(jarErr)
	}
	client.Jar = jar
	api := testAPI{t, client, server.URL, ""}
	pw := "long protection status password"
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": pw, "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": pw}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	t.Cleanup(up.Close)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	return protectionTestFixture{a: a, api: api, server: server, up: up, setID: set.ID, cfg: cfg, adminPW: pw}
}

func protectionSlug(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), " ", "-")
}

func (f protectionTestFixture) site(t *testing.T, name string) int64 {
	t.Helper()
	return mustID(t, f.api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": name, "hostnames": []string{protectionSlug(name) + ".test"},
		"upstream": f.up.URL, "enabled": true, "redirect_https": false,
	}, 200))
}

type policyTestAssignment struct {
	site     int64
	cidrs    []string
	priority int
	flood    bool
}

func (f protectionTestFixture) policy(t *testing.T, name, mode, sigMode string, assign policyTestAssignment) int64 {
	t.Helper()
	priority := assign.priority
	if priority == 0 {
		priority = 10000
	}
	input := policyInput{
		Spec: policySpecInput{
			Name: name, Description: "protection status test", Mode: mode,
			FloodEnabled: assign.flood, RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups: []policyGroupInput{},
			ManagedSignatures: managedSignatureOptions{
				Mode: sigMode, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{},
			},
		},
		Applications: []policyAssignment{{SiteID: assign.site, SourceCIDRs: assign.cidrs, Priority: priority}},
	}
	if sigMode != "off" {
		input.Spec.ManagedSignatures.SetID = f.setID
	}
	return mustID(t, f.api.call("POST", "/api/policies", input, 200))
}

func fetchSiteStatuses(t *testing.T, api testAPI) map[int64]protectionStatus {
	t.Helper()
	var rows []struct {
		ID               int64            `json:"id"`
		ProtectionStatus protectionStatus `json:"protection_status"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/sites", nil, 200), &rows); e != nil {
		t.Fatal(e)
	}
	out := map[int64]protectionStatus{}
	for _, row := range rows {
		out[row.ID] = row.ProtectionStatus
	}
	return out
}

func TestProtectionStatusStates(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	status := func(site int64) protectionStatus {
		return fetchSiteStatuses(t, f.api)[site]
	}
	cases := []struct {
		name  string
		build func(site int64)
		want  string
	}{
		{"no policy", func(int64) {}, protectionStateUnprotected},
		{"policy off", func(site int64) { f.policy(t, "Off policy", "off", "off", policyTestAssignment{site: site}) }, protectionStateUnprotected},
		{"policy on without active inspection", func(site int64) {
			f.policy(t, "Flood only", "block", "off", policyTestAssignment{site: site, flood: true})
		}, protectionStateUnprotected},
		{"block policy with signatures in observe", func(site int64) {
			f.policy(t, "Block observe signatures", "block", "observe", policyTestAssignment{site: site})
		}, protectionStateWatching},
		{"only local rate limits", func(site int64) {
			p := defaultProtection()
			p.Mode = "block"
			f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), p, 200)
		}, protectionStateUnprotected},
		{"default block with scoped off", func(site int64) {
			f.policy(t, "Default block", "block", "block", policyTestAssignment{site: site})
			f.policy(t, "Scoped off", "off", "off", policyTestAssignment{site: site, cidrs: []string{"10.0.0.0/8"}, priority: 10})
		}, protectionStatePartial},
		{"default block with scoped observe", func(site int64) {
			f.policy(t, "Default block", "block", "block", policyTestAssignment{site: site})
			f.policy(t, "Scoped observe", "observe", "observe", policyTestAssignment{site: site, cidrs: []string{"10.0.0.0/8"}, priority: 10})
		}, protectionStatePartial},
		{"default off with scoped block", func(site int64) {
			f.policy(t, "Default off", "off", "off", policyTestAssignment{site: site})
			f.policy(t, "Scoped block", "block", "block", policyTestAssignment{site: site, cidrs: []string{"10.0.0.0/8"}, priority: 10})
		}, protectionStatePartial},
		{"default observe with scoped block", func(site int64) {
			f.policy(t, "Default observe", "observe", "observe", policyTestAssignment{site: site})
			f.policy(t, "Scoped block", "block", "block", policyTestAssignment{site: site, cidrs: []string{"10.0.0.0/8"}, priority: 10})
		}, protectionStatePartial},
		{"stacked policies", func(site int64) {
			f.policy(t, "Stack block", "block", "block", policyTestAssignment{site: site})
			f.policy(t, "Stack observe", "observe", "observe", policyTestAssignment{site: site})
		}, protectionStateProtected},
		{"disabled application", func(site int64) {
			f.policy(t, "Disabled block", "block", "block", policyTestAssignment{site: site})
			if _, e := f.a.db.Exec(context.Background(), "UPDATE sites SET enabled=false WHERE id=$1", site); e != nil {
				t.Fatal(e)
			}
		}, protectionStateOff},
		{"policy that cannot be evaluated", func(site int64) {
			id := f.policy(t, "Broken block", "block", "block", policyTestAssignment{site: site})
			if _, e := f.a.db.Exec(context.Background(), "UPDATE policies SET spec=jsonb_set(spec,'{managed_signatures,mode}','\"invalid\"') WHERE id=$1", id); e != nil {
				t.Fatal(e)
			}
		}, protectionStateUnprotected},
	}
	for n, tc := range cases {
		site := f.site(t, fmt.Sprintf("State case %d", n))
		tc.build(site)
		got := status(site)
		if got.State != tc.want {
			t.Fatalf("%s: state %q reason %q, want %q", tc.name, got.State, got.Reason, tc.want)
		}
		if got.Reason == "" || len(got.Scopes) == 0 {
			t.Fatalf("%s: missing reason or scopes: %+v", tc.name, got)
		}
		if tc.want == protectionStateUnprotected && tc.name == "only local rate limits" && !strings.Contains(got.Reason, "rate limits") {
			t.Fatalf("rate-limit-only reason %q does not mention local settings", got.Reason)
		}
	}
}

func protectionGatewayRequest(a *App, host, path, remote string) int {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://"+host+path, nil)
	r.RemoteAddr = remote
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	a.Public(w, r)
	return w.Code
}

func TestProtectionStatusMatchesGateway(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	attack := "/products?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	statusOf := func(site int64) string { return fetchSiteStatuses(t, f.api)[site].State }
	protected := f.site(t, "Protected gateway")
	f.policy(t, "Protected policy", "block", "block", policyTestAssignment{site: protected})
	watching := f.site(t, "Watching gateway")
	f.policy(t, "Watching policy", "observe", "observe", policyTestAssignment{site: watching})
	partial := f.site(t, "Partial gateway")
	f.policy(t, "Partial default", "block", "block", policyTestAssignment{site: partial})
	f.policy(t, "Partial scoped", "observe", "observe", policyTestAssignment{site: partial, cidrs: []string{"10.0.0.0/8"}, priority: 10})
	unprotected := f.site(t, "Unprotected gateway")
	wantStates := map[int64]string{protected: protectionStateProtected, watching: protectionStateWatching, partial: protectionStatePartial, unprotected: protectionStateUnprotected}
	for site, want := range wantStates {
		if got := statusOf(site); got != want {
			t.Fatalf("site %d status %q want %q", site, got, want)
		}
	}
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	checks := []struct {
		host, path, remote string
		want               int
	}{
		{"protected-gateway.test", attack, "203.0.113.10:4000", 403},
		{"protected-gateway.test", "/products", "203.0.113.10:4000", 202},
		{"watching-gateway.test", attack, "203.0.113.10:4000", 202},
		{"partial-gateway.test", attack, "203.0.113.10:4000", 403},
		{"partial-gateway.test", attack, "10.1.2.3:4000", 202},
		{"unprotected-gateway.test", attack, "203.0.113.10:4000", 202},
	}
	for n, check := range checks {
		if code := protectionGatewayRequest(f.a, check.host, check.path, check.remote); code != check.want {
			t.Fatalf("gateway check %d (%s %s from %s): got %d want %d", n, check.host, check.path, check.remote, code, check.want)
		}
	}
}

func TestProtectionStatusAPIAndMCPTotals(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	watcher := f.site(t, "Watcher app")
	f.policy(t, "Watcher policy", "observe", "observe", policyTestAssignment{site: watcher})
	plain := f.site(t, "Plain app")
	// Site list with totals.
	var sitesDoc struct {
		Applications     []map[string]any `json:"applications"`
		ProtectionTotals protectionTotals `json:"protection_totals"`
	}
	if e := json.Unmarshal(f.api.call("GET", "/api/sites?include_totals=1", nil, 200), &sitesDoc); e != nil {
		t.Fatal(e)
	}
	if len(sitesDoc.Applications) != 2 {
		t.Fatalf("applications %d", len(sitesDoc.Applications))
	}
	if sitesDoc.ProtectionTotals.Watching != 1 || sitesDoc.ProtectionTotals.Unprotected != 1 {
		t.Fatalf("sites totals %+v", sitesDoc.ProtectionTotals)
	}
	// Dashboard returns the same statuses and totals.
	var dashboard struct {
		ProtectionTotals    protectionTotals        `json:"protection_totals"`
		ApplicationStatuses []protectionApplication `json:"application_statuses"`
	}
	if e := json.Unmarshal(f.api.call("GET", "/api/dashboard", nil, 200), &dashboard); e != nil {
		t.Fatal(e)
	}
	if dashboard.ProtectionTotals != sitesDoc.ProtectionTotals {
		t.Fatalf("dashboard totals %+v != sites %+v", dashboard.ProtectionTotals, sitesDoc.ProtectionTotals)
	}
	if len(dashboard.ApplicationStatuses) != 2 {
		t.Fatalf("dashboard statuses %d", len(dashboard.ApplicationStatuses))
	}
	byStatus := fetchSiteStatuses(t, f.api)
	if byStatus[watcher].State != protectionStateWatching || byStatus[plain].State != protectionStateUnprotected {
		t.Fatalf("sites endpoint statuses %+v", byStatus)
	}
	for _, app := range dashboard.ApplicationStatuses {
		if app.SiteID == watcher && app.ProtectionStatus.State != protectionStateWatching {
			t.Fatalf("dashboard watcher state %q", app.ProtectionStatus.State)
		}
		if app.SiteID == plain && app.ProtectionStatus.State != protectionStateUnprotected {
			t.Fatalf("dashboard plain state %q", app.ProtectionStatus.State)
		}
	}
	// Unscoped MCP key sees all applications and all totals.
	obj := mustID(t, f.api.call("POST", "/api/address-objects", map[string]string{"name": "All status peer", "value": "127.0.0.1"}, 200))
	f.api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	allKey := boundaryKey(t, f.api, map[string]any{"name": "All status reader", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read"}})
	allClient := boundaryKeySession(t, f.server, allKey)
	var listed []map[string]any
	if e := json.Unmarshal([]byte(allClient.mustCall("list_applications", nil)), &listed); e != nil {
		t.Fatal(e)
	}
	if len(listed) != 2 {
		t.Fatalf("MCP list_applications rows %d", len(listed))
	}
	var allDash struct {
		ProtectionTotals protectionTotals `json:"protection_totals"`
	}
	if e := json.Unmarshal([]byte(allClient.mustCall("get_dashboard", nil)), &allDash); e != nil {
		t.Fatal(e)
	}
	if allDash.ProtectionTotals != sitesDoc.ProtectionTotals {
		t.Fatalf("MCP dashboard totals %+v != %+v", allDash.ProtectionTotals, sitesDoc.ProtectionTotals)
	}
	// A limited key sees and counts only its application.
	scopedKey := boundaryKey(t, f.api, map[string]any{"name": "Scoped status reader", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read"}, "application_scope": []int64{watcher}})
	scopedClient := boundaryKeySession(t, f.server, scopedKey)
	listed = nil
	if e := json.Unmarshal([]byte(scopedClient.mustCall("list_applications", nil)), &listed); e != nil {
		t.Fatal(e)
	}
	if len(listed) != 1 || fmt.Sprint(listed[0]["id"]) != fmt.Sprint(watcher) {
		t.Fatalf("scoped list_applications rows %d", len(listed))
	}
	var scopedDash struct {
		ProtectionTotals protectionTotals `json:"protection_totals"`
	}
	if e := json.Unmarshal([]byte(scopedClient.mustCall("get_dashboard", nil)), &scopedDash); e != nil {
		t.Fatal(e)
	}
	if scopedDash.ProtectionTotals.Watching != 1 || scopedDash.ProtectionTotals.Unprotected != 0 || scopedDash.ProtectionTotals.Protected != 0 || scopedDash.ProtectionTotals.Off != 0 {
		t.Fatalf("scoped dashboard totals %+v", scopedDash.ProtectionTotals)
	}
}

func TestProtectionCreationDefaults(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	// Omitted initial_policy_id assigns the Observe baseline.
	leftOut := mustID(t, f.api.call("POST", "/api/sites", map[string]any{"name": "Omitted default", "hostnames": []string{"omitted-default.test"}, "upstream": f.up.URL, "enabled": true, "redirect_https": false}, 200))
	var assigned int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM policy_assignments b JOIN built_in_policies p ON p.policy_id=b.policy_id WHERE b.site_id=$1 AND p.key=$2", leftOut, baselineObservePolicyKey).Scan(&assigned); e != nil || assigned != 1 {
		t.Fatalf("omitted default assignment count %d err %v", assigned, e)
	}
	statuses := fetchSiteStatuses(t, f.api)
	if statuses[leftOut].State != protectionStateWatching {
		t.Fatalf("omitted default status %q", statuses[leftOut].State)
	}
	// Explicit 0 leaves the application without a policy.
	zero := f.site(t, "Explicit zero")
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM policy_assignments WHERE site_id=$1", zero).Scan(&assigned); e != nil || assigned != 0 {
		t.Fatalf("explicit zero assignments %d err %v", assigned, e)
	}
	if fetchSiteStatuses(t, f.api)[zero].State != protectionStateUnprotected {
		t.Fatal("explicit zero should be unprotected")
	}
	// Explicit initial_policy_id is used as given.
	custom := mustID(t, f.api.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "Chosen initial", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, ManagedSignatures: managedSignatureOptions{SetID: f.setID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{}}}, Applications: []policyAssignment{}}, 200))
	explicit := mustID(t, f.api.call("POST", "/api/sites", map[string]any{"initial_policy_id": custom, "name": "Explicit policy", "hostnames": []string{"explicit-policy.test"}, "upstream": f.up.URL, "enabled": true, "redirect_https": false}, 200))
	var assignedPolicy int64
	if e := f.a.db.QueryRow(context.Background(), "SELECT policy_id FROM policy_assignments WHERE site_id=$1", explicit).Scan(&assignedPolicy); e != nil || assignedPolicy != custom {
		t.Fatalf("explicit assignment %d err %v", assignedPolicy, e)
	}
	// Unknown explicit policy fails without leaving a site behind.
	before := countRows(t, f.a, "sites")
	f.api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 999999, "name": "Missing policy", "hostnames": []string{"missing-policy.test"}, "upstream": f.up.URL, "enabled": true, "redirect_https": false}, 400)
	if after := countRows(t, f.a, "sites"); after != before {
		t.Fatalf("failed assignment left a site: %d -> %d", before, after)
	}
	// A missing default baseline fails clearly instead of creating an
	// unprotected application.
	if _, e := f.a.db.Exec(context.Background(), "UPDATE built_in_policies SET policy_id=NULL WHERE key=$1", baselineObservePolicyKey); e != nil {
		t.Fatal(e)
	}
	before = countRows(t, f.a, "sites")
	f.api.call("POST", "/api/sites", map[string]any{"name": "Missing default", "hostnames": []string{"missing-default.test"}, "upstream": f.up.URL, "enabled": true, "redirect_https": false}, 409)
	if after := countRows(t, f.a, "sites"); after != before {
		t.Fatalf("missing default left a site: %d -> %d", before, after)
	}
}

func TestProtectionCreationCapacityRollback(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	var baselineID int64
	if e := f.a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key=$1", baselinePolicyKey).Scan(&baselineID); e != nil {
		t.Fatal(e)
	}
	var baselineRaw []byte
	if e := f.a.db.QueryRow(context.Background(), "SELECT spec FROM policies WHERE id=$1", baselineID).Scan(&baselineRaw); e != nil {
		t.Fatal(e)
	}
	var baselineSpec policySpec
	if e := json.Unmarshal(baselineRaw, &baselineSpec); e != nil {
		t.Fatal(e)
	}
	// maxAssignedRuleInstances is the ceiling; each assignment of the
	// baseline consumes its rule count, so size the loop from that count.
	attempts := maxAssignedRuleInstances/max(1, policyRuleCount(baselineSpec)) + 10
	failed := false
	for n := 0; n < attempts && !failed; n++ {
		before := countRows(t, f.a, "sites")
		type capacitySite struct {
			InitialPolicyID int64    `json:"initial_policy_id"`
			Name            string   `json:"name"`
			Hostnames       []string `json:"hostnames"`
			Upstream        string   `json:"upstream"`
			Enabled         bool     `json:"enabled"`
			RedirectHTTPS   bool     `json:"redirect_https"`
		}
		body, e := json.Marshal(capacitySite{InitialPolicyID: baselineID, Name: fmt.Sprintf("Capacity %d", n), Hostnames: []string{fmt.Sprintf("capacity-%d.test", n)}, Upstream: f.up.URL, Enabled: true})
		if e != nil {
			t.Fatal(e)
		}
		r, e := http.NewRequestWithContext(context.Background(), "POST", f.api.base+"/api/sites", strings.NewReader(string(body)))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Requested-With", "aegis-waf")
		r.Header.Set("X-CSRF-Token", f.api.csrf)
		res, e := f.api.client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		if e := res.Body.Close(); e != nil {
			t.Fatal(e)
		}
		if res.StatusCode == 409 {
			failed = true
			if after := countRows(t, f.a, "sites"); after != before {
				t.Fatalf("capacity failure committed a site: %d -> %d", before, after)
			}
		} else if res.StatusCode != 200 {
			t.Fatalf("unexpected creation status %d", res.StatusCode)
		}
	}
	if !failed {
		t.Fatal("capacity limit never refused the assignment")
	}
}

func TestProtectionStatusGatewayCreationObserve(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := mustID(t, f.api.call("POST", "/api/sites", map[string]any{"name": "Observe default", "hostnames": []string{"observe-default.test"}, "upstream": f.up.URL, "enabled": true, "redirect_https": false}, 200))
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	attack := "/products?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	if code := protectionGatewayRequest(f.a, "observe-default.test", attack, "203.0.113.20:4000"); code != 202 {
		t.Fatalf("default observe blocked with %d", code)
	}
	if fetchSiteStatuses(t, f.api)[site].State != protectionStateWatching {
		t.Fatal("default observe must be watching")
	}
}

func TestProtectionStatusUpgradePreservesApplications(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Upgrade app")
	blockID := f.policy(t, "Upgrade default block", "block", "block", policyTestAssignment{site: site})
	f.policy(t, "Upgrade scoped observe", "observe", "observe", policyTestAssignment{site: site, cidrs: []string{"10.0.0.0/8"}, priority: 100})
	snapshot := protectionPolicySnapshot(t, f.a, site)
	// Simulate an installation from before the Observe baseline existed.
	if _, e := f.a.db.Exec(context.Background(), "DELETE FROM built_in_policies WHERE key=$1", baselineObservePolicyKey); e != nil {
		t.Fatal(e)
	}
	if _, e := f.a.db.Exec(context.Background(), "DELETE FROM policies WHERE id=(SELECT id FROM policies WHERE spec->>'name'=$1)", "Baseline protection (Observe)"); e != nil {
		t.Fatal(e)
	}
	if e := f.a.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	if got := protectionPolicySnapshot(t, f.a, site); got != snapshot {
		t.Fatalf("upgrade changed existing application policies:\nwant %s\ngot  %s", snapshot, got)
	}
	var newObserveID int64
	var observeMode string
	if e := f.a.db.QueryRow(context.Background(), "SELECT p.id,p.spec->>'mode' FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key=$1", baselineObservePolicyKey).Scan(&newObserveID, &observeMode); e != nil || observeMode != "observe" {
		t.Fatalf("observe baseline not added: %d %q %v", newObserveID, observeMode, e)
	}
	var assignments int
	if e := f.a.db.QueryRow(context.Background(), "SELECT count(*) FROM policy_assignments WHERE policy_id=$1", newObserveID).Scan(&assignments); e != nil || assignments != 0 {
		t.Fatalf("new observe baseline assigned to %d applications", assignments)
	}
	if blockID == 0 || newObserveID == blockID || blockID == newObserveID {
		t.Fatalf("unexpected policy ids")
	}
}

func protectionPolicySnapshot(t *testing.T, a *App, site int64) string {
	t.Helper()
	rows, e := a.db.Query(context.Background(), "SELECT p.spec->>'name',coalesce(p.spec->>'mode',''),coalesce(p.spec->'managed_signatures'->>'mode',''),coalesce(array_to_string(b.source_cidrs,','),''),b.priority FROM policy_assignments b JOIN policies p ON p.id=b.policy_id WHERE b.site_id=$1 ORDER BY p.spec->>'name',b.priority", site)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var name, mode, sigMode, cidrs string
		var priority int
		if e = rows.Scan(&name, &mode, &sigMode, &cidrs, &priority); e != nil {
			t.Fatal(e)
		}
		fmt.Fprintf(&b, "%s|%s|%s|%s|%d;", name, mode, sigMode, cidrs, priority)
	}
	var settings string
	if e = a.db.QueryRow(context.Background(), "SELECT coalesce((SELECT settings FROM protection_settings WHERE site_id=$1)::text,'')", site).Scan(&settings); e != nil {
		t.Fatal(e)
	}
	b.WriteString(settings)
	return b.String()
}

func protectionFixCall(t *testing.T, api testAPI, site int64, action string, want int) []byte {
	t.Helper()
	var policies []struct {
		ID       int64 `json:"id"`
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &policies); e != nil {
		t.Fatal(e)
	}
	revisions := make([]map[string]int64, 0, len(policies))
	for _, p := range policies {
		revisions = append(revisions, map[string]int64{"id": p.ID, "revision": p.Revision})
	}
	body := map[string]any{"action": action, "revisions": revisions}
	return api.call("POST", fmt.Sprintf("/api/sites/%d/protection/fix", site), body, want)
}

func TestProtectionFixActions(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	// Start watching: no policy to watching.
	plain := f.site(t, "Fix plain app")
	protectionFixCall(t, f.api, plain, "watch", 200)
	if got := fetchSiteStatuses(t, f.api)[plain].State; got != protectionStateWatching {
		t.Fatalf("start watching state %q", got)
	}
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	attack := "/products?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	if code := protectionGatewayRequest(f.a, "fix-plain-app.test", attack, "203.0.113.30:4000"); code != 202 {
		t.Fatalf("start watching blocked with %d", code)
	}
	// Partly protected: fill a scoped gap without blocking it.
	partial := f.site(t, "Fix partial app")
	f.policy(t, "Fix partial default", "block", "block", policyTestAssignment{site: partial})
	f.policy(t, "Fix partial scoped off", "off", "off", policyTestAssignment{site: partial, cidrs: []string{"10.0.0.0/8"}, priority: 10})
	protectionFixCall(t, f.api, partial, "watch", 200)
	status := fetchSiteStatuses(t, f.api)[partial]
	if status.State != protectionStatePartial {
		t.Fatalf("partial after watch %q", status.State)
	}
	for _, scope := range status.Scopes {
		if scope.Level == protectionStateUnprotected {
			t.Fatalf("partial watch left uninspected scope: %+v", scope)
		}
	}
	// Start blocking: single-application observing policy switches to block.
	watchOnly := f.site(t, "Fix watch app")
	watchPolicy := f.policy(t, "Fix watch policy", "observe", "observe", policyTestAssignment{site: watchOnly})
	protectionFixCall(t, f.api, watchOnly, "block", 200)
	if got := fetchSiteStatuses(t, f.api)[watchOnly].State; got != protectionStateProtected {
		t.Fatalf("start blocking state %q", got)
	}
	var mode, sigMode string
	if e := f.a.db.QueryRow(context.Background(), "SELECT spec->>'mode',spec->'managed_signatures'->>'mode' FROM policies WHERE id=$1", watchPolicy).Scan(&mode, &sigMode); e != nil || mode != "block" || sigMode != "block" {
		t.Fatalf("blocked policy modes %q %q %v", mode, sigMode, e)
	}
	if e := f.a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if code := protectionGatewayRequest(f.a, "fix-watch-app.test", attack, "203.0.113.31:4000"); code != 403 {
		t.Fatalf("start blocking did not block: %d", code)
	}
	// Shared watching policy: moving this application to the matching blocking
	// policy leaves the shared policy watching for the other application.
	sharedA := f.site(t, "Fix shared A")
	sharedB := f.site(t, "Fix shared B")
	var observeID int64
	if e := f.a.db.QueryRow(context.Background(), "SELECT policy_id FROM built_in_policies WHERE key=$1", baselineObservePolicyKey).Scan(&observeID); e != nil {
		t.Fatal(e)
	}
	// Assign baseline Observe to both sites through the fix itself so the
	// policy is shared.
	protectionFixCall(t, f.api, sharedA, "watch", 200)
	protectionFixCall(t, f.api, sharedB, "watch", 200)
	protectionFixCall(t, f.api, sharedA, "block", 200)
	statuses := fetchSiteStatuses(t, f.api)
	if statuses[sharedA].State != protectionStateProtected || statuses[sharedB].State != protectionStateWatching {
		t.Fatalf("shared fix states A=%q B=%q", statuses[sharedA].State, statuses[sharedB].State)
	}
	var declared string
	if e := f.a.db.QueryRow(context.Background(), "SELECT spec->>'mode' FROM policies WHERE id=$1", observeID).Scan(&declared); e != nil || declared != "observe" {
		t.Fatalf("shared observe policy changed to %q %v", declared, e)
	}
	// A capacity limit refuses the fix with the server's reason.
	capped := f.site(t, "Fix capped app")
	for n := 0; n < 4; n++ {
		f.policy(t, fmt.Sprintf("Capped off %d", n), "off", "off", policyTestAssignment{site: capped})
	}
	protectionFixCall(t, f.api, capped, "watch", 409)
	if got := fetchSiteStatuses(t, f.api)[capped].State; got != protectionStateUnprotected {
		t.Fatalf("capped app state changed to %q", got)
	}
}

func TestProtectionStatusBackupRestorePreservesPolicies(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	c := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	drillLogin(t, &c, cfg, "admin", "backup restore status password")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	defer up.Close()
	site := mustID(t, c.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Restore status app", "hostnames": []string{"restore-status.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	c.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "Restore block", Mode: "block", FloodEnabled: true, RequestsPerSecond: 21, Burst: 61, SiteRequestsPerSecond: 1001, SiteBurst: 2001, Groups: []policyGroupInput{}, ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}, Priority: 10000}}}, 200)
	c.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "Restore observe", Mode: "observe", FloodEnabled: true, RequestsPerSecond: 22, Burst: 62, SiteRequestsPerSecond: 1002, SiteBurst: 2002, Groups: []policyGroupInput{}, ManagedSignatures: managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{"10.0.0.0/8"}, Priority: 50}}}, 200)
	p := defaultProtection()
	p.Mode = "observe"
	p.BotMode = "observe"
	c.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), p, 200)
	before := protectionPolicySnapshot(t, a, site)
	exported := c.call("GET", "/api/config-export", nil, 200)
	var bundle configBundle
	if e := json.Unmarshal(exported, &bundle); e != nil {
		t.Fatal(e)
	}
	cfgB := testDB(t)
	b := newTestReplica(t, cfgB)
	serverB := httptest.NewServer(b.Management())
	defer serverB.Close()
	jarB, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	d := testAPI{t, &http.Client{Jar: jarB}, serverB.URL, ""}
	drillLogin(t, &d, cfgB, "admin", "backup restore target password")
	d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200)
	var restoredSite int64
	if e := b.db.QueryRow(context.Background(), "SELECT id FROM sites WHERE name=$1", "Restore status app").Scan(&restoredSite); e != nil {
		t.Fatal(e)
	}
	after := protectionPolicySnapshot(t, b, restoredSite)
	if after != before {
		t.Fatalf("restore changed application policies:\nwant %s\ngot  %s", before, after)
	}
}
