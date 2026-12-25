package app

// Configuration-bundle restore recovery tests (#410). A bundle is
// secret-free: it carries certificate chains without private keys and does
// not carry access-gate settings. These tests prove that an application
// restored without those dependencies is disabled in a recovery-pending
// state, serves nothing, lists its missing dependencies in the import
// result, and can serve again only after each dependency is restored or
// explicitly waived (which is audited with actor and reason).

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newRestoreAPI starts a fresh deployment with a signed-in administrator.
func newRestoreAPI(t *testing.T, username, password string) (*App, *testAPI) {
	t.Helper()
	cfg := testDB(t)
	app := newTestReplica(t, cfg)
	server := httptest.NewServer(app.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	c := &testAPI{t, &http.Client{Jar: jar, Timeout: 10 * time.Second}, server.URL, ""}
	drillLogin(t, c, cfg, username, password)
	return app, c
}

// restoreProbe sends one public GET /safe request with an optional application
// session cookie. HTTPS probes carry SNI so the route resolves exactly as a
// TLS client would.
func restoreProbe(app *App, scheme, host, session string) (int, string, string) {
	req := httptest.NewRequestWithContext(context.Background(), "GET", scheme+"://"+host+"/safe", nil)
	req.Host = host
	if scheme == "https" {
		req.TLS = &tls.ConnectionState{ServerName: host}
	}
	if session != "" {
		req.AddCookie(&http.Cookie{Name: applicationSessionCookie, Value: session})
	}
	w := httptest.NewRecorder()
	app.Public(w, req)
	return w.Code, w.Body.String(), w.Header().Get("Location")
}

// gatedRestoreSource builds a source deployment whose single application has
// an uploaded TLS certificate and an enabled access gate, and returns the
// exported bundle along with the certificate key material and upstream URL.
func gatedRestoreSource(t *testing.T) (configBundle, string, string, string) {
	t.Helper()
	_, c := newRestoreAPI(t, "source-admin", "restore source fixture password")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(202)
		if _, e := io.WriteString(w, "application response"); e != nil {
			return
		}
	}))
	t.Cleanup(upstream.Close)
	now := time.Now()
	chain, key := testCertificate(t, []string{"gated.example.com"}, 501, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	certID := mustID(t, c.call("POST", "/api/certificates", map[string]string{"name": "Gated TLS", "chain_pem": chain, "private_key_pem": key}, 200))
	providerID := mustID(t, c.call("POST", "/api/identity-providers", map[string]any{
		"name": "Corp login", "type": "oidc", "enabled": true, "revision": 0,
		"oidc": map[string]any{"issuer": "https://idp.example.com", "client_id": "aegis-app", "scopes": []string{"openid", "profile"}, "groups_claim": "groups"},
	}, 200))
	siteID := mustID(t, c.call("POST", "/api/sites", map[string]any{"name": "Gated app", "hostnames": []string{"gated.example.com"}, "upstream": upstream.URL, "certificate_id": certID, "redirect_https": true, "enabled": true}, 200))
	c.call("PUT", fmt.Sprintf("/api/application-access/%d", siteID), map[string]any{
		"revision": 0, "enabled": true, "provider_id": providerID, "public_origin": "https://gated.example.com",
		"allowed_groups": []string{"ops"}, "allow_any_authenticated": false, "session_minutes": 30,
	}, 200)
	var bundle configBundle
	if e := json.Unmarshal(c.call("GET", "/api/config-export", nil, 200), &bundle); e != nil {
		t.Fatal(e)
	}
	return bundle, chain, key, upstream.URL
}

// configureRestoredAccess creates an identity provider and assigns it as an
// enabled access gate for the application.
func configureRestoredAccess(t *testing.T, c *testAPI, siteID int64) {
	t.Helper()
	providerID := mustID(t, c.call("POST", "/api/identity-providers", map[string]any{
		"name": "Corp login", "type": "oidc", "enabled": true, "revision": 0,
		"oidc": map[string]any{"issuer": "https://idp.example.com", "client_id": "aegis-app", "scopes": []string{"openid", "profile"}, "groups_claim": "groups"},
	}, 200))
	c.call("PUT", fmt.Sprintf("/api/application-access/%d", siteID), map[string]any{
		"revision": 0, "enabled": true, "provider_id": providerID, "public_origin": "https://gated.example.com",
		"allowed_groups": []string{"ops"}, "allow_any_authenticated": false, "session_minutes": 30,
	}, 200)
}

type storedRecoveryState struct {
	pending        bool
	enabled        bool
	redirectHTTPS  bool
	recoveryEnable bool
	deps           []recoveryDependency
}

func readRecoveryState(t *testing.T, app *App, siteID int64) storedRecoveryState {
	t.Helper()
	var state storedRecoveryState
	var raw []byte
	if e := app.db.QueryRow(context.Background(), "SELECT recovery_pending,enabled,redirect_https,recovery_enable,recovery_dependencies FROM sites WHERE id=$1", siteID).Scan(&state.pending, &state.enabled, &state.redirectHTTPS, &state.recoveryEnable, &raw); e != nil {
		t.Fatalf("read recovery state: %v", e)
	}
	if e := json.Unmarshal(raw, &state.deps); e != nil {
		t.Fatalf("decode recovery dependencies: %v", e)
	}
	return state
}

func dependencyKinds(deps []recoveryDependency) map[string]bool {
	kinds := map[string]bool{}
	for _, dep := range deps {
		kinds[dep.Kind] = true
		if dep.Detail == "" || dep.Action == "" {
			panic("dependency without detail or action: " + dep.Kind)
		}
	}
	return kinds
}

func siteByName(t *testing.T, app *App, name string) int64 {
	t.Helper()
	var id int64
	if e := app.db.QueryRow(context.Background(), "SELECT id FROM sites WHERE name=$1", name).Scan(&id); e != nil {
		t.Fatalf("site %q not found: %v", name, e)
	}
	return id
}

// TestConfigRestoreIncompleteApplicationDisabledUntilRestored is the first
// acceptance scenario: export a site with HTTPS and an access gate, restore
// it into an empty deployment, and prove it serves no application traffic
// until the certificate private key returns and the access gate is
// reconfigured.
func TestConfigRestoreIncompleteApplicationDisabledUntilRestored(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bundle, chain, key, upstreamURL := gatedRestoreSource(t)
	if bundle.BundleVersion != configBundleVersion {
		t.Fatalf("export bundle version %d", bundle.BundleVersion)
	}
	if len(bundle.Sites) != 1 || !bundle.Sites[0].AccessRequired {
		t.Fatalf("bundle does not record the access gate: %+v", bundle.Sites)
	}

	target, d := newRestoreAPI(t, "target-admin", "restore target fixture password")

	// Dry run reports the per-application checklist and mutates nothing.
	var dry importReport
	if e := json.Unmarshal(d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": true}, 200), &dry); e != nil {
		t.Fatal(e)
	}
	if len(dry.Recovery) != 1 || dry.Recovery[0].Site != "Gated app" {
		t.Fatalf("dry-run recovery checklist missing: %+v", dry.Recovery)
	}
	dryKinds := dependencyKinds(dry.Recovery[0].Missing)
	if !dryKinds[recoveryKindCertificateKey] || !dryKinds[recoveryKindAccessGate] {
		t.Fatalf("dry-run checklist wrong: %+v", dry.Recovery[0].Missing)
	}
	if n := countRows(t, target, "sites"); n != 0 {
		t.Fatalf("dry run left %d sites", n)
	}

	// Apply: the application is disabled, recovery pending, with both
	// dependencies listed in the result.
	var report importReport
	if e := json.Unmarshal(d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200), &report); e != nil {
		t.Fatal(e)
	}
	if len(report.Recovery) != 1 || report.Recovery[0].Site != "Gated app" {
		t.Fatalf("applied recovery checklist missing: %+v", report.Recovery)
	}
	appliedKinds := dependencyKinds(report.Recovery[0].Missing)
	if !appliedKinds[recoveryKindCertificateKey] || !appliedKinds[recoveryKindAccessGate] {
		t.Fatalf("applied checklist wrong: %+v", report.Recovery[0].Missing)
	}
	siteID := siteByName(t, target, "Gated app")
	state := readRecoveryState(t, target, siteID)
	if !state.pending || state.enabled || len(state.deps) != 2 {
		t.Fatalf("restored site state wrong: pending=%v enabled=%v deps=%+v", state.pending, state.enabled, state.deps)
	}
	if state.redirectHTTPS {
		t.Fatal("keyless restored site kept redirect_https: HTTP would point at a dead TLS endpoint")
	}

	// The public read surface exposes the checklist per application.
	var listed []struct {
		ID                   int64                `json:"id"`
		RecoveryPending      bool                 `json:"recovery_pending"`
		RecoveryDependencies []recoveryDependency `json:"recovery_dependencies"`
	}
	if e := json.Unmarshal(d.call("GET", "/api/sites", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	if len(listed) != 1 || !listed[0].RecoveryPending || len(listed[0].RecoveryDependencies) != 2 {
		t.Fatalf("site list does not expose recovery state: %+v", listed)
	}

	// Nothing is served on HTTP or HTTPS while recovery is pending.
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if target.active.Load().routes["gated.example.com"] != nil {
		t.Fatal("recovery-pending application was loaded into the route table")
	}
	for _, scheme := range []string{"http", "https"} {
		if code, body, _ := restoreProbe(target, scheme, "gated.example.com", ""); code == 202 || body == "application response" {
			t.Fatalf("%s request served while recovery pending: %d %s", scheme, code, body)
		}
	}

	// Enabling the application while dependencies are pending is refused.
	var certID int64
	if e := target.db.QueryRow(ctx, "SELECT id FROM certificates WHERE name='Gated TLS'").Scan(&certID); e != nil {
		t.Fatal(e)
	}
	enableBody := map[string]any{"name": "Gated app", "hostnames": []string{"gated.example.com"}, "upstream": upstreamURL, "certificate_id": certID, "redirect_https": false, "preserve_host": false, "enabled": true}
	refusal := d.call("PUT", fmt.Sprintf("/api/sites/%d", siteID), enableBody, 409)
	if !bytes.Contains(refusal, []byte("recovery pending")) {
		t.Fatalf("enable refusal does not explain recovery state: %s", refusal)
	}

	// Restore the certificate private key: the certificate dependency clears,
	// the access gate is still missing and the application stays disabled.
	d.call("PUT", fmt.Sprintf("/api/certificates/%d", certID), map[string]string{"name": "Gated TLS", "chain_pem": chain, "private_key_pem": key}, 200)
	state = readRecoveryState(t, target, siteID)
	if !state.pending || state.enabled || len(state.deps) != 1 || state.deps[0].Kind != recoveryKindAccessGate {
		t.Fatalf("after key restore state wrong: %+v", state)
	}

	// Reconfigure the access gate: the last dependency clears; the
	// application still waits for an explicit enable.
	configureRestoredAccess(t, d, siteID)
	state = readRecoveryState(t, target, siteID)
	if state.pending || len(state.deps) != 0 || state.enabled {
		t.Fatalf("after gate reconfigure state wrong: %+v", state)
	}
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if target.active.Load().routes["gated.example.com"] != nil {
		t.Fatal("disabled application served before it was enabled")
	}

	// Enable and prove the application now serves behind its restored gate.
	enableBody["redirect_https"] = state.redirectHTTPS
	d.call("PUT", fmt.Sprintf("/api/sites/%d", siteID), enableBody, 200)
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	route := target.active.Load().routes["gated.example.com"]
	if route == nil || route.cert == nil || !route.site.AccessRequired {
		t.Fatalf("restored application did not load with TLS and gate: %+v", route)
	}
	if code, _, location := restoreProbe(target, "https", "gated.example.com", ""); code != 302 || location == "" || !bytes.Contains([]byte(location), []byte(applicationAuthPrefix+"login")) {
		t.Fatalf("restored gate does not send visitors to sign in: %d %s", code, location)
	}
	var providerID, providerRevision, accessRevision int64
	var origin string
	if e := target.db.QueryRow(ctx, "SELECT p.id,p.revision,a.revision,a.settings->>'public_origin' FROM application_access a JOIN identity_providers p ON p.id=a.provider_id WHERE a.site_id=$1", siteID).Scan(&providerID, &providerRevision, &accessRevision, &origin); e != nil {
		t.Fatal(e)
	}
	if _, e := target.db.Exec(ctx, "INSERT INTO application_sessions(id,token_hash,site_id,provider_id,access_revision,provider_revision,identity,origin,expires_at) VALUES('restore-test-session',$1,$2,$3,$4,$5,$6,$7,now()+interval '10 minutes')", hash("restore-session-token"), siteID, providerID, accessRevision, providerRevision, `{"subject":"ops-user","username":"ops","groups":["ops"]}`, origin); e != nil {
		t.Fatal(e)
	}
	if code, body, _ := restoreProbe(target, "https", "gated.example.com", "restore-session-token"); code != 202 || body != "application response" {
		t.Fatalf("restored application does not proxy after recovery: %d %s", code, body)
	}
}

// TestSiteRecoveryWaiverServesTrafficAndAudits is the second acceptance
// scenario: without a waiver nothing is served; the explicit waiver serves
// traffic and writes an audit event naming the actor and the reason.
func TestSiteRecoveryWaiverServesTrafficAndAudits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bundle, _, _, _ := gatedRestoreSource(t)
	target, d := newRestoreAPI(t, "waiver-admin", "restore waiver fixture password")
	d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200)
	siteID := siteByName(t, target, "Gated app")
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body, _ := restoreProbe(target, "http", "gated.example.com", ""); code == 202 || body == "application response" {
		t.Fatalf("application served before waiver: %d %s", code, body)
	}

	waiver := func(body map[string]any, want int) []byte {
		return d.call("POST", fmt.Sprintf("/api/sites/%d/recovery/waive", siteID), body, want)
	}
	if data := waiver(map[string]any{"reason": "", "kinds": []string{recoveryKindCertificateKey}}, 400); !bytes.Contains(data, []byte("waiver reason")) {
		t.Fatalf("missing reason accepted: %s", data)
	}
	if data := waiver(map[string]any{"reason": "incident recovery", "kinds": []string{"bogus"}}, 400); !bytes.Contains(data, []byte("unknown recovery dependency")) {
		t.Fatalf("unknown kind accepted: %s", data)
	}
	if data := waiver(map[string]any{"reason": "incident recovery", "kinds": []string{}}, 400); !bytes.Contains(data, []byte("name each pending dependency")) {
		t.Fatalf("empty kinds accepted: %s", data)
	}

	// Waiving one dependency leaves the application disabled and the other
	// dependency pending; the waived certificate key also turns HTTPS
	// redirect off so plain HTTP is usable.
	var partial struct {
		Waived          []string             `json:"waived"`
		Enabled         bool                 `json:"enabled"`
		RecoveryPending bool                 `json:"recovery_pending"`
		Missing         []recoveryDependency `json:"missing"`
	}
	if e := json.Unmarshal(waiver(map[string]any{"reason": "serving plain HTTP during incident recovery", "kinds": []string{recoveryKindCertificateKey}}, 200), &partial); e != nil {
		t.Fatal(e)
	}
	if len(partial.Waived) != 1 || partial.Waived[0] != recoveryKindCertificateKey || partial.Enabled || !partial.RecoveryPending || len(partial.Missing) != 1 {
		t.Fatalf("partial waiver response wrong: %+v", partial)
	}
	state := readRecoveryState(t, target, siteID)
	if state.pending == false || state.enabled || state.redirectHTTPS || len(state.deps) != 1 || state.deps[0].Kind != recoveryKindAccessGate {
		t.Fatalf("partial waiver state wrong: %+v", state)
	}
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body, _ := restoreProbe(target, "http", "gated.example.com", ""); code == 202 || body == "application response" {
		t.Fatalf("partially waived application served traffic: %d %s", code, body)
	}

	// Waiving the access gate completes recovery and serves traffic.
	var complete struct {
		Enabled         bool                 `json:"enabled"`
		RecoveryPending bool                 `json:"recovery_pending"`
		Missing         []recoveryDependency `json:"missing"`
	}
	if e := json.Unmarshal(waiver(map[string]any{"reason": "public access approved on change record CH-1042", "kinds": []string{recoveryKindAccessGate}}, 200), &complete); e != nil {
		t.Fatal(e)
	}
	if !complete.Enabled || complete.RecoveryPending || len(complete.Missing) != 0 {
		t.Fatalf("complete waiver response wrong: %+v", complete)
	}
	state = readRecoveryState(t, target, siteID)
	if state.pending || !state.enabled || state.redirectHTTPS {
		t.Fatalf("complete waiver state wrong: %+v", state)
	}
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body, _ := restoreProbe(target, "http", "gated.example.com", ""); code != 202 || body != "application response" {
		t.Fatalf("waived application does not serve plain HTTP: %d %s", code, body)
	}

	// Each waiver is audited with who did it and why.
	rows, e := target.db.Query(ctx, "SELECT actor,action,resource FROM audit_events WHERE action='site.recovery_waived' ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	audited := []string{}
	for rows.Next() {
		var actor, action, resource string
		if e = rows.Scan(&actor, &action, &resource); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		audited = append(audited, actor+"|"+resource)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	if len(audited) != 2 {
		t.Fatalf("expected 2 waiver audit events, got %d: %v", len(audited), audited)
	}
	if audited[0] != fmt.Sprintf("waiver-admin|%d kind=%s reason=serving plain HTTP during incident recovery", siteID, recoveryKindCertificateKey) {
		t.Fatalf("certificate waiver audit wrong: %s", audited[0])
	}
	if audited[1] != fmt.Sprintf("waiver-admin|%d kind=%s reason=public access approved on change record CH-1042", siteID, recoveryKindAccessGate) {
		t.Fatalf("access waiver audit wrong: %s", audited[1])
	}

	// With nothing pending, the waiver route refuses rather than pretending.
	if data := waiver(map[string]any{"reason": "no pending work", "kinds": []string{recoveryKindAccessGate}}, 409); !bytes.Contains(data, []byte("no recovery-pending dependencies")) {
		t.Fatalf("waiver on recovered site accepted: %s", data)
	}
}

// TestConfigImportClearsRecoveryWhenDependenciesExistOnTarget proves the
// checklist is about what the target actually lacks: once the certificate key
// and access gate exist there, importing the bundle again restores the
// application enabled with no checklist.
func TestConfigImportClearsRecoveryWhenDependenciesExistOnTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bundle, chain, key, _ := gatedRestoreSource(t)
	target, d := newRestoreAPI(t, "reimport-admin", "restore reimport fixture password")
	d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200)
	siteID := siteByName(t, target, "Gated app")
	var certID int64
	if e := target.db.QueryRow(ctx, "SELECT id FROM certificates WHERE name='Gated TLS'").Scan(&certID); e != nil {
		t.Fatal(e)
	}
	d.call("PUT", fmt.Sprintf("/api/certificates/%d", certID), map[string]string{"name": "Gated TLS", "chain_pem": chain, "private_key_pem": key}, 200)
	configureRestoredAccess(t, d, siteID)
	state := readRecoveryState(t, target, siteID)
	if state.pending || state.enabled {
		t.Fatalf("dependencies restored but site still pending/enabled wrong: %+v", state)
	}

	var report importReport
	if e := json.Unmarshal(d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200), &report); e != nil {
		t.Fatal(e)
	}
	if len(report.Recovery) != 0 {
		t.Fatalf("re-import reported stale recovery checklist: %+v", report.Recovery)
	}
	state = readRecoveryState(t, target, siteID)
	if state.pending || !state.enabled {
		t.Fatalf("re-import did not restore the complete application: %+v", state)
	}
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	route := target.active.Load().routes["gated.example.com"]
	if route == nil || route.cert == nil || !route.site.AccessRequired {
		t.Fatalf("complete re-import did not load TLS and gate: %+v", route)
	}
}

// TestConfigImportAcceptsVersionOneBundle keeps older bundles importable: a
// version 1 bundle carries no access_required marker and restores an
// application that has no security dependency enabled as before.
func TestConfigImportAcceptsVersionOneBundle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	target, d := newRestoreAPI(t, "v1-admin", "restore version one password")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(202)
		if _, e := io.WriteString(w, "application response"); e != nil {
			return
		}
	}))
	t.Cleanup(upstream.Close)
	bundle := configBundle{
		BundleVersion: 1, Secrets: "excluded", SchemaVersion: 1,
		Sites: []exportSite{{Name: "Legacy bundle app", Hostnames: []string{"legacy.example.com"}, Upstream: upstream.URL, Enabled: true}},
	}
	var report importReport
	if e := json.Unmarshal(d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200), &report); e != nil {
		t.Fatal(e)
	}
	if len(report.Recovery) != 0 {
		t.Fatalf("version 1 bundle without dependencies reported recovery: %+v", report.Recovery)
	}
	siteID := siteByName(t, target, "Legacy bundle app")
	if state := readRecoveryState(t, target, siteID); state.pending || !state.enabled {
		t.Fatalf("version 1 bundle site state wrong: %+v", state)
	}
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body, _ := restoreProbe(target, "http", "legacy.example.com", ""); code != 202 || body != "application response" {
		t.Fatalf("version 1 bundle did not restore a serving application: %d %s", code, body)
	}
}

// The waiver route is an administrator decision: it must never be reachable
// through an agent key's MCP operation catalog.
func TestSiteRecoveryWaiverIsNotInAgentCatalog(t *testing.T) {
	for _, op := range agentOperations() {
		if strings.Contains(op.Pattern, "/recovery/waive") {
			t.Fatalf("waiver route exposed to agent keys: %s", op.Pattern)
		}
	}
}

// keylessBundle builds a version 2 bundle with one enabled application whose
// certificate chain carries no private key, so a restore records only the
// certificate_key dependency.
func keylessBundle(t *testing.T, name, host, upstream string, serial int64) configBundle {
	t.Helper()
	now := time.Now()
	chain, _ := testCertificate(t, []string{host}, serial, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	certName := name + " TLS"
	return configBundle{
		BundleVersion: configBundleVersion, Secrets: "excluded", SchemaVersion: 1,
		Certificates: []exportCertificate{{Name: certName, Origin: "upload", Domains: []string{host}, ChainPEM: chain, ChallengeType: "http-01"}},
		Sites:        []exportSite{{Name: name, Hostnames: []string{host}, Upstream: upstream, Certificate: certName, RedirectHTTPS: true, Enabled: true}},
	}
}

// plainResponseUpstream serves a fixed 202 response so probes can tell a
// proxied application response from a routing refusal.
func plainResponseUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(202)
		if _, e := io.WriteString(w, "application response"); e != nil {
			return
		}
	}))
	t.Cleanup(upstream.Close)
	return upstream
}

// TestSiteRecoveryCertificateUnassignKeepsDependency proves that removing the
// certificate from a recovery-pending application does not satisfy its
// certificate_key dependency: only a referenced certificate with a sealed key
// clears it, and otherwise the explicit audited waiver is the way to serve
// plain HTTP.
func TestSiteRecoveryCertificateUnassignKeepsDependency(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	upstream := plainResponseUpstream(t)
	bundle := keylessBundle(t, "Unassigned app", "unassigned.example.com", upstream.URL, 701)
	target, d := newRestoreAPI(t, "unassign-admin", "restore unassign fixture password")
	var report importReport
	if e := json.Unmarshal(d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200), &report); e != nil {
		t.Fatal(e)
	}
	if len(report.Recovery) != 1 || len(report.Recovery[0].Missing) != 1 || report.Recovery[0].Missing[0].Kind != recoveryKindCertificateKey {
		t.Fatalf("expected one certificate_key dependency: %+v", report.Recovery)
	}
	siteID := siteByName(t, target, "Unassigned app")

	// The application list must not expose the internal recovery_enable column.
	var listed []map[string]any
	if e := json.Unmarshal(d.call("GET", "/api/sites", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	if len(listed) != 1 {
		t.Fatalf("site list returned %d rows", len(listed))
	}
	if _, leaked := listed[0]["recovery_enable"]; leaked {
		t.Fatal("site list exposed internal recovery_enable")
	}

	// Unassigning the certificate leaves the application pending on the same
	// dependency instead of clearing recovery.
	unassignBody := map[string]any{"name": "Unassigned app", "hostnames": []string{"unassigned.example.com"}, "upstream": upstream.URL, "certificate_id": nil, "redirect_https": false, "preserve_host": false, "enabled": false}
	d.call("PUT", fmt.Sprintf("/api/sites/%d", siteID), unassignBody, 200)
	state := readRecoveryState(t, target, siteID)
	if !state.pending || state.enabled || len(state.deps) != 1 || state.deps[0].Kind != recoveryKindCertificateKey {
		t.Fatalf("unassigning the certificate cleared recovery: %+v", state)
	}

	// Enabling without a keyed certificate is still refused with 409.
	enableBody := map[string]any{"name": "Unassigned app", "hostnames": []string{"unassigned.example.com"}, "upstream": upstream.URL, "certificate_id": nil, "redirect_https": false, "preserve_host": false, "enabled": true}
	refusal := d.call("PUT", fmt.Sprintf("/api/sites/%d", siteID), enableBody, 409)
	if !bytes.Contains(refusal, []byte("recovery pending")) {
		t.Fatalf("enable refusal does not explain recovery state: %s", refusal)
	}
	if state := readRecoveryState(t, target, siteID); state.enabled || !state.pending {
		t.Fatalf("refused enable changed site state: %+v", state)
	}
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body, _ := restoreProbe(target, "http", "unassigned.example.com", ""); code == 202 || body == "application response" {
		t.Fatalf("pending application served traffic: %d %s", code, body)
	}

	// Only the explicit waiver lets the application serve plain HTTP.
	var waived struct {
		Enabled         bool                 `json:"enabled"`
		RecoveryPending bool                 `json:"recovery_pending"`
		Missing         []recoveryDependency `json:"missing"`
	}
	if e := json.Unmarshal(d.call("POST", fmt.Sprintf("/api/sites/%d/recovery/waive", siteID), map[string]any{"reason": "plain HTTP approved while the certificate is reissued", "kinds": []string{recoveryKindCertificateKey}}, 200), &waived); e != nil {
		t.Fatal(e)
	}
	if !waived.Enabled || waived.RecoveryPending || len(waived.Missing) != 0 {
		t.Fatalf("waiver response wrong: %+v", waived)
	}
	if e := target.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	if code, body, _ := restoreProbe(target, "http", "unassigned.example.com", ""); code != 202 || body != "application response" {
		t.Fatalf("waived application does not serve plain HTTP: %d %s", code, body)
	}
}

// TestSiteRecoveryFieldsAreReadOnly proves client-supplied recovery state is
// refused on both site create and site update.
func TestSiteRecoveryFieldsAreReadOnly(t *testing.T) {
	t.Parallel()
	target, d := newRestoreAPI(t, "readonly-admin", "restore readonly fixture password")
	dependency := []map[string]string{{"kind": recoveryKindAccessGate, "detail": "access gate missing", "action": "configure the gate"}}
	base := map[string]any{"name": "Read-only app", "hostnames": []string{"readonly.example.com"}, "upstream": "http://127.0.0.1:9", "enabled": true}
	for _, extra := range []map[string]any{{"recovery_pending": true}, {"recovery_dependencies": dependency}} {
		body := map[string]any{}
		for k, v := range base {
			body[k] = v
		}
		for k, v := range extra {
			body[k] = v
		}
		if data := d.call("POST", "/api/sites", body, 400); !bytes.Contains(data, []byte("read-only")) {
			t.Fatalf("POST accepted client recovery state %v: %s", body, data)
		}
	}
	siteID := mustID(t, d.call("POST", "/api/sites", base, 200))
	for _, extra := range []map[string]any{{"recovery_pending": true}, {"recovery_dependencies": dependency}} {
		body := map[string]any{}
		for k, v := range base {
			body[k] = v
		}
		for k, v := range extra {
			body[k] = v
		}
		if data := d.call("PUT", fmt.Sprintf("/api/sites/%d", siteID), body, 400); !bytes.Contains(data, []byte("read-only")) {
			t.Fatalf("PUT accepted client recovery state %v: %s", body, data)
		}
	}
	if state := readRecoveryState(t, target, siteID); state.pending || len(state.deps) != 0 {
		t.Fatalf("refused writes changed recovery state: %+v", state)
	}
}

// TestSiteRecoveryWaiverReasonCountsCharacters proves the documented
// 1–500 character waiver reason limit is counted in characters, not bytes.
func TestSiteRecoveryWaiverReasonCountsCharacters(t *testing.T) {
	t.Parallel()
	bundle := keylessBundle(t, "Character app", "characters.example.com", "http://127.0.0.1:9", 702)
	target, d := newRestoreAPI(t, "reason-admin", "restore reason fixture password")
	d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200)
	siteID := siteByName(t, target, "Character app")
	waive := func(reason string, want int) []byte {
		return d.call("POST", fmt.Sprintf("/api/sites/%d/recovery/waive", siteID), map[string]any{"reason": reason, "kinds": []string{recoveryKindCertificateKey}}, want)
	}
	if data := waive(strings.Repeat("é", 501), 400); !bytes.Contains(data, []byte("waiver reason")) {
		t.Fatalf("501-character reason accepted: %.200s", data)
	}
	// 500 two-byte characters exceed 500 bytes but meet the documented limit.
	if data := waive(strings.Repeat("é", 500), 200); !bytes.Contains(data, []byte(`"recovery_pending":false`)) {
		t.Fatalf("500-character reason refused: %.200s", data)
	}
	if state := readRecoveryState(t, target, siteID); state.pending || !state.enabled {
		t.Fatalf("waiver with a 500-character reason did not complete recovery: %+v", state)
	}
}

// TestRecoveryWaiverKeepsExportedDisabledSiteDisabled: a dependency on an
// application the bundle exported disabled is still recorded, but waiving it
// clears the state without enabling the application.
func TestRecoveryWaiverKeepsExportedDisabledSiteDisabled(t *testing.T) {
	t.Parallel()
	target, d := newRestoreAPI(t, "disabled-admin", "restore disabled site password")
	now := time.Now()
	chain, _ := testCertificate(t, []string{"paused.example.com"}, 601, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	bundle := configBundle{
		BundleVersion: configBundleVersion, Secrets: "excluded", SchemaVersion: 1,
		Certificates: []exportCertificate{{Name: "Paused TLS", Origin: "upload", Domains: []string{"paused.example.com"}, ChainPEM: chain, ChallengeType: "http-01"}},
		Sites:        []exportSite{{Name: "Paused app", Hostnames: []string{"paused.example.com"}, Upstream: "http://127.0.0.1:8080", Certificate: "Paused TLS", RedirectHTTPS: true, Enabled: false}},
	}
	var report importReport
	if e := json.Unmarshal(d.call("POST", "/api/config-import", map[string]any{"bundle": bundle, "dry_run": false}, 200), &report); e != nil {
		t.Fatal(e)
	}
	if len(report.Recovery) != 1 || len(report.Recovery[0].Missing) != 1 {
		t.Fatalf("expected one certificate dependency: %+v", report.Recovery)
	}
	siteID := siteByName(t, target, "Paused app")
	if state := readRecoveryState(t, target, siteID); !state.pending || state.enabled || state.recoveryEnable || len(state.deps) != 1 {
		t.Fatalf("exported-disabled site state wrong: %+v", state)
	}
	var response struct {
		Enabled         bool                 `json:"enabled"`
		RecoveryPending bool                 `json:"recovery_pending"`
		Missing         []recoveryDependency `json:"missing"`
	}
	if e := json.Unmarshal(d.call("POST", fmt.Sprintf("/api/sites/%d/recovery/waive", siteID), map[string]any{"reason": "plain HTTP for an application that stays paused", "kinds": []string{recoveryKindCertificateKey}}, 200), &response); e != nil {
		t.Fatal(e)
	}
	if response.Enabled || response.RecoveryPending || len(response.Missing) != 0 {
		t.Fatalf("waiver enabled an exported-disabled application: %+v", response)
	}
	if state := readRecoveryState(t, target, siteID); state.pending || state.enabled || state.redirectHTTPS {
		t.Fatalf("exported-disabled site state after waiver wrong: %+v", state)
	}
}
