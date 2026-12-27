package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func alertDefaultFixture(t *testing.T) (Config, *App, testAPI) {
	t.Helper()
	cfg, a, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	return cfg, a, owner
}

func fetchAlertRules(t *testing.T, api testAPI) []alertRule {
	t.Helper()
	var rules []alertRule
	if e := json.Unmarshal(api.call("GET", "/api/alert-rules", nil, 200), &rules); e != nil {
		t.Fatal(e)
	}
	return rules
}

func assertDefaultAlertRule(t *testing.T, rule alertRule) {
	t.Helper()
	if rule.Name != defaultAlertRuleName || !rule.Enabled || rule.Kind != "blocked_volume" || rule.SiteID != 0 ||
		rule.Threshold != defaultAlertRuleThreshold || rule.WindowMinutes != defaultAlertRuleWindow ||
		rule.CooldownMinutes != defaultAlertRuleCooldown || rule.FollowsRenewal || len(rule.ChannelIDs) != 0 {
		t.Fatalf("unexpected default alert rule: %+v", rule)
	}
}

func assertDefaultCertificateRules(t *testing.T, rules []alertRule) {
	t.Helper()
	if len(rules) != 2 {
		t.Fatalf("default certificate alert rules = %d, want 2: %+v", len(rules), rules)
	}
	expiry, renewal := rules[0], rules[1]
	if expiry.Name != defaultExpiryRuleName || !expiry.Enabled || expiry.Kind != "certificate_expiry" || expiry.SiteID != 0 ||
		expiry.Threshold != defaultExpiryThresholdDays || expiry.WindowMinutes != defaultAlertRuleWindow ||
		expiry.CooldownMinutes != defaultExpiryCooldown || !expiry.FollowsRenewal || len(expiry.ChannelIDs) != 0 {
		t.Fatalf("unexpected default certificate expiry rule: %+v", expiry)
	}
	if renewal.Name != defaultRenewalRuleName || !renewal.Enabled || renewal.Kind != "acme_failure" || renewal.SiteID != 0 ||
		renewal.Threshold != defaultRenewalThreshold || renewal.WindowMinutes != defaultAlertRuleWindow ||
		renewal.CooldownMinutes != defaultRenewalCooldown || renewal.FollowsRenewal || len(renewal.ChannelIDs) != 0 {
		t.Fatalf("unexpected default renewal failure rule: %+v", renewal)
	}
}

func readAlertSetup(t *testing.T, api testAPI) alertSetupView {
	t.Helper()
	var setup alertSetupView
	if e := json.Unmarshal(api.call("GET", "/api/alert-setup", nil, 200), &setup); e != nil {
		t.Fatal(e)
	}
	return setup
}

func countAlertRows(t *testing.T, a *App, table string) int {
	t.Helper()
	var n int
	if e := a.db.QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func insertBlockedAccessRows(t *testing.T, a *App, count int) {
	t.Helper()
	if _, e := a.db.Exec(context.Background(), "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked) SELECT now(),1,'GET',403,0,'198.51.100.1',true FROM generate_series(1,$1)", count); e != nil {
		t.Fatal(e)
	}
}

func readInbox(t *testing.T, api testAPI) []alertEvent {
	t.Helper()
	var inbox []alertEvent
	if e := json.Unmarshal(api.call("GET", "/api/alerts?after_id=0", nil, 200), &inbox); e != nil {
		t.Fatal(e)
	}
	return inbox
}

// TestDefaultAlertRuleOnNewInstallation covers the fresh-installation seed:
// three cautious inbox-only rules, no destination, and a drill-sized attack
// that creates an inbox alert with no delivery because no destination is
// configured.
func TestDefaultAlertRuleOnNewInstallation(t *testing.T) {
	t.Parallel()
	_, a, owner := alertDefaultFixture(t)
	ctx := context.Background()
	rules := fetchAlertRules(t, owner)
	if len(rules) != 3 {
		t.Fatalf("fresh installation alert rules = %d, want 3", len(rules))
	}
	assertDefaultAlertRule(t, rules[0])
	assertDefaultCertificateRules(t, rules[1:])
	if n := countAlertRows(t, a, "notification_channels"); n != 0 {
		t.Fatalf("fresh installation destinations = %d, want 0", n)
	}
	if n := countAlertRows(t, a, "alert_rule_offers"); n != 0 {
		t.Fatalf("fresh installation offer rows = %d, want 0", n)
	}
	if n := countAlertRows(t, a, "certificate_rule_offers"); n != 0 {
		t.Fatalf("fresh installation certificate offer rows = %d, want 0", n)
	}
	setup := readAlertSetup(t, owner)
	if setup.DefaultRuleOffer || setup.CertificateRulesOffer {
		t.Fatal("fresh installation must not offer default alert rules")
	}
	assertDefaultAlertRule(t, setup.DefaultRule)
	assertDefaultCertificateRules(t, setup.CertificateRules)
	if n := adminAuditCount(t, a, "alert_rule.default_created"); n != 3 {
		t.Fatalf("alert_rule.default_created audit rows = %d, want 3", n)
	}
	insertBlockedAccessRows(t, a, defaultAlertRuleThreshold)
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	inbox := readInbox(t, owner)
	if len(inbox) != 1 || inbox[0].Kind != "blocked_volume" || inbox[0].Count != defaultAlertRuleThreshold || inbox[0].RuleID != rules[0].ID {
		t.Fatalf("drill-sized attack inbox = %+v", inbox)
	}
	if n := countAlertRows(t, a, "alert_deliveries"); n != 0 {
		t.Fatalf("inbox-only alert queued %d deliveries, want 0", n)
	}
}

// simulateAlertSetupUpgrade removes the schema-54 marker and offer table,
// leaving a pre-upgrade installation with its alert rules intact.
func simulateAlertSetupUpgrade(t *testing.T, a *App) {
	t.Helper()
	ctx := context.Background()
	for _, statement := range []string{"DROP TABLE alert_rule_offers", "DELETE FROM schema_version WHERE version=54"} {
		if _, e := a.db.Exec(ctx, statement); e != nil {
			t.Fatal(e)
		}
	}
}

// simulateEmptyAlertUpgrade leaves a pre-upgrade installation with no rules.
func simulateEmptyAlertUpgrade(t *testing.T, a *App) {
	t.Helper()
	if _, e := a.db.Exec(context.Background(), "DELETE FROM alert_rules"); e != nil {
		t.Fatal(e)
	}
	simulateAlertSetupUpgrade(t, a)
}

func readOfferDecision(t *testing.T, a *App) (string, string) {
	t.Helper()
	var decision, actor string
	if e := a.db.QueryRow(context.Background(), "SELECT decision,decided_by FROM alert_rule_offers WHERE id").Scan(&decision, &actor); e != nil {
		t.Fatal(e)
	}
	return decision, actor
}

// TestAlertUpgradeLeavesExistingInstallationUnchanged covers an upgraded
// installation that already has an alert rule: nothing is added or edited and
// the dashboard offer stays hidden.
func TestAlertUpgradeLeavesExistingInstallationUnchanged(t *testing.T) {
	t.Parallel()
	_, a, owner := alertDefaultFixture(t)
	ctx := context.Background()
	existing := alertRule{Name: "Existing blocks", Enabled: true, Kind: "blocked_volume", SiteID: 0, Threshold: 99, WindowMinutes: 5, CooldownMinutes: 30}
	existingID := mustID(t, owner.call("POST", "/api/alert-rules", existing, 200))
	if _, e := a.db.Exec(ctx, "DELETE FROM alert_rules WHERE id<>$1", existingID); e != nil {
		t.Fatal(e)
	}
	before := fetchAlertRules(t, owner)
	if len(before) != 1 || before[0].ID != existingID {
		t.Fatalf("pre-upgrade fixture rules = %+v, want only %d", before, existingID)
	}
	simulateAlertSetupUpgrade(t, a)
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	after := fetchAlertRules(t, owner)
	if len(after) != 1 || after[0].ID != before[0].ID || after[0].Revision != before[0].Revision || after[0].Name != before[0].Name || after[0].Threshold != before[0].Threshold || after[0].CooldownMinutes != before[0].CooldownMinutes {
		t.Fatalf("upgrade changed existing alert rules: %+v -> %+v", before, after)
	}
	if setup := readAlertSetup(t, owner); setup.DefaultRuleOffer {
		t.Fatal("upgrade offered the default rule while an alert rule already exists")
	}
	if decision, _ := readOfferDecision(t, a); decision != alertRuleOfferOffered {
		t.Fatalf("upgrade offer decision = %q, want offered", decision)
	}
}

// TestAlertUpgradeOfferCreateAndDismiss covers the existing-installation
// offer: visible with no rules, one click creates the same rule, dismissal is
// remembered across restarts and hides the offer for every administrator.
func TestAlertUpgradeOfferCreateAndDismiss(t *testing.T) {
	t.Parallel()
	cfg, a, owner := alertDefaultFixture(t)
	ctx := context.Background()
	simulateEmptyAlertUpgrade(t, a)
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if n := countAlertRows(t, a, "alert_rules"); n != 0 {
		t.Fatalf("upgrade created %d alert rules, want 0", n)
	}
	setup := readAlertSetup(t, owner)
	if !setup.DefaultRuleOffer {
		t.Fatal("upgraded installation with no rules must show the default rule offer")
	}
	assertDefaultAlertRule(t, setup.DefaultRule)
	auditsBefore := adminAuditCount(t, a, "alert_rule.default_created")
	created := mustID(t, owner.call("POST", "/api/alert-setup/default-rule", map[string]any{}, 200))
	rules := fetchAlertRules(t, owner)
	if len(rules) != 1 || rules[0].ID != created {
		t.Fatalf("one-click create produced rules %+v, want id %d", rules, created)
	}
	assertDefaultAlertRule(t, rules[0])
	if readAlertSetup(t, owner).DefaultRuleOffer {
		t.Fatal("offer stayed visible after one-click creation")
	}
	if n := adminAuditCount(t, a, "alert_rule.default_created"); n != auditsBefore+1 {
		t.Fatalf("one-click create audit rows = %d, want %d", n, auditsBefore+1)
	}
	owner.call("POST", "/api/alert-setup/default-rule", map[string]any{}, 409)

	// Put the offer back, then dismiss it: the choice persists across
	// administrators and a restart without creating any rule.
	if _, e := a.db.Exec(ctx, "DELETE FROM alert_rules; UPDATE alert_rule_offers SET decision='offered',decided_by='' WHERE id"); e != nil {
		t.Fatal(e)
	}
	if body := string(owner.call("POST", "/api/alert-setup/default-rule/dismiss", map[string]any{}, 200)); body != "{\"dismissed\":true}\n" {
		t.Fatalf("dismiss response = %q", body)
	}
	if n := countAlertRows(t, a, "alert_rules"); n != 0 {
		t.Fatalf("dismiss created %d alert rules", n)
	}
	if n := adminAuditCount(t, a, "alert_rule.offer_dismissed"); n != 1 {
		t.Fatalf("alert_rule.offer_dismissed audit rows = %d, want 1", n)
	}
	if decision, actor := readOfferDecision(t, a); decision != alertRuleOfferDismissed || actor != "owner-admin" {
		t.Fatalf("remembered dismissal = %q by %q", decision, actor)
	}
	owner.call("POST", "/api/alert-setup/default-rule/dismiss", map[string]any{}, 409)
	restarted := newTestReplica(t, cfg)
	open, e := alertRuleOfferOpen(ctx, restarted.db)
	if e != nil || open {
		t.Fatalf("dismissed offer returned after restart: open=%v err=%v", open, e)
	}
	if n := countAlertRows(t, restarted, "alert_rules"); n != 0 {
		t.Fatalf("restart created %d alert rules after dismissal", n)
	}
}

// TestAlertUpgradeOfferConsumedByManualRule covers a manual rule save while
// the offer is pending: the rule save hides the offer permanently, even if
// that rule is later deleted.
func TestAlertUpgradeOfferConsumedByManualRule(t *testing.T) {
	t.Parallel()
	_, a, owner := alertDefaultFixture(t)
	ctx := context.Background()
	simulateEmptyAlertUpgrade(t, a)
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	rule := alertRule{Name: "Manual alert", Enabled: true, Kind: "blocked_volume", SiteID: 0, Threshold: 50, WindowMinutes: 5, CooldownMinutes: 30}
	id := mustID(t, owner.call("POST", "/api/alert-rules", rule, 200))
	if readAlertSetup(t, owner).DefaultRuleOffer {
		t.Fatal("manual rule save left the default rule offer visible")
	}
	owner.call("DELETE", fmt.Sprintf("/api/alert-rules/%d", id), nil, 200)
	if readAlertSetup(t, owner).DefaultRuleOffer {
		t.Fatal("deleting the manual rule brought the offer back")
	}
	if decision, actor := readOfferDecision(t, a); decision != alertRuleOfferCreated || actor != "owner-admin" {
		t.Fatalf("offer decision after manual save = %q by %q", decision, actor)
	}
}

type webhookCapture struct {
	signature, timestamp, alertID string
	body                          []byte
}

// TestAlertSignedWebhookDeliveryEndToEnd configures an automation destination
// through a configuration-scoped MCP key, attaches it to the default rule,
// sends a blocked attack through the gateway, and verifies the delivered
// signed webhook end to end.
func TestAlertSignedWebhookDeliveryEndToEnd(t *testing.T) {
	t.Parallel()
	_, a, owner := alertDefaultFixture(t)
	ctx := context.Background()
	secret := strings.Repeat("s", 32)
	received := make(chan webhookCapture, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- webhookCapture{signature: r.Header.Get("X-Aegis-Signature"), timestamp: r.Header.Get("X-Aegis-Timestamp"), alertID: r.Header.Get("X-Aegis-Alert-ID"), body: body}
		w.WriteHeader(204)
	}))
	defer receiver.Close()
	channel := createAutomationChannelViaAgent(t, a, owner, receiver.URL, secret)
	attachChannelToDefaultRule(t, owner, channel)
	events := sendBlockedAttack(t, a, owner)
	if e := a.storeAccessBatch(ctx, events); e != nil {
		t.Fatal(e)
	}
	if e := a.evaluateAlerts(ctx); e != nil {
		t.Fatal(e)
	}
	if found, e := a.deliverNotification(ctx); e != nil || !found {
		t.Fatalf("delivery not claimed: found=%v err=%v", found, e)
	}
	capture := <-received
	verifySignedWebhook(t, secret, capture, events)
	var status string
	if e := a.db.QueryRow(ctx, "SELECT status FROM alert_deliveries WHERE channel_id=$1", channel).Scan(&status); e != nil || status != "sent" {
		t.Fatalf("delivery status = %q, err %v; want sent", status, e)
	}
	inbox := readInbox(t, owner)
	if len(inbox) != 1 || inbox[0].Count != int64(defaultAlertRuleThreshold) || inbox[0].Kind != "blocked_volume" {
		t.Fatalf("attack inbox = %+v", inbox)
	}
	if capture.alertID != itoa(inbox[0].ID) {
		t.Fatalf("webhook alert id %q does not match inbox id %d", capture.alertID, inbox[0].ID)
	}
}

// createAutomationChannelViaAgent mints a Configuration-scoped agent key and
// uses management_operation to create the signed automation destination.
func createAutomationChannelViaAgent(t *testing.T, a *App, owner testAPI, receiverURL, secret string) int64 {
	t.Helper()
	peer := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Alert agent peer", "value": "127.0.0.1"}, 200))
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	key := boundaryKey(t, owner, map[string]any{"name": "Alert agent", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": []string{"configuration"}})
	tlsServer := httptest.NewTLSServer(a.Management())
	t.Cleanup(tlsServer.Close)
	bc := boundaryKeySession(t, tlsServer, key)
	input := map[string]any{"name": "Signed receiver", "provider": "automation", "enabled": true, "config": notificationConfig{URL: receiverURL, Secret: secret, AllowPrivate: true}}
	body := bc.mustCall("management_operation", map[string]any{"method": "POST", "path": "/api/notification-channels", "input": input})
	var created struct {
		ID int64 `json:"id"`
	}
	if e := json.Unmarshal([]byte(body), &created); e != nil || created.ID == 0 {
		t.Fatalf("agent destination creation returned %q: %v", body, e)
	}
	return created.ID
}

func attachChannelToDefaultRule(t *testing.T, owner testAPI, channel int64) {
	t.Helper()
	rules := fetchAlertRules(t, owner)
	var rule alertRule
	for _, candidate := range rules {
		if candidate.Name == defaultAlertRuleName {
			rule = candidate
			break
		}
	}
	if rule.ID == 0 {
		t.Fatalf("default rule missing: %+v", rules)
	}
	rule.ChannelIDs = []int64{channel}
	owner.call("PUT", fmt.Sprintf("/api/alert-rules/%d", rule.ID), map[string]any{
		"name": rule.Name, "enabled": rule.Enabled, "kind": rule.Kind, "site_id": rule.SiteID,
		"threshold": rule.Threshold, "window_minutes": rule.WindowMinutes, "cooldown_minutes": rule.CooldownMinutes,
		"channel_ids": rule.ChannelIDs, "revision": rule.Revision,
	}, 200)
}

// sendBlockedAttack creates a baseline-protected application and sends four
// blocked requests through the public gateway listener, returning the same
// access events the durable log worker would store.
func sendBlockedAttack(t *testing.T, a *App, owner testAPI) []accessEvent {
	t.Helper()
	ctx := context.Background()
	var baseline int64
	if e := a.db.QueryRow(ctx, "SELECT p.id FROM policies p JOIN built_in_policies b ON b.policy_id=p.id WHERE b.key='baseline-protection'").Scan(&baseline); e != nil {
		t.Fatal(e)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	t.Cleanup(upstream.Close)
	mustID(t, owner.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": baseline, "name": "Alert app", "hostnames": []string{"alert.test"},
		"upstream": upstream.URL, "enabled": true, "redirect_https": false,
	}, 200))
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	paths := []string{"/.env", "/.git/config", "/config.json", "/.env.local"}
	events := make([]accessEvent, 0, len(paths))
	for _, path := range paths {
		request := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://alert.test"+path, nil)
		request.Header.Set("User-Agent", "browser")
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		a.Public(response, request)
		if response.Code != 403 {
			t.Fatalf("attack path %s answered %d, want 403", path, response.Code)
		}
		select {
		case event := <-a.access:
			if !event.blocked {
				t.Fatalf("attack path %s was not recorded blocked: %+v", path, event)
			}
			events = append(events, event)
		case <-time.After(2 * time.Second):
			t.Fatalf("attack path %s recorded no access event", path)
		}
	}
	return events
}

func verifySignedWebhook(t *testing.T, secret string, capture webhookCapture, events []accessEvent) {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	if _, e := mac.Write([]byte(capture.timestamp + ".")); e != nil {
		t.Fatal(e)
	}
	if _, e := mac.Write(capture.body); e != nil {
		t.Fatal(e)
	}
	if capture.signature != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("webhook signature does not match the shared secret")
	}
	var payload struct {
		SchemaVersion int        `json:"schema_version"`
		Event         alertEvent `json:"event"`
		Untrusted     bool       `json:"traffic_data_is_untrusted"`
	}
	if e := json.Unmarshal(capture.body, &payload); e != nil {
		t.Fatal(e)
	}
	if payload.SchemaVersion != 1 || !payload.Untrusted || payload.Event.Kind != "blocked_volume" || payload.Event.Count != int64(len(events)) {
		t.Fatalf("webhook payload = %+v", payload)
	}
}

// TestDefaultAlertRuleBackgroundScanMeasurement pins the threshold rationale
// against the bundled baseline engine: one ordinary background scanner pass
// blocks fewer requests than the default rule requires, while the unattended
// drill's attack shapes reach it.
func TestDefaultAlertRuleBackgroundScanMeasurement(t *testing.T) {
	a, runtime, options := packRuntime(t)
	backgroundPaths := []string{
		"/", "/robots.txt", "/api/v1/users?page=2", "/products?category=books",
		"/admin", "/phpmyadmin", "/server-status", "/wp-login.php", "/.env", "/config.json",
	}
	drillPaths := []string{
		"/item?name=1%27%20OR%20%271%27%3D%271",
		"/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
		"/file?path=..%2F..%2F..%2Fetc%2Fpasswd",
		"/.env",
	}
	background := inspectPaths(t, a, runtime, options, backgroundPaths)
	drill := inspectPaths(t, a, runtime, options, drillPaths)
	t.Logf("background scan blocked %d of %d; drill attack blocked %d of %d; default threshold %d", background, len(backgroundPaths), drill, len(drillPaths), defaultAlertRuleThreshold)
	if background >= defaultAlertRuleThreshold {
		t.Fatalf("normal background scanning blocked %d requests, triggering threshold %d", background, defaultAlertRuleThreshold)
	}
	if drill < defaultAlertRuleThreshold {
		t.Fatalf("drill attack blocked %d requests, below threshold %d", drill, defaultAlertRuleThreshold)
	}
}

func inspectPaths(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, paths []string) int {
	t.Helper()
	blocked := 0
	for _, path := range paths {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://background.test"+path, nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; background-scan/1.0)")
		r.Header.Set("Accept", "text/html")
		_, isBlocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.7"), true)
		if isBlocked {
			blocked++
		}
	}
	return blocked
}
