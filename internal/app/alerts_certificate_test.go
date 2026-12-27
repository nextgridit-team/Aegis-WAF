package app

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

type certSpan struct{ total, remaining int }

func insertCertificateFixture(t *testing.T, a *App, name, origin string, span certSpan) int64 {
	t.Helper()
	var id int64
	err := a.db.QueryRow(context.Background(), `INSERT INTO certificates(name,origin,domains,chain_pem,not_before,not_after) VALUES($1,$2,ARRAY['alert.example'],'fixture-chain',now()-($3::int-$4::int)*interval '1 day',now()+$4::int*interval '1 day') RETURNING id`, name, origin, span.total, span.remaining).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func certificateExpiryCount(t *testing.T, a *App) int64 {
	t.Helper()
	var count int64
	if err := a.db.QueryRow(context.Background(), "SELECT coalesce(sum((data->>'count')::bigint),0) FROM alerts WHERE data->>'kind'='certificate_expiry'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func resetCertificateExpiryAlerts(t *testing.T, a *App) {
	t.Helper()
	ctx := context.Background()
	if _, err := a.db.Exec(ctx, "DELETE FROM alerts WHERE data->>'kind'='certificate_expiry'"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(ctx, "UPDATE alert_rules SET last_emitted=NULL,next_eval=now() WHERE spec->>'kind'='certificate_expiry'"); err != nil {
		t.Fatal(err)
	}
}

// TestDefaultCertificateExpiryRuleFollowsRenewalSchedule proves the seeded
// expiry rule stays quiet while renewal is on schedule, including for 45-day
// and 6-day certificates, and counts overdue renewals, expired certificates
// and uploaded certificates inside the threshold days or last third of life.
func TestDefaultCertificateExpiryRuleFollowsRenewalSchedule(t *testing.T) {
	t.Parallel()
	_, a, _ := alertDefaultFixture(t)
	ctx := context.Background()
	// Quiet: 45-day and 6-day certificates one day old, and an uploaded
	// certificate with 60 days left of a 90-day lifetime.
	insertCertificateFixture(t, a, "acme 45 fresh", "acme", certSpan{45, 44})
	insertCertificateFixture(t, a, "acme 6 fresh", "acme", certSpan{6, 5})
	insertCertificateFixture(t, a, "upload 90 fresh", "upload", certSpan{90, 60})
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	if count := certificateExpiryCount(t, a); count != 0 {
		t.Fatalf("on-schedule certificates raised %d certificate expiry alerts, want 0", count)
	}
	// Overdue ACME renewals (past planned time by more than an hour with no
	// active job), and uploaded certificates inside the lifetime-relative window.
	insertCertificateFixture(t, a, "acme 45 overdue", "acme", certSpan{45, 10})
	insertCertificateFixture(t, a, "acme 6 overdue", "acme", certSpan{6, 1})
	insertCertificateFixture(t, a, "upload 90 soon", "upload", certSpan{90, 5})
	insertCertificateFixture(t, a, "upload 6 soon", "upload", certSpan{6, 1})
	resetCertificateExpiryAlerts(t, a)
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	if count := certificateExpiryCount(t, a); count != 4 {
		t.Fatalf("overdue and uploaded certificates raised %d expiry alerts, want 4", count)
	}
	// An active renewal job keeps an overdue certificate quiet until it ends.
	insertCertificateFixture(t, a, "acme 45 renewing", "acme", certSpan{45, 10})
	var active int64
	if err := a.db.QueryRow(ctx, "SELECT id FROM certificates WHERE name='acme 45 renewing'").Scan(&active); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(ctx, "INSERT INTO jobs(certificate_id,status,attempts) VALUES($1,'queued',0)", active); err != nil {
		t.Fatal(err)
	}
	resetCertificateExpiryAlerts(t, a)
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	if count := certificateExpiryCount(t, a); count != 4 {
		t.Fatalf("an active renewal job did not silence the overdue certificate: count %d, want 4", count)
	}
	if _, err := a.db.Exec(ctx, "UPDATE jobs SET status='succeeded' WHERE certificate_id=$1", active); err != nil {
		t.Fatal(err)
	}
	resetCertificateExpiryAlerts(t, a)
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	if count := certificateExpiryCount(t, a); count != 5 {
		t.Fatalf("the overdue certificate was not counted after its job ended: count %d, want 5", count)
	}
	// An expired uploaded certificate always counts.
	insertCertificateFixture(t, a, "upload expired", "upload", certSpan{90, -1})
	resetCertificateExpiryAlerts(t, a)
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	if count := certificateExpiryCount(t, a); count != 6 {
		t.Fatalf("expired certificate was not counted: count %d, want 6", count)
	}
}

// TestDefaultCertificateRenewalFailureRule proves the seeded renewal rule
// alerts on a retrying ACME job and that the expiry rule stays quiet for it.
func TestDefaultCertificateRenewalFailureRule(t *testing.T) {
	t.Parallel()
	_, a, _ := alertDefaultFixture(t)
	ctx := context.Background()
	cert := insertCertificateFixture(t, a, "renewal retry", "acme", certSpan{45, 44})
	if _, err := a.db.Exec(ctx, "INSERT INTO jobs(certificate_id,status,attempts,error) VALUES($1,'retry',1,'order creation failed')", cert); err != nil {
		t.Fatal(err)
	}
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	var count int64
	var ruleName string
	if err := a.db.QueryRow(ctx, "SELECT (a.data->>'count')::bigint, r.spec->>'name' FROM alerts a JOIN alert_rules r ON r.id=(a.data->>'rule_id')::bigint WHERE a.data->>'kind'='acme_failure'").Scan(&count, &ruleName); err != nil {
		t.Fatalf("no renewal failure alert: %v", err)
	}
	if count != 1 || ruleName != defaultRenewalRuleName {
		t.Fatalf("renewal failure alert = count %d rule %q, want 1 from %q", count, ruleName, defaultRenewalRuleName)
	}
	if n := countAlertRows(t, a, "alerts"); n != 1 {
		t.Fatalf("renewal failure raised %d alerts, want only the acme_failure alert", n)
	}
}

// TestManualCertificateExpiryRuleKeepsFixedDays proves manual expiry rules
// keep their fixed threshold days unless they opt into follows_renewal, and
// that follows_renewal is refused on other trigger kinds.
func TestManualCertificateExpiryRuleKeepsFixedDays(t *testing.T) {
	t.Parallel()
	_, a, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	api.call("POST", "/api/alert-rules", alertRule{Name: "Wrong kind", Kind: "blocked_volume", Enabled: true, Threshold: 10, WindowMinutes: 5, CooldownMinutes: 10, FollowsRenewal: true}, 400)
	rule := alertRule{Name: "Manual expiry", Kind: "certificate_expiry", Enabled: true, Threshold: 14, WindowMinutes: 5, CooldownMinutes: 10}
	id := mustID(t, api.call("POST", "/api/alert-rules", rule, 200))
	insertCertificateFixture(t, a, "acme 6 near", "acme", certSpan{6, 5})
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := a.db.QueryRow(ctx, "SELECT (data->>'count')::bigint FROM alerts WHERE data->>'kind'='certificate_expiry' AND (data->>'rule_id')::bigint=$1", id).Scan(&count); err != nil {
		t.Fatalf("manual fixed-day expiry rule did not fire on a 6-day certificate: %v", err)
	}
	if count != 1 {
		t.Fatalf("manual expiry rule counted %d certificates, want 1", count)
	}
	if n := countAlertRows(t, a, "alerts"); n != 1 {
		t.Fatalf("manual rule evaluation raised %d alerts, want only the manual rule's", n)
	}
}

func simulateCertificateAlertUpgrade(t *testing.T, a *App) {
	t.Helper()
	ctx := context.Background()
	for _, statement := range []string{"DROP TABLE certificate_rule_offers", "DELETE FROM schema_version WHERE version=62"} {
		if _, e := a.db.Exec(ctx, statement); e != nil {
			t.Fatal(e)
		}
	}
}

func onlyBlockedAlertRule(t *testing.T, a *App) {
	t.Helper()
	if _, e := a.db.Exec(context.Background(), "DELETE FROM alert_rules WHERE spec->>'kind' IN ('certificate_expiry','acme_failure')"); e != nil {
		t.Fatal(e)
	}
}

func readCertificateOfferDecision(t *testing.T, a *App) (string, string) {
	t.Helper()
	var decision, actor string
	if e := a.db.QueryRow(context.Background(), "SELECT decision,decided_by FROM certificate_rule_offers WHERE id").Scan(&decision, &actor); e != nil {
		t.Fatal(e)
	}
	return decision, actor
}

// TestCertificateAlertRulesOfferUpgrade covers an existing installation: the
// two certificate rules are offered, not added; one click creates both; the
// offer closes for good and rules an administrator deletes stay deleted.
func TestCertificateAlertRulesOfferUpgrade(t *testing.T) {
	t.Parallel()
	_, a, owner := alertDefaultFixture(t)
	ctx := context.Background()
	onlyBlockedAlertRule(t, a)
	simulateCertificateAlertUpgrade(t, a)
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	rules := fetchAlertRules(t, owner)
	if len(rules) != 1 || rules[0].Kind != "blocked_volume" {
		t.Fatalf("upgrade changed existing rules: %+v", rules)
	}
	setup := readAlertSetup(t, owner)
	if !setup.CertificateRulesOffer || setup.DefaultRuleOffer {
		t.Fatalf("upgrade offer flags = certificate %v, blocked %v; want certificate offer only", setup.CertificateRulesOffer, setup.DefaultRuleOffer)
	}
	assertDefaultCertificateRules(t, setup.CertificateRules)
	var created struct {
		IDs []int64 `json:"ids"`
	}
	if e := json.Unmarshal(owner.call("POST", "/api/alert-setup/certificate-rules", map[string]any{}, 200), &created); e != nil || len(created.IDs) != 2 {
		t.Fatalf("one-click certificate rule creation returned %v: %v", created, e)
	}
	rules = fetchAlertRules(t, owner)
	if len(rules) != 3 {
		t.Fatalf("created certificate rules = %d total rules, want 3", len(rules))
	}
	assertDefaultCertificateRules(t, rules[1:])
	if readAlertSetup(t, owner).CertificateRulesOffer {
		t.Fatal("certificate rules offer stayed visible after creation")
	}
	if decision, actor := readCertificateOfferDecision(t, a); decision != alertRuleOfferCreated || actor != "owner-admin" {
		t.Fatalf("certificate offer decision = %q by %q, want created by owner-admin", decision, actor)
	}
	owner.call("POST", "/api/alert-setup/certificate-rules", map[string]any{}, 409)
	for _, id := range created.IDs {
		owner.call("DELETE", fmt.Sprintf("/api/alert-rules/%d", id), nil, 200)
	}
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if n := countAlertRows(t, a, "alert_rules"); n != 1 {
		t.Fatalf("deleted certificate rules returned after reinitialization: %d rules", n)
	}
	if readAlertSetup(t, owner).CertificateRulesOffer {
		t.Fatal("certificate rules offer reopened after its rules were deleted")
	}
}

// TestCertificateAlertRulesOfferDismissed covers the stored dismissal: no
// rule is created, the choice survives a restart and the offer stays closed.
func TestCertificateAlertRulesOfferDismissed(t *testing.T) {
	t.Parallel()
	_, a, owner := alertDefaultFixture(t)
	ctx := context.Background()
	onlyBlockedAlertRule(t, a)
	simulateCertificateAlertUpgrade(t, a)
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if !readAlertSetup(t, owner).CertificateRulesOffer {
		t.Fatal("certificate rules offer not visible after upgrade")
	}
	if body := string(owner.call("POST", "/api/alert-setup/certificate-rules/dismiss", map[string]any{}, 200)); body != "{\"dismissed\":true}\n" {
		t.Fatalf("dismiss response = %q", body)
	}
	owner.call("POST", "/api/alert-setup/certificate-rules/dismiss", map[string]any{}, 409)
	if n := countAlertRows(t, a, "alert_rules"); n != 1 {
		t.Fatalf("dismiss created %d alert rules, want 1 (the existing blocked rule)", n)
	}
	if decision, actor := readCertificateOfferDecision(t, a); decision != alertRuleOfferDismissed || actor != "owner-admin" {
		t.Fatalf("certificate offer decision = %q by %q, want dismissed by owner-admin", decision, actor)
	}
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if readAlertSetup(t, owner).CertificateRulesOffer {
		t.Fatal("dismissed certificate rules offer returned after restart")
	}
}

// TestCertificateAlertRulesOfferConsumedByManualSave proves saving a rule
// closes the certificate-rules offer permanently.
func TestCertificateAlertRulesOfferConsumedByManualSave(t *testing.T) {
	t.Parallel()
	_, a, owner := alertDefaultFixture(t)
	ctx := context.Background()
	onlyBlockedAlertRule(t, a)
	simulateCertificateAlertUpgrade(t, a)
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if !readAlertSetup(t, owner).CertificateRulesOffer {
		t.Fatal("certificate rules offer not visible after upgrade")
	}
	id := mustID(t, owner.call("POST", "/api/alert-rules", alertRule{Name: "Manual alert", Enabled: true, Kind: "blocked_volume", Threshold: 50, WindowMinutes: 5, CooldownMinutes: 30}, 200))
	if readAlertSetup(t, owner).CertificateRulesOffer {
		t.Fatal("manual rule save left the certificate rules offer visible")
	}
	if decision, actor := readCertificateOfferDecision(t, a); decision != alertRuleOfferCreated || actor != "owner-admin" {
		t.Fatalf("certificate offer decision after manual save = %q by %q", decision, actor)
	}
	owner.call("DELETE", fmt.Sprintf("/api/alert-rules/%d", id), nil, 200)
	if e := a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	if readAlertSetup(t, owner).CertificateRulesOffer {
		t.Fatal("deleting the manual rule reopened the certificate rules offer")
	}
}
