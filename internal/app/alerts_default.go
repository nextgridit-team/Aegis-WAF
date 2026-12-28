package app

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// The cautious default alert rules: a new installation starts with one
// blocked-volume rule (#558) and two certificate rules (#872), all enabled
// with no destination so they only fill the dashboard inbox. The
// blocked-volume threshold is measured against the bundled baseline engine:
// one ordinary background scanner pass (the six documented scanner probe
// paths) blocks two requests, while the unattended drill's four blocked
// requests reach the threshold. The certificate expiry rule follows each
// certificate's renewal schedule instead of a fixed horizon, so 45-day and
// 6-day certificates stay quiet while renewal is on schedule; the renewal
// rule fires on a retrying ACME job.
const (
	defaultAlertRuleName       = "Unusual blocked requests"
	defaultAlertRuleThreshold  = 4
	defaultAlertRuleWindow     = 5
	defaultAlertRuleCooldown   = 15
	defaultExpiryRuleName      = "Certificate close to expiry"
	defaultExpiryThresholdDays = 14
	defaultExpiryCooldown      = 60
	defaultRenewalRuleName     = "Failed certificate renewals"
	defaultRenewalThreshold    = 1
	defaultRenewalCooldown     = 30
	alertRuleOfferOffered      = "offered"
	alertRuleOfferCreated      = "created"
	alertRuleOfferDismissed    = "dismissed"
)

// defaultBlockedVolumeRule is the rule seeded on a new installation and
// created by the existing-installation offer.
func defaultBlockedVolumeRule() alertRule {
	return alertRule{
		Name:            defaultAlertRuleName,
		Enabled:         true,
		Kind:            "blocked_volume",
		SiteID:          0,
		Threshold:       defaultAlertRuleThreshold,
		WindowMinutes:   defaultAlertRuleWindow,
		CooldownMinutes: defaultAlertRuleCooldown,
		ChannelIDs:      []int64{},
	}
}

// defaultCertificateExpiryRule fires when an ACME certificate has expired or
// passed its planned renewal time by more than an hour with no active renewal
// job, and for uploaded certificates inside the threshold days or the last
// third of their lifetime.
func defaultCertificateExpiryRule() alertRule {
	return alertRule{
		Name:            defaultExpiryRuleName,
		Enabled:         true,
		Kind:            "certificate_expiry",
		SiteID:          0,
		Threshold:       defaultExpiryThresholdDays,
		WindowMinutes:   defaultAlertRuleWindow,
		CooldownMinutes: defaultExpiryCooldown,
		ChannelIDs:      []int64{},
		FollowsRenewal:  true,
	}
}

// defaultCertificateRenewalRule fires when an ACME issuance or renewal job is
// retrying after a failed attempt.
func defaultCertificateRenewalRule() alertRule {
	return alertRule{
		Name:            defaultRenewalRuleName,
		Enabled:         true,
		Kind:            "acme_failure",
		SiteID:          0,
		Threshold:       defaultRenewalThreshold,
		WindowMinutes:   defaultAlertRuleWindow,
		CooldownMinutes: defaultRenewalCooldown,
		ChannelIDs:      []int64{},
	}
}

func defaultCertificateAlertRules() []alertRule {
	return []alertRule{defaultCertificateExpiryRule(), defaultCertificateRenewalRule()}
}

type alertSetupView struct {
	DefaultRuleOffer      bool        `json:"default_rule_offer"`
	DefaultRule           alertRule   `json:"default_rule"`
	CertificateRulesOffer bool        `json:"certificate_rules_offer"`
	CertificateRules      []alertRule `json:"certificate_rules"`
}

type alertRowQueryer interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func alertRuleOfferOpen(ctx context.Context, q alertRowQueryer) (bool, error) {
	var open bool
	e := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM alert_rule_offers WHERE id AND decision='offered') AND NOT EXISTS(SELECT 1 FROM alert_rules)").Scan(&open)
	return open, e
}

// certificateRuleOfferOpen reports the one-time offer of the two certificate
// alert rules to existing installations. It does not require an empty rule
// list: installations upgrading from a version with the blocked-volume rule
// still get the offer, and a remembered choice never reopens.
func certificateRuleOfferOpen(ctx context.Context, q alertRowQueryer) (bool, error) {
	var open bool
	e := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM certificate_rule_offers WHERE id AND decision='offered')").Scan(&open)
	return open, e
}

// seedDefaultAlertRule inserts the default rules once on a new installation.
func seedDefaultAlertRule(ctx context.Context, tx pgx.Tx) error {
	rules := []alertRule{defaultBlockedVolumeRule(), defaultCertificateExpiryRule(), defaultCertificateRenewalRule()}
	for _, rule := range rules {
		if _, e := insertDefaultAlertRule(ctx, tx, rule, "system"); e != nil {
			return e
		}
	}
	return nil
}

// offerDefaultAlertRuleOnUpgrade records the dashboard offer for an existing
// installation without creating or changing any alert rule.
func offerDefaultAlertRuleOnUpgrade(ctx context.Context, tx pgx.Tx) error {
	_, e := tx.Exec(ctx, "INSERT INTO alert_rule_offers(id,decision) VALUES(true,$1) ON CONFLICT(id) DO NOTHING", alertRuleOfferOffered)
	return e
}

// offerCertificateAlertRulesOnUpgrade records the offer of the certificate
// alert rules for an existing installation without creating any rule.
func offerCertificateAlertRulesOnUpgrade(ctx context.Context, tx pgx.Tx) error {
	_, e := tx.Exec(ctx, "INSERT INTO certificate_rule_offers(id,decision) VALUES(true,$1) ON CONFLICT(id) DO NOTHING", alertRuleOfferOffered)
	return e
}

// recordAlertRuleOfferDecision stores the operator's or system's choice for
// the existing-installation offer. It is a no-op when no offer is pending.
func recordAlertRuleOfferDecision(ctx context.Context, tx pgx.Tx, decision, actor string) error {
	_, e := tx.Exec(ctx, "UPDATE alert_rule_offers SET decision=$1,decided_at=now(),decided_by=$2 WHERE id AND decision=$3", decision, actor, alertRuleOfferOffered)
	return e
}

// recordCertificateRuleOfferDecision stores the choice for the certificate
// rule offer. It is a no-op when no offer is pending.
func recordCertificateRuleOfferDecision(ctx context.Context, tx pgx.Tx, decision, actor string) error {
	_, e := tx.Exec(ctx, "UPDATE certificate_rule_offers SET decision=$1,decided_at=now(),decided_by=$2 WHERE id AND decision=$3", decision, actor, alertRuleOfferOffered)
	return e
}

func createDefaultAlertRuleRow(ctx context.Context, tx pgx.Tx, actor string) (int64, error) {
	return insertDefaultAlertRule(ctx, tx, defaultBlockedVolumeRule(), actor)
}

func insertDefaultAlertRule(ctx context.Context, tx pgx.Tx, rule alertRule, actor string) (int64, error) {
	if e := normalizeAlertRule(&rule); e != nil {
		return 0, e
	}
	raw, e := json.Marshal(rule)
	if e != nil {
		return 0, e
	}
	var count int
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM alert_rules").Scan(&count); e != nil {
		return 0, e
	}
	if count >= 64 {
		return 0, invalid("alert rule limit reached (64)")
	}
	var id int64
	if e = tx.QueryRow(ctx, "INSERT INTO alert_rules(spec,channel_ids) VALUES($1,$2) RETURNING id", raw, rule.ChannelIDs).Scan(&id); e != nil {
		return 0, e
	}
	if e = audit(ctx, tx, actor, "alert_rule.default_created", itoa(id)); e != nil {
		return 0, e
	}
	return id, nil
}

func alertSetupAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/alert-setup", a.wrap(true, a.getAlertSetup))
	m.HandleFunc("POST /api/alert-setup/default-rule", a.wrap(true, a.createDefaultAlertRule))
	m.HandleFunc("POST /api/alert-setup/default-rule/dismiss", a.wrap(true, a.dismissAlertRuleOffer))
	m.HandleFunc("POST /api/alert-setup/certificate-rules", a.wrap(true, a.createDefaultCertificateRules))
	m.HandleFunc("POST /api/alert-setup/certificate-rules/dismiss", a.wrap(true, a.dismissCertificateRuleOffer))
}

func (a *App) getAlertSetup(w http.ResponseWriter, r *http.Request, _ identity) error {
	open, e := alertRuleOfferOpen(r.Context(), a.db)
	if e != nil {
		return e
	}
	certOpen, e := certificateRuleOfferOpen(r.Context(), a.db)
	if e != nil {
		return e
	}
	respond(w, 200, alertSetupView{DefaultRuleOffer: open, DefaultRule: defaultBlockedVolumeRule(), CertificateRulesOffer: certOpen, CertificateRules: defaultCertificateAlertRules()})
	return nil
}

func (a *App) createDefaultAlertRule(w http.ResponseWriter, r *http.Request, who identity) error {
	ctx := r.Context()
	var id int64
	e := a.alertChange(ctx, func(tx pgx.Tx) error {
		open, e := alertRuleOfferOpen(ctx, tx)
		if e != nil {
			return e
		}
		if !open {
			return apiError{409, "alert rule offer is no longer available"}
		}
		if id, e = createDefaultAlertRuleRow(ctx, tx, who.Username); e != nil {
			return e
		}
		return recordAlertRuleOfferDecision(ctx, tx, alertRuleOfferCreated, who.Username)
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]int64{"id": id})
	return nil
}

func (a *App) dismissAlertRuleOffer(w http.ResponseWriter, r *http.Request, who identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	ctx := r.Context()
	e := a.alertChange(ctx, func(tx pgx.Tx) error {
		open, e := alertRuleOfferOpen(ctx, tx)
		if e != nil {
			return e
		}
		if !open {
			return apiError{409, "alert rule offer is no longer available"}
		}
		if e = recordAlertRuleOfferDecision(ctx, tx, alertRuleOfferDismissed, who.Username); e != nil {
			return e
		}
		return audit(ctx, tx, who.Username, "alert_rule.offer_dismissed", "alert_setup")
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"dismissed": true})
	return nil
}

func (a *App) createDefaultCertificateRules(w http.ResponseWriter, r *http.Request, who identity) error {
	ctx := r.Context()
	var ids []int64
	e := a.alertChange(ctx, func(tx pgx.Tx) error {
		open, e := certificateRuleOfferOpen(ctx, tx)
		if e != nil {
			return e
		}
		if !open {
			return apiError{409, "alert rule offer is no longer available"}
		}
		for _, rule := range defaultCertificateAlertRules() {
			id, e := insertDefaultAlertRule(ctx, tx, rule, who.Username)
			if e != nil {
				return e
			}
			ids = append(ids, id)
		}
		return recordCertificateRuleOfferDecision(ctx, tx, alertRuleOfferCreated, who.Username)
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"ids": ids})
	return nil
}

func (a *App) dismissCertificateRuleOffer(w http.ResponseWriter, r *http.Request, who identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	ctx := r.Context()
	e := a.alertChange(ctx, func(tx pgx.Tx) error {
		open, e := certificateRuleOfferOpen(ctx, tx)
		if e != nil {
			return e
		}
		if !open {
			return apiError{409, "alert rule offer is no longer available"}
		}
		if e = recordCertificateRuleOfferDecision(ctx, tx, alertRuleOfferDismissed, who.Username); e != nil {
			return e
		}
		return audit(ctx, tx, who.Username, "alert_rule.offer_dismissed", "alert_setup")
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"dismissed": true})
	return nil
}
