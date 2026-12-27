package app

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// The cautious default alert rule (#558): a new installation starts with one
// enabled blocked-volume rule covering every application, with no destination
// so it only fills the dashboard inbox. The threshold is measured against the
// bundled baseline engine: one ordinary background scanner pass (the six
// documented scanner probe paths) blocks two requests, while the unattended
// drill's four blocked requests reach the threshold.
const (
	defaultAlertRuleName      = "Unusual blocked requests"
	defaultAlertRuleThreshold = 4
	defaultAlertRuleWindow    = 5
	defaultAlertRuleCooldown  = 15
	alertRuleOfferOffered     = "offered"
	alertRuleOfferCreated     = "created"
	alertRuleOfferDismissed   = "dismissed"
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

type alertSetupView struct {
	DefaultRuleOffer bool      `json:"default_rule_offer"`
	DefaultRule      alertRule `json:"default_rule"`
}

type alertRowQueryer interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func alertRuleOfferOpen(ctx context.Context, q alertRowQueryer) (bool, error) {
	var open bool
	e := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM alert_rule_offers WHERE id AND decision='offered') AND NOT EXISTS(SELECT 1 FROM alert_rules)").Scan(&open)
	return open, e
}

// seedDefaultAlertRule inserts the default rule once on a new installation.
func seedDefaultAlertRule(ctx context.Context, tx pgx.Tx) error {
	_, e := createDefaultAlertRuleRow(ctx, tx, "system")
	return e
}

// offerDefaultAlertRuleOnUpgrade records the dashboard offer for an existing
// installation without creating or changing any alert rule.
func offerDefaultAlertRuleOnUpgrade(ctx context.Context, tx pgx.Tx) error {
	_, e := tx.Exec(ctx, "INSERT INTO alert_rule_offers(id,decision) VALUES(true,$1) ON CONFLICT(id) DO NOTHING", alertRuleOfferOffered)
	return e
}

// recordAlertRuleOfferDecision stores the operator's or system's choice for
// the existing-installation offer. It is a no-op when no offer is pending.
func recordAlertRuleOfferDecision(ctx context.Context, tx pgx.Tx, decision, actor string) error {
	_, e := tx.Exec(ctx, "UPDATE alert_rule_offers SET decision=$1,decided_at=now(),decided_by=$2 WHERE id AND decision=$3", decision, actor, alertRuleOfferOffered)
	return e
}

func createDefaultAlertRuleRow(ctx context.Context, tx pgx.Tx, actor string) (int64, error) {
	rule := defaultBlockedVolumeRule()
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
}

func (a *App) getAlertSetup(w http.ResponseWriter, r *http.Request, _ identity) error {
	open, e := alertRuleOfferOpen(r.Context(), a.db)
	if e != nil {
		return e
	}
	respond(w, 200, alertSetupView{DefaultRuleOffer: open, DefaultRule: defaultBlockedVolumeRule()})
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
