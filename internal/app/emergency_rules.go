package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const (
	minEmergencyRuleSeconds    = 60
	maxEmergencyRuleSeconds    = 86400
	maxEmergencyRuleReason     = 500
	maxActiveEmergencyRules    = 5
	emergencyRuleWarningMaxSec = 3600
)

// emergencyRuleInput is the POST /api/emergency-rules payload. It attaches an
// existing scoped native rule to one application as a temporary overlay over
// the assigned policy, outside the policy's 100-rule budget.
type emergencyRuleInput struct {
	SiteID     int64  `json:"site_id"`
	RuleID     int64  `json:"rule_id"`
	TTLSeconds int    `json:"ttl_seconds"`
	Reason     string `json:"reason"`
}

// emergencyRuleView is the management read shape. Status is derived from the
// row's cancellation, permanence and expiry timestamps; remaining_seconds is
// nonzero only for a timed active entry, and warning marks the window in which
// the alert inbox and dashboard warn that it is about to expire.
type emergencyRuleView struct {
	ID               int64      `json:"id"`
	SiteID           int64      `json:"site_id"`
	RuleID           int64      `json:"rule_id"`
	RuleName         string     `json:"rule_name"`
	RuleAction       string     `json:"rule_action"`
	Reason           string     `json:"reason"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	Permanent        bool       `json:"permanent"`
	CancelledAt      *time.Time `json:"cancelled_at,omitempty"`
	CancelledBy      string     `json:"cancelled_by,omitempty"`
	ExtendedAt       *time.Time `json:"extended_at,omitempty"`
	ExtendedBy       string     `json:"extended_by,omitempty"`
	MadePermanentAt  *time.Time `json:"made_permanent_at,omitempty"`
	MadePermanentBy  string     `json:"made_permanent_by,omitempty"`
	Status           string     `json:"status"`
	RemainingSeconds int64      `json:"remaining_seconds"`
	Warning          bool       `json:"warning"`
}

// compiledEmergencyRule is the request-path form loaded into the snapshot. A
// permanent entry has no expiry; a timed entry stops matching at ExpiresAt on
// the request path even before the next snapshot refresh.
type compiledEmergencyRule struct {
	ID, SiteID, RuleID int64
	Rule               compiledRule
	ExpiresAt          time.Time
	Permanent          bool
}

func (r compiledEmergencyRule) activeAt(now time.Time) bool {
	return r.Permanent || now.Before(r.ExpiresAt)
}

// emergencyRuleWarningLead returns how many seconds before expiry the warning
// fires: half the lifetime remains, capped at one hour before expiry.
func emergencyRuleWarningLead(ttl int) int {
	lead := ttl / 2
	if lead > emergencyRuleWarningMaxSec {
		lead = emergencyRuleWarningMaxSec
	}
	return lead
}

func normalizeEmergencyRuleInput(in emergencyRuleInput) (emergencyRuleInput, error) {
	if in.SiteID < 1 {
		return in, refused("site_id is required", refusalProblem{Code: codeMissingField, Field: "site_id", Received: in.SiteID, Hint: "set site_id to the application the rule protects"})
	}
	if in.RuleID < 1 {
		return in, refused("rule_id is required", refusalProblem{Code: codeMissingField, Field: "rule_id", Received: in.RuleID, Hint: "set rule_id to an existing rule for that application"})
	}
	if e := validateEmergencyRuleTTL(in.TTLSeconds); e != nil {
		return in, e
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > maxEmergencyRuleReason || containsNUL(in.Reason) || !utf8.ValidString(in.Reason) {
		return in, refused(fmt.Sprintf("provide a reason of 1–%d readable bytes", maxEmergencyRuleReason), refusalProblem{Code: codeInvalidValue, Field: "reason", Limit: maxLimit(maxEmergencyRuleReason, "bytes"), Hint: fmt.Sprintf("give a readable reason of 1–%d bytes", maxEmergencyRuleReason)})
	}
	return in, nil
}

func validateEmergencyRuleTTL(ttl int) error {
	if ttl < minEmergencyRuleSeconds || ttl > maxEmergencyRuleSeconds {
		return refused(fmt.Sprintf("ttl_seconds must be between %d and %d", minEmergencyRuleSeconds, maxEmergencyRuleSeconds), refusalProblem{Code: codeOutOfRange, Field: "ttl_seconds", Received: ttl, Limit: rangeLimit(minEmergencyRuleSeconds, maxEmergencyRuleSeconds), Hint: fmt.Sprintf("use ttl_seconds between %d and %d", minEmergencyRuleSeconds, maxEmergencyRuleSeconds)})
	}
	return nil
}

func emergencyRuleAuditResource(id, site, rule int64) string {
	return fmt.Sprintf("emergency_rule:%d site:%d rule:%d", id, site, rule)
}

// ruleAttachedToActiveEmergencyRule reports whether ruleID is attached to an
// emergency rule that is still in force. An active attachment records the
// application the rule protects, so the rule may not be moved, rolled back to
// another application, or deleted until the entry is cancelled or expires.
func ruleAttachedToActiveEmergencyRule(ctx context.Context, q rowQuerier, ruleID int64) (bool, error) {
	var attached bool
	e := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM emergency_rules WHERE rule_id=$1 AND cancelled_at IS NULL AND (permanent OR expires_at>now()))", ruleID).Scan(&attached)
	return attached, e
}

// ruleAttachedToForeignActiveEmergencyRule reports whether ruleID is
// attached to an emergency rule that is still in force and was created by
// another actor. The entry enforces the rule's current stored
// specification, so while such an entry exists that specification is part
// of the attaching actor's protection decision (see
// refuseRuleChangeUnderForeignEntry).
func ruleAttachedToForeignActiveEmergencyRule(ctx context.Context, q rowQuerier, ruleID int64, actor string) (bool, error) {
	var attached bool
	e := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM emergency_rules WHERE rule_id=$1 AND created_by<>$2 AND cancelled_at IS NULL AND (permanent OR expires_at>now()))", ruleID, actor).Scan(&attached)
	return attached, e
}

// agentActiveEmergencyRuleCount counts a key's active emergency rules under
// the shared active-blocking-entry cap.
func agentActiveEmergencyRuleCount(ctx context.Context, q rowQuerierAgent, actor string) (int, error) {
	var count int
	e := q.QueryRow(ctx, "SELECT count(*) FROM emergency_rules WHERE created_by=$1 AND cancelled_at IS NULL AND (permanent OR expires_at>now())", actor).Scan(&count)
	return count, e
}

// emergencyRuleAgentTTLPolicy bounds a tighten-only key's lifetime for a new
// emergency rule or an extension by the key's exclusion cap.
func (a *App) emergencyRuleAgentTTLPolicy(ctx context.Context, i identity, ttl int) error {
	if !i.TightenOnly || i.AgentCaps.MaxExclusionSeconds <= 0 || ttl <= i.AgentCaps.MaxExclusionSeconds {
		return nil
	}
	message := fmt.Sprintf("this key may place blocks of at most %d seconds", i.AgentCaps.MaxExclusionSeconds)
	a.auditTightenRefusal(ctx, i.Username, message)
	return refused(message, refusalProblem{Code: codeCapExceeded, Field: "ttl_seconds", Received: ttl, Limit: maxLimit(i.AgentCaps.MaxExclusionSeconds, "seconds"), Hint: fmt.Sprintf("use ttl_seconds at most %d", i.AgentCaps.MaxExclusionSeconds)})
}

// emergencyRuleAgentActiveCaps counts a tighten-only key's new emergency entry
// against its active-block cap together with the key's temporary blocks and
// standalone blocking rules.
func (a *App) emergencyRuleAgentActiveCaps(ctx context.Context, tx pgx.Tx, i identity) error {
	if !i.TightenOnly || i.AgentCaps.MaxActiveBlocks <= 0 {
		return nil
	}
	var ownRules, ownBlocks, ownEmergency int
	var e error
	if ownBlocks, e = a.agentActiveTemporaryBlockCount(ctx, tx, i.Username); e != nil {
		return e
	}
	if ownRules, e = agentActiveBlockCount(ctx, tx, i.Username); e != nil {
		return e
	}
	if ownEmergency, e = agentActiveEmergencyRuleCount(ctx, tx, i.Username); e != nil {
		return e
	}
	ownGroup, e := agentActiveGroupActionAddressCount(ctx, tx, i.Username)
	if e != nil {
		return e
	}
	if ownBlocks+ownRules+ownEmergency+ownGroup >= i.AgentCaps.MaxActiveBlocks {
		message := fmt.Sprintf("this key may keep at most %d active blocking rules", i.AgentCaps.MaxActiveBlocks)
		a.auditTightenRefusal(ctx, i.Username, message)
		return refused(message, refusalProblem{Code: codeCapExceeded, Limit: maxLimit(i.AgentCaps.MaxActiveBlocks, "active blocking rules"), Hint: "cancel one of this key's active blocking entries before adding another"})
	}
	return nil
}

func (a *App) agentActiveTemporaryBlockCount(ctx context.Context, q rowQuerierAgent, actor string) (int, error) {
	var count int
	e := q.QueryRow(ctx, "SELECT count(*) FROM temporary_blocks WHERE created_by=$1 AND cancelled_at IS NULL AND expires_at>now()", actor).Scan(&count)
	return count, e
}

// createEmergencyRule handles POST /api/emergency-rules.
func (a *App) createEmergencyRule(w http.ResponseWriter, r *http.Request, i identity) error {
	var in emergencyRuleInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	normalized, e := normalizeEmergencyRuleInput(in)
	if e != nil {
		return e
	}
	var id int64
	var expires time.Time
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var e error
		id, expires, e = a.createEmergencyRuleTx(ctx, tx, i, normalized)
		return e
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": id, "site_id": normalized.SiteID, "rule_id": normalized.RuleID, "expires_at": expires, "status": "active"})
	return nil
}

func (a *App) createEmergencyRuleTx(ctx context.Context, tx pgx.Tx, i identity, normalized emergencyRuleInput) (int64, time.Time, error) {
	var id int64
	var expires time.Time
	if e := a.validateEmergencyRuleAttachment(ctx, tx, i, normalized); e != nil {
		return id, expires, e
	}
	lead := emergencyRuleWarningLead(normalized.TTLSeconds)
	if e := tx.QueryRow(ctx, "INSERT INTO emergency_rules(site_id,rule_id,reason,created_by,expires_at,warning_at) VALUES($1,$2,$3,$4,now()+$5::integer*interval '1 second',now()+($5::integer-$6::integer)*interval '1 second') RETURNING id,expires_at", normalized.SiteID, normalized.RuleID, normalized.Reason, i.Username, normalized.TTLSeconds, lead).Scan(&id, &expires); e != nil {
		return id, expires, e
	}
	return id, expires, audit(ctx, tx, i.Username, "emergency_rule.created", emergencyRuleAuditResource(id, normalized.SiteID, normalized.RuleID))
}

// validateEmergencyRuleAttachment checks the target application, that the rule
// belongs to it, the key's caps and the per-application capacity.
func (a *App) validateEmergencyRuleAttachment(ctx context.Context, tx pgx.Tx, i identity, in emergencyRuleInput) error {
	if e := temporaryBlockRequireSite(ctx, tx, in.SiteID); e != nil {
		return e
	}
	record, e := readRule(ctx, tx, in.RuleID, false)
	if e != nil {
		return e
	}
	if record.Spec.Scope.SiteID != in.SiteID {
		return refused("rule belongs to another application", refusalProblem{Code: codeInvalidValue, Field: "rule_id", Received: in.RuleID, Hint: "choose a rule whose scope.site_id is this application"})
	}
	if e := a.emergencyRuleAgentTTLPolicy(ctx, i, in.TTLSeconds); e != nil {
		return e
	}
	if e := a.emergencyRuleAgentActiveCaps(ctx, tx, i); e != nil {
		return e
	}
	return a.checkEmergencyRuleCapacity(ctx, tx, in)
}

// checkEmergencyRuleCapacity rejects a duplicate active attachment of the same
// rule and enforces the fixed per-application emergency-rule limit. The limit
// is separate from the assigned policy's 100-rule budget, so the baseline's
// community mitigations never have to be dropped to make room.
func (a *App) checkEmergencyRuleCapacity(ctx context.Context, tx pgx.Tx, in emergencyRuleInput) error {
	var duplicate bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM emergency_rules WHERE site_id=$1 AND rule_id=$2 AND cancelled_at IS NULL AND (permanent OR expires_at>now()))", in.SiteID, in.RuleID).Scan(&duplicate); e != nil {
		return e
	}
	if duplicate {
		return refusedAt(409, "this rule is already an active emergency rule for this application", refusalProblem{Code: codeConflict, Field: "rule_id", Received: in.RuleID, Hint: "extend or cancel the existing emergency rule instead"})
	}
	var active int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM emergency_rules WHERE site_id=$1 AND cancelled_at IS NULL AND (permanent OR expires_at>now())", in.SiteID).Scan(&active); e != nil {
		return e
	}
	if active >= maxActiveEmergencyRules {
		return refusedAt(409, fmt.Sprintf("emergency rule limit reached for this application (%d active)", maxActiveEmergencyRules), refusalProblem{Code: codeTooMany, Field: "site_id", Received: in.SiteID, Limit: maxLimit(maxActiveEmergencyRules, "active emergency rules"), Hint: "cancel an active emergency rule on this application before adding another"})
	}
	return nil
}

// listEmergencyRules handles GET /api/emergency-rules with an optional
// site_id filter. Active entries sort ahead of ended history.
func (a *App) listEmergencyRules(w http.ResponseWriter, r *http.Request, _ identity) error {
	query := `SELECT e.id,e.site_id,e.rule_id,coalesce(r.spec->>'name',''),coalesce(r.spec->>'action',''),e.reason,e.created_by,e.created_at,e.expires_at,e.permanent,e.cancelled_at,e.cancelled_by,e.extended_at,e.extended_by,e.made_permanent_at,e.made_permanent_by,CASE WHEN e.cancelled_at IS NOT NULL THEN 'cancelled' WHEN e.permanent OR e.expires_at IS NULL THEN 'permanent' WHEN e.expires_at<=now() THEN 'expired' ELSE 'active' END,CASE WHEN e.cancelled_at IS NULL AND NOT e.permanent AND e.expires_at>now() THEN GREATEST(0,EXTRACT(EPOCH FROM (e.expires_at-now()))::bigint) ELSE 0 END,(e.cancelled_at IS NULL AND NOT e.permanent AND e.expires_at>now() AND e.warning_at IS NOT NULL AND e.warning_at<=now()) FROM emergency_rules e LEFT JOIN rules r ON r.id=e.rule_id`
	args := []any{}
	if raw := r.URL.Query().Get("site_id"); raw != "" {
		site, e := strconv.ParseInt(raw, 10, 64)
		if e != nil || site < 1 {
			return invalid("site_id must be a positive integer")
		}
		query += " WHERE e.site_id=$1"
		args = append(args, site)
	}
	query += " ORDER BY (e.cancelled_at IS NULL AND (e.permanent OR e.expires_at IS NULL OR e.expires_at>now())) DESC, e.created_at DESC, e.id DESC LIMIT 200"
	rows, e := a.db.Query(r.Context(), query, args...)
	if e != nil {
		return e
	}
	defer rows.Close()
	out := []emergencyRuleView{}
	for rows.Next() {
		var v emergencyRuleView
		if e = rows.Scan(&v.ID, &v.SiteID, &v.RuleID, &v.RuleName, &v.RuleAction, &v.Reason, &v.CreatedBy, &v.CreatedAt, &v.ExpiresAt, &v.Permanent, &v.CancelledAt, &v.CancelledBy, &v.ExtendedAt, &v.ExtendedBy, &v.MadePermanentAt, &v.MadePermanentBy, &v.Status, &v.RemainingSeconds, &v.Warning); e != nil {
			return e
		}
		out = append(out, v)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	respond(w, 200, out)
	return nil
}

// emergencyRuleActive reports whether a locked row is still enforced.
func emergencyRuleActive(cancelledAt *time.Time, permanent bool, expires *time.Time, now time.Time) bool {
	if cancelledAt != nil {
		return false
	}
	return permanent || (expires != nil && now.Before(*expires))
}

// extendEmergencyRule handles POST /api/emergency-rules/{id}/extend. Each
// extension grants at most another 24 hours from the current expiry; the entry
// never becomes permanent on its own.
func (a *App) extendEmergencyRule(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct {
		TTLSeconds int `json:"ttl_seconds"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	if e := validateEmergencyRuleTTL(body.TTLSeconds); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var expires time.Time
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var e error
		expires, e = a.extendEmergencyRuleTx(ctx, tx, i, id, body.TTLSeconds)
		return e
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": id, "expires_at": expires, "status": "active"})
	return nil
}

func (a *App) extendEmergencyRuleTx(ctx context.Context, tx pgx.Tx, i identity, id int64, ttl int) (time.Time, error) {
	var expires time.Time
	site, rule, createdBy, cancelledAt, permanent, current, e := a.lockEmergencyRule(ctx, tx, id)
	if e != nil {
		return expires, e
	}
	if i.TightenOnly {
		if e := a.agentOwnsRow(ctx, i, agentRowOwnership{ID: id, CreatedBy: createdBy, Message: "tighten-only keys may only extend their own emergency rules", Hint: "extend an emergency rule this key created"}); e != nil {
			return expires, e
		}
		if e := a.emergencyRuleAgentTTLPolicy(ctx, i, ttl); e != nil {
			return expires, e
		}
	}
	if permanent {
		return expires, refusedAt(409, "emergency rule is permanent", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "a permanent emergency rule has no expiry to extend"})
	}
	if !emergencyRuleActive(cancelledAt, permanent, current, time.Now()) {
		return expires, refusedAt(409, "emergency rule is not active", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "only an active timed emergency rule can be extended"})
	}
	lead := emergencyRuleWarningLead(ttl)
	if e := tx.QueryRow(ctx, "UPDATE emergency_rules SET expires_at=expires_at+$2::integer*interval '1 second',warning_at=expires_at+($2::integer-$3::integer)*interval '1 second',warned_at=NULL,extended_at=now(),extended_by=$4 WHERE id=$1 RETURNING expires_at", id, ttl, lead, i.Username).Scan(&expires); e != nil {
		return expires, e
	}
	return expires, audit(ctx, tx, i.Username, "emergency_rule.extended", emergencyRuleAuditResource(id, site, rule))
}

// lockEmergencyRule reads and locks one emergency rule row for a mutation.
func (a *App) lockEmergencyRule(ctx context.Context, tx pgx.Tx, id int64) (int64, int64, string, *time.Time, bool, *time.Time, error) {
	var site, rule int64
	var createdBy string
	var cancelledAt, expires *time.Time
	var permanent bool
	e := tx.QueryRow(ctx, "SELECT site_id,rule_id,created_by,cancelled_at,permanent,expires_at FROM emergency_rules WHERE id=$1 FOR UPDATE", id).Scan(&site, &rule, &createdBy, &cancelledAt, &permanent, &expires)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, 0, "", nil, false, nil, refusedAt(404, "emergency rule not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list emergency rules to find a current rule id"})
	}
	return site, rule, createdBy, cancelledAt, permanent, expires, e
}

// makePermanentEmergencyRule handles POST /api/emergency-rules/{id}/make-permanent.
// The entry stays on the per-application overlay layer without expiry, so it
// survives an assigned policy already holding its full 100-rule budget and
// never removes a community mitigation. It never happens automatically.
func (a *App) makePermanentEmergencyRule(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var site, rule int64
	e = a.change(ctx, func(tx pgx.Tx) error {
		var cancelledAt, expires *time.Time
		var permanent bool
		var e error
		site, rule, _, cancelledAt, permanent, expires, e = a.lockEmergencyRule(ctx, tx, id)
		if e != nil {
			return e
		}
		if i.TightenOnly {
			return a.agentRefuseTightenOnly(ctx, i, "tighten-only keys cannot make an emergency rule permanent", refusalProblem{Code: codeTightenOnly, Field: "id", Received: id, Hint: "keep the emergency rule on a bounded lifetime"})
		}
		if permanent {
			return refusedAt(409, "emergency rule is already permanent", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "the emergency rule is already permanent"})
		}
		if !emergencyRuleActive(cancelledAt, permanent, expires, time.Now()) {
			return refusedAt(409, "emergency rule is not active", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "only an active emergency rule can be made permanent"})
		}
		if _, e = tx.Exec(ctx, "UPDATE emergency_rules SET expires_at=NULL,permanent=true,warning_at=NULL,warned_at=NULL,made_permanent_at=now(),made_permanent_by=$2 WHERE id=$1", id, i.Username); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "emergency_rule.made_permanent", emergencyRuleAuditResource(id, site, rule))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": id, "site_id": site, "rule_id": rule, "status": "permanent"})
	return nil
}

// cancelEmergencyRule handles POST /api/emergency-rules/{id}/cancel.
func (a *App) cancelEmergencyRule(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var site, rule int64
	e = a.change(ctx, func(tx pgx.Tx) error {
		var createdBy string
		var cancelledAt, expires *time.Time
		var permanent bool
		var e error
		site, rule, createdBy, cancelledAt, permanent, expires, e = a.lockEmergencyRule(ctx, tx, id)
		if e != nil {
			return e
		}
		if e := a.agentOwnsRow(ctx, i, agentRowOwnership{ID: id, CreatedBy: createdBy, Message: "tighten-only keys may only cancel their own emergency rules", Hint: "cancel an emergency rule this key created"}); e != nil {
			return e
		}
		if !emergencyRuleActive(cancelledAt, permanent, expires, time.Now()) {
			return refusedAt(409, "emergency rule is not active", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "only an active emergency rule can be cancelled"})
		}
		if _, e = tx.Exec(ctx, "UPDATE emergency_rules SET cancelled_at=now(),cancelled_by=$2 WHERE id=$1", id, i.Username); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "emergency_rule.cancelled", emergencyRuleAuditResource(id, site, rule))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": id, "site_id": site, "rule_id": rule, "status": "cancelled"})
	return nil
}

type expiredEmergencyRule struct {
	id, site, rule int64
}

// expireEmergencyRules records one audit event for each newly expired timed
// entry and bumps config_version so snapshots drop it. The UPDATE predicate
// makes the sweep idempotent across replicas.
func (a *App) expireEmergencyRules(ctx context.Context) (int, error) {
	var due bool
	if e := a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM emergency_rules WHERE cancelled_at IS NULL AND expired_audited_at IS NULL AND NOT permanent AND expires_at IS NOT NULL AND expires_at<=now())").Scan(&due); e != nil || !due {
		return 0, e
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return 0, e
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.WarnContext(ctx, "emergency rule expiry rollback failed", "error", err)
		}
	}()
	count, e := a.recordExpiredEmergencyRules(ctx, tx)
	if e != nil || count == 0 {
		return 0, e
	}
	if e = tx.Commit(ctx); e != nil {
		return 0, e
	}
	return count, nil
}

func (a *App) recordExpiredEmergencyRules(ctx context.Context, tx pgx.Tx) (int, error) {
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return 0, e
	}
	expired, e := a.collectExpiredEmergencyRules(ctx, tx)
	if e != nil || len(expired) == 0 {
		return 0, e
	}
	for _, item := range expired {
		if e = audit(ctx, tx, "system", "emergency_rule.expired", emergencyRuleAuditResource(item.id, item.site, item.rule)); e != nil {
			return 0, e
		}
	}
	if _, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return 0, e
	}
	return len(expired), nil
}

func (a *App) collectExpiredEmergencyRules(ctx context.Context, tx pgx.Tx) ([]expiredEmergencyRule, error) {
	rows, e := tx.Query(ctx, "UPDATE emergency_rules SET expired_audited_at=now() WHERE cancelled_at IS NULL AND expired_audited_at IS NULL AND NOT permanent AND expires_at IS NOT NULL AND expires_at<=now() RETURNING id,site_id,rule_id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	expired := []expiredEmergencyRule{}
	for rows.Next() {
		var item expiredEmergencyRule
		if e = rows.Scan(&item.id, &item.site, &item.rule); e != nil {
			return nil, e
		}
		expired = append(expired, item)
	}
	return expired, rows.Err()
}

type dueEmergencyWarning struct {
	id, site, rule int64
	expires        time.Time
	ruleName       string
	siteName       string
}

// warnExpiringEmergencyRules records one inbox warning per timed emergency
// rule once its warning window opens and removes it from the due set through
// warned_at, so replicas cannot duplicate a warning.
func (a *App) warnExpiringEmergencyRules(ctx context.Context) (int, error) {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return 0, e
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.WarnContext(ctx, "emergency rule warning rollback failed", "error", err)
		}
	}()
	items, e := a.collectDueEmergencyWarnings(ctx, tx)
	if e != nil || len(items) == 0 {
		return 0, e
	}
	now := time.Now().UTC()
	for _, item := range items {
		if e = a.recordEmergencyWarning(ctx, tx, item, now); e != nil {
			return 0, e
		}
	}
	if e = tx.Commit(ctx); e != nil {
		return 0, e
	}
	return len(items), nil
}

func (a *App) collectDueEmergencyWarnings(ctx context.Context, tx pgx.Tx) ([]dueEmergencyWarning, error) {
	rows, e := tx.Query(ctx, `SELECT e.id,e.site_id,e.rule_id,e.expires_at,coalesce(r.spec->>'name',''),coalesce(s.name,'')
		FROM emergency_rules e JOIN rules r ON r.id=e.rule_id JOIN sites s ON s.id=e.site_id
		WHERE e.cancelled_at IS NULL AND NOT e.permanent AND e.warned_at IS NULL
		  AND e.expires_at IS NOT NULL AND e.warning_at IS NOT NULL AND e.warning_at<=now() AND e.expires_at>now()
		ORDER BY e.id FOR UPDATE OF e SKIP LOCKED`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	items := []dueEmergencyWarning{}
	for rows.Next() {
		var item dueEmergencyWarning
		if e = rows.Scan(&item.id, &item.site, &item.rule, &item.expires, &item.ruleName, &item.siteName); e != nil {
			return nil, e
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *App) recordEmergencyWarning(ctx context.Context, tx pgx.Tx, item dueEmergencyWarning, now time.Time) error {
	if _, e := tx.Exec(ctx, "UPDATE emergency_rules SET warned_at=now() WHERE id=$1 AND warned_at IS NULL", item.id); e != nil {
		return e
	}
	event := alertEvent{
		At:          now,
		Kind:        "emergency_rule_expiring",
		Severity:    "warning",
		SiteID:      item.site,
		Title:       fmt.Sprintf("Emergency rule expiring: %s on %s", item.ruleName, item.siteName),
		Details:     fmt.Sprintf("Emergency rule %d (%s) for application %q expires at %s. Extend it for up to 24 hours, make it permanent, or let it end; nothing renews by itself.", item.rule, item.ruleName, item.siteName, item.expires.UTC().Format(time.RFC3339)),
		Count:       1,
		WindowStart: now,
		WindowEnd:   item.expires.UTC(),
	}
	data, e := json.Marshal(event)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "INSERT INTO alerts(data) VALUES($1)", data)
	return e
}

// sweepOverlays runs the periodic overlay maintenance: expiry audits and the
// pre-expiry warning pass for emergency rules.
func (a *App) sweepOverlays(ctx context.Context) error {
	if _, e := a.expireTemporaryBlocks(ctx); e != nil {
		return e
	}
	if _, e := a.expireEmergencyRules(ctx); e != nil {
		return e
	}
	if _, e := a.warnExpiringEmergencyRules(ctx); e != nil {
		return e
	}
	return nil
}

// loadEmergencyRules compiles every active overlay entry into the snapshot.
// The rule's current stored spec is compiled, so editing the native rule takes
// effect for its attached entries on the next refresh.
func loadEmergencyRules(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	s.emergencyRules = map[int64][]compiledEmergencyRule{}
	rows, e := tx.Query(ctx, `SELECT e.id,e.site_id,e.rule_id,e.permanent,e.expires_at,r.spec
		FROM emergency_rules e JOIN rules r ON r.id=e.rule_id
		WHERE e.cancelled_at IS NULL AND (e.permanent OR e.expires_at>now()) ORDER BY e.id`)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var id, site, rule int64
		var permanent bool
		var expires *time.Time
		var raw []byte
		if e = rows.Scan(&id, &site, &rule, &permanent, &expires, &raw); e != nil {
			return e
		}
		var spec RuleSpec
		if e = json.Unmarshal(raw, &spec); e != nil {
			return e
		}
		compiled, e := compileRule(spec)
		if e != nil || spec.Scope.SiteID != site {
			return errors.New("invalid stored emergency rule")
		}
		compiled.ID = rule
		entry := compiledEmergencyRule{ID: id, SiteID: site, RuleID: rule, Rule: compiled, Permanent: permanent || expires == nil}
		if !entry.Permanent {
			entry.ExpiresAt = *expires
		}
		if len(s.emergencyRules[site]) >= maxActiveEmergencyRules {
			return errors.New("stored emergency rule capacity exceeded")
		}
		s.emergencyRules[site] = append(s.emergencyRules[site], entry)
	}
	return rows.Err()
}

// evaluateEmergencyRules evaluates a site's active overlay entries. A timed
// entry whose expiry has passed stops matching immediately, before any refresh.
func evaluateEmergencyRules(entries []compiledEmergencyRule, get func(string, string) Fact, now time.Time) ([]RuleResult, bool) {
	results := []RuleResult{}
	blocked := false
	for _, entry := range entries {
		if !entry.activeAt(now) {
			continue
		}
		outcome := entry.Rule.evaluate(get)
		if outcome == "not_matched" {
			continue
		}
		results = append(results, RuleResult{RuleID: entry.RuleID, Action: entry.Rule.Action, Result: outcome, Group: "emergency"})
		blocked = blocked || (outcome == "matched" && entry.Rule.Action == "block")
	}
	return results, blocked
}

// applyEmergencyRules evaluates the application's emergency-rule overlay for a
// request decision explanation or simulation payload. It runs in the same
// stage as the policy's custom rules and records the emergency_rule layer, so
// a matched blocking entry answers 403 whatever policy is selected.
func (b *decisionBuilder) applyEmergencyRules() {
	if len(b.emergencyRules) == 0 {
		return
	}
	results, blocked := evaluateEmergencyRules(b.emergencyRules, b.ev.facts, time.Now())
	counts := b.recordEmergencyRuleResults(results)
	if blocked {
		b.addLayer(explainLayer{Layer: "emergency_rule", Outcome: "block", Mode: b.ruleMode(), Reason: "matched_blocking_rule"})
		b.addBlock("emergency_rule", "matched_blocking_rule", http.StatusForbidden)
		b.emergencyBlocked = true
		return
	}
	b.finishEmergencyRules(counts)
}

func (b *decisionBuilder) recordEmergencyRuleResults(results []RuleResult) customRuleCounts {
	byID := make(map[int64]compiledRule, len(b.emergencyRules))
	for _, entry := range b.emergencyRules {
		byID[entry.RuleID] = entry.Rule
	}
	counts := customRuleCounts{}
	for _, result := range results {
		rule := byID[result.RuleID]
		entry := explainRule{Layer: "emergency_rule", ID: result.RuleID, Name: rule.Spec.Name, Group: result.Group, Action: result.Action, Result: result.Result}
		if result.Result == "matched" {
			entry.Matched = matchedRuleParts(rule, b.ev.facts)
			counts.matched++
		}
		if result.Result == "unknown" {
			counts.anyUnknown = true
			counts.unknownBlock = counts.unknownBlock || result.Action == "block" || deceptionAction(result.Action)
		}
		b.addRule(entry)
	}
	return counts
}

func (b *decisionBuilder) finishEmergencyRules(counts customRuleCounts) {
	if counts.unknownBlock || counts.anyUnknown {
		b.addLayer(explainLayer{Layer: "emergency_rule", Outcome: "unknown", Mode: b.ruleMode(), Reason: "rule_facts_unknown"})
		if counts.unknownBlock {
			b.addUnknown("emergency_rule_facts", "retained request facts are incomplete, so a blocking emergency rule cannot be decided")
		}
		return
	}
	if counts.matched > 0 {
		b.addLayer(explainLayer{Layer: "emergency_rule", Outcome: "observe", Mode: b.ruleMode(), Reason: "rule_matched_not_blocking"})
		return
	}
	b.addLayer(explainLayer{Layer: "emergency_rule", Outcome: "allow", Mode: b.ruleMode(), Reason: "no_rule_matched"})
}

// emergencyRuleSimulation returns whether any active overlay entry blocks the
// simulated metadata, the matched rule ids, and whether a condition could not
// be decided from the retained facts.
func emergencyRuleSimulation(entries []compiledEmergencyRule, get func(string, string) Fact, now time.Time) ([]int64, bool, bool) {
	ids := []int64{}
	unknown := false
	for _, entry := range entries {
		if !entry.activeAt(now) {
			continue
		}
		match := entry.Rule.evaluate(get)
		if match == "unknown" {
			unknown = true
		}
		if match != "matched" {
			continue
		}
		ids = append(ids, entry.RuleID)
		if entry.Rule.Action == "block" || deceptionAction(entry.Rule.Action) {
			return ids, true, unknown
		}
	}
	return ids, false, unknown
}

func emergencyRuleAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/emergency-rules", a.wrap(true, a.listEmergencyRules))
	m.HandleFunc("POST /api/emergency-rules", a.wrap(true, a.createEmergencyRule))
	m.HandleFunc("POST /api/emergency-rules/{id}/extend", a.wrap(true, a.extendEmergencyRule))
	m.HandleFunc("POST /api/emergency-rules/{id}/make-permanent", a.wrap(true, a.makePermanentEmergencyRule))
	m.HandleFunc("POST /api/emergency-rules/{id}/cancel", a.wrap(true, a.cancelEmergencyRule))
}

func init() { registerRoutes(emergencyRuleAPI) }

// cachedEmergencyRuleJSON returns the sealed snapshot cache form of one entry.
func cachedEmergencyRuleJSON(entry compiledEmergencyRule) cachedEmergencyRule {
	return cachedEmergencyRule{ID: entry.ID, SiteID: entry.SiteID, RuleID: entry.RuleID, Spec: entry.Rule.Spec, ExpiresAt: entry.ExpiresAt, Permanent: entry.Permanent}
}

// restoreEmergencyRule converts one cached overlay row back to the compiled
// form.
func restoreEmergencyRule(c cachedEmergencyRule) (compiledEmergencyRule, error) {
	if c.ID < 1 || c.SiteID < 1 || c.RuleID < 1 || c.Spec.Scope.SiteID != c.SiteID {
		return compiledEmergencyRule{}, errors.New("invalid cached emergency rule")
	}
	compiled, e := compileRule(c.Spec)
	if e != nil {
		return compiledEmergencyRule{}, e
	}
	compiled.ID = c.RuleID
	entry := compiledEmergencyRule{ID: c.ID, SiteID: c.SiteID, RuleID: c.RuleID, Rule: compiled, ExpiresAt: c.ExpiresAt, Permanent: c.Permanent}
	if !entry.Permanent && c.ExpiresAt.IsZero() {
		return compiledEmergencyRule{}, errors.New("cached emergency rule has no expiry")
	}
	return entry, nil
}

func init() { registerSnapshotSection(90, "emergency rules", appSnapshotSection(loadEmergencyRules)) }
