package app

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed rule-schema.json
var ruleSchema []byte

type ruleRecord struct {
	ID        int64      `json:"id"`
	Spec      RuleSpec   `json:"spec"`
	Enabled   bool       `json:"enabled"`
	ExpiresAt *time.Time `json:"expires_at"`
	Revision  int64      `json:"revision"`
}

// ruleActivationInput is one rule activation request: the action to store
// and the lifetime it is activated for.
type ruleActivationInput struct {
	Action     string `json:"action"`
	TTLSeconds int    `json:"ttl_seconds"`
}
type rowQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readRule(ctx context.Context, q rowQuerier, id int64, lock bool) (ruleRecord, error) {
	var record ruleRecord
	var data []byte
	query := "SELECT id,spec,enabled,expires_at,revision FROM rules WHERE id=$1"
	if lock {
		query += " FOR UPDATE"
	}
	e := q.QueryRow(ctx, query, id).Scan(&record.ID, &data, &record.Enabled, &record.ExpiresAt, &record.Revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return record, refusedAt(404, "rule not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list rules to find a current rule id"})
	}
	if e != nil {
		return record, e
	}
	e = json.Unmarshal(data, &record.Spec)
	return record, e
}
func ruleHistory(ctx context.Context, tx pgx.Tx, id int64, actor string) error {
	_, e := tx.Exec(ctx, "INSERT INTO rule_revisions(rule_id,spec,enabled,expires_at,actor) SELECT id,spec,enabled,expires_at,$2 FROM rules WHERE id=$1", id, actor)
	return e
}
func checkRuleSite(ctx context.Context, tx pgx.Tx, site, id int64) error {
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", site).Scan(&exists); e != nil {
		return e
	}
	if !exists {
		return refused("scope.site_id does not identify an existing site", refusalProblem{Code: codeNotFound, Field: "scope.site_id", Received: site, Hint: "set scope.site_id to an existing application id from GET /api/sites"})
	}
	var count, total int
	if e := tx.QueryRow(ctx, "SELECT count(*) FILTER(WHERE site_id=$1 AND id<>$2),count(*) FILTER(WHERE id<>$2) FROM rules", site, id).Scan(&count, &total); e != nil {
		return e
	}
	if count >= maxRulesPerSite || total >= maxRulesTotal {
		return refusedAt(409, "rule capacity reached (100 per site, 1000 total)", refusalProblem{Code: codeTooMany, Field: "scope.site_id", Received: site, Limit: maxLimit(maxRulesPerSite, "rules per application"), Hint: "delete a rule or use another application; at most 100 rules per application and 1000 in total"})
	}
	return nil
}
func (a *App) saveRule(w http.ResponseWriter, r *http.Request, i identity) error {
	var spec RuleSpec
	if e := decode(w, r, &spec); e != nil {
		return e
	}
	if _, e := compileRule(spec); e != nil {
		return e
	}
	var id int64
	var e error
	if r.Method == "PUT" {
		id, e = resourceID(r)
		if e != nil {
			return e
		}
	}
	data, e := json.Marshal(spec)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		if e := checkRuleSite(ctx, tx, spec.Scope.SiteID, id); e != nil {
			return e
		}
		if e := validateRuleEvidence(ctx, tx, spec); e != nil {
			return e
		}
		action := "rule.created"
		if id == 0 {
			if e := tx.QueryRow(ctx, "INSERT INTO rules(site_id,spec,created_by,updated_by) VALUES($1,$2,$3,$3) RETURNING id", spec.Scope.SiteID, data, i.Username).Scan(&id); e != nil {
				return e
			}
		} else {
			prior, e := readRule(ctx, tx, id, true)
			if e != nil {
				return e
			}
			if e := a.agentOwnRule(ctx, tx, i, id); e != nil {
				return e
			}
			if prior.Spec.Scope.SiteID != spec.Scope.SiteID {
				attached, e := ruleAttachedToActiveEmergencyRule(ctx, tx, id)
				if e != nil {
					return e
				}
				if attached {
					return refusedAt(409, "rule is attached to an active emergency rule; cancel the emergency rule before moving the rule to another application", refusalProblem{Code: codeConflict, Field: "scope.site_id", Received: spec.Scope.SiteID, Hint: "cancel the emergency rule or keep the rule on its current application"})
				}
			}
			if e := a.refuseRuleChangeUnderForeignEntry(ctx, tx, i, id); e != nil {
				return e
			}
			if e := a.tightenRuleEdit(ctx, i, prior.Spec, spec); e != nil {
				return e
			}
			if e := recordRuleEditTx(ctx, tx, id, spec, i.Username); e != nil {
				return e
			}
			action = "rule.updated"
		}
		return audit(ctx, tx, i.Username, action, strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]int64{"id": id})
	return nil
}
func (a *App) activateRule(w http.ResponseWriter, r *http.Request, i identity) error {
	var body ruleActivationInput
	if e := decode(w, r, &body); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	action := ""
	policyBound := false
	verdict := ruleEffectiveness{Scope: ruleScopeNone, Source: ruleSourceStandalone, Policies: []ruleEffectPolicy{}}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		record, e := readRule(ctx, tx, id, true)
		if e != nil {
			return e
		}
		if i.TightenOnly {
			// #224: tighten-only keys activate blocking rules for a
			// bounded lifetime only, and their active-block cap holds
			// inside the same transaction as the activation.
			if body.Action == "block" && (body.TTLSeconds < 60 || body.TTLSeconds > 3600) {
				a.auditTightenRefusal(ctx, i.Username, "tighten-only keys must activate blocking rules for 60–3600 seconds")
				return refused("tighten-only keys must activate blocking rules for 60–3600 seconds", refusalProblem{Code: codeTightenOnly, Field: "ttl_seconds", Received: body.TTLSeconds, Limit: rangeLimit(60, 3600), Hint: "activate the blocking rule with ttl_seconds between 60 and 3600"})
			}
			if e := a.tightenRuleActivation(ctx, tx, i, record, body); e != nil {
				return e
			}
			if e := a.refuseActivationSpecChangeUnderForeignEntry(ctx, tx, i, record, body); e != nil {
				return e
			}
			if e := a.agentCheckActivationCaps(ctx, tx, i, id, body.Action); e != nil {
				return e
			}
		}
		record.Spec.Action = body.Action
		record.Spec.TTLSeconds = body.TTLSeconds
		if _, e = compileRule(record.Spec); e != nil {
			return e
		}
		if e = ruleHistory(ctx, tx, id, i.Username); e != nil {
			return e
		}
		data, e := json.Marshal(record.Spec)
		if e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, "UPDATE rules SET spec=$2,enabled=true,expires_at=now()+$3::integer*interval '1 second',revision=revision+1,updated_at=now(),updated_by=$4 WHERE id=$1", id, data, body.TTLSeconds, i.Username); e != nil {
			return e
		}
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM policy_assignments WHERE site_id=$1)", record.Spec.Scope.SiteID).Scan(&policyBound); e != nil {
			return e
		}
		effects, e := loadRuleEffectiveness(ctx, tx, []int64{record.Spec.Scope.SiteID})
		if e != nil {
			return e
		}
		verdict = effects[record.Spec.Scope.SiteID].verdict(id, body.Action)
		action = body.Action
		return audit(ctx, tx, i.Username, "rule.activated."+body.Action, strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	result := map[string]any{
		"activated":          true,
		"action":             action,
		"in_effect":          verdict.Effective,
		"policy_bound":       policyBound,
		"effective":          verdict.Effective,
		"effective_scope":    verdict.Scope,
		"effective_source":   verdict.Source,
		"effective_reason":   verdict.Reason,
		"effective_policies": verdict.Policies,
	}
	if message := ruleEffectMessage(verdict); message != "" {
		result["message"] = message
	}
	respond(w, 200, result)
	return nil
}
func (a *App) disableRule(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		if _, e := readRule(ctx, tx, id, true); e != nil {
			return e
		}
		if e := a.agentOwnRule(ctx, tx, i, id); e != nil {
			return e
		}
		if e := ruleHistory(ctx, tx, id, i.Username); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, "UPDATE rules SET enabled=false,revision=revision+1,updated_at=now(),updated_by=$2 WHERE id=$1", id, i.Username); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "rule.disabled", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"disabled": true})
	return nil
}
func (a *App) rollbackRule(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		current, e := readRule(ctx, tx, id, true)
		if e != nil {
			return e
		}
		if e := a.agentOwnRule(ctx, tx, i, id); e != nil {
			return e
		}
		if e := a.refuseRuleChangeUnderForeignEntry(ctx, tx, i, id); e != nil {
			return e
		}
		var data []byte
		var enabled bool
		var expires *time.Time
		e = tx.QueryRow(ctx, "SELECT spec,enabled,expires_at FROM rule_revisions WHERE rule_id=$1 ORDER BY id DESC LIMIT 1", id).Scan(&data, &enabled, &expires)
		if errors.Is(e, pgx.ErrNoRows) {
			return refusedAt(409, "no previous rule revision exists", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "edit the rule to create a revision before rolling back"})
		}
		if e != nil {
			return e
		}
		var spec RuleSpec
		if e = json.Unmarshal(data, &spec); e != nil {
			return e
		}
		if _, e = compileRule(spec); e != nil {
			return refused("previous revision is not valid", refusalProblem{Code: codeInvalidValue, Field: "id", Received: id, Hint: "roll back to a valid revision or edit the rule directly"})
		}
		if i.TightenOnly && ruleActionWeakens(current.Spec.Action, spec.Action) {
			// #224/#1416: rolling a rule back to a weaker action is a
			// loosening change.
			a.auditTightenRefusal(ctx, i.Username, "tighten-only keys cannot roll a rule back to a weaker action")
			return refused("tighten-only keys cannot roll a rule back to a weaker action", refusalProblem{Code: codeTightenOnly, Field: "id", Received: id, Hint: "roll back to a revision that keeps the rule's action or a stronger one"})
		}
		if spec.Scope.SiteID != current.Spec.Scope.SiteID {
			attached, e := ruleAttachedToActiveEmergencyRule(ctx, tx, id)
			if e != nil {
				return e
			}
			if attached {
				return refusedAt(409, "rule is attached to an active emergency rule; cancel the emergency rule before moving the rule to another application", refusalProblem{Code: codeConflict, Field: "scope.site_id", Received: spec.Scope.SiteID, Hint: "cancel the emergency rule or keep the rule on its current application"})
			}
		}
		if e = checkRuleSite(ctx, tx, spec.Scope.SiteID, id); e != nil {
			return e
		}
		enabled = enabled && expires != nil && time.Now().Before(*expires)
		if e = ruleHistory(ctx, tx, id, i.Username); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, "UPDATE rules SET site_id=$2,spec=$3,enabled=$4,expires_at=$5,revision=revision+1,updated_at=now(),updated_by=$6 WHERE id=$1", id, spec.Scope.SiteID, data, enabled, expires, i.Username); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "rule.rolled_back", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"rolled_back": true})
	return nil
}
func (a *App) deleteRule(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		if _, e := readRule(ctx, tx, id, true); e != nil {
			return e
		}
		if e := a.agentOwnRule(ctx, tx, i, id); e != nil {
			return e
		}
		attached, e := ruleAttachedToActiveEmergencyRule(ctx, tx, id)
		if e != nil {
			return e
		}
		if attached {
			return refusedAt(409, "rule is attached to an active emergency rule; cancel the emergency rule before deleting the rule", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "cancel the emergency rule before deleting this rule"})
		}
		tag, e := tx.Exec(ctx, "DELETE FROM rules WHERE id=$1", id)
		if e != nil {
			return e
		}
		if tag.RowsAffected() == 0 {
			return refusedAt(404, "rule not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list rules to find a current rule id"})
		}
		return audit(ctx, tx, i.Username, "rule.deleted", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"deleted": true})
	return nil
}
func (a *App) listRuleHistory(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	limit, e := historyLimit(r)
	if e != nil {
		return e
	}
	if r.URL.Query().Get("summary") != "true" {
		var data []byte
		e = a.db.QueryRow(r.Context(), "SELECT coalesce(jsonb_agg(x),'[]'::jsonb) FROM (SELECT id,spec,enabled,expires_at,at,actor FROM rule_revisions WHERE rule_id=$1 ORDER BY id DESC LIMIT $2) x", id, limit).Scan(&data)
		if e != nil {
			return e
		}
		respond(w, 200, json.RawMessage(data))
		return nil
	}
	type ruleRevision struct {
		ID        int64
		Spec      []byte
		Enabled   bool
		ExpiresAt *time.Time
		At        time.Time
		Actor     string
	}
	rows, e := a.db.Query(r.Context(), "SELECT id,spec,enabled,expires_at,at,actor FROM rule_revisions WHERE rule_id=$1 ORDER BY id DESC LIMIT $2", id, limit+1)
	if e != nil {
		return e
	}
	defer rows.Close()
	var recorded []ruleRevision
	for rows.Next() {
		var row ruleRevision
		if e := rows.Scan(&row.ID, &row.Spec, &row.Enabled, &row.ExpiresAt, &row.At, &row.Actor); e != nil {
			return e
		}
		recorded = append(recorded, row)
	}
	if e := rows.Err(); e != nil {
		return e
	}
	summary := make([]map[string]any, 0, len(recorded))
	for n, row := range recorded {
		if n == limit {
			break
		}
		var changed []string
		if n+1 < len(recorded) {
			previous := recorded[n+1]
			changed = []string{}
			if previous.Enabled != row.Enabled {
				changed = append(changed, "enabled")
			}
			switch {
			case previous.ExpiresAt == nil && row.ExpiresAt == nil:
			case previous.ExpiresAt == nil || row.ExpiresAt == nil:
				changed = append(changed, "expires_at")
			case !previous.ExpiresAt.Equal(*row.ExpiresAt):
				changed = append(changed, "expires_at")
			}
			if !bytes.Equal(bytes.TrimSpace(previous.Spec), bytes.TrimSpace(row.Spec)) {
				changed = append(changed, "spec")
			}
		}
		summary = append(summary, map[string]any{"id": row.ID, "enabled": row.Enabled, "expires_at": row.ExpiresAt, "at": row.At, "actor": row.Actor, "changed": changed})
	}
	respond(w, 200, summary)
	return nil
}
func (a *App) listTrafficSettings(w http.ResponseWriter, r *http.Request, _ identity) error {
	return a.list(w, r, "SELECT site_id,settings FROM traffic_settings ORDER BY site_id")
}
func (a *App) saveTrafficSettings(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var settings TrafficSettings
	if e = decode(w, r, &settings); e != nil {
		return e
	}
	if e = validateTrafficSettings(settings); e != nil {
		return invalid(e.Error())
	}
	data, e := json.Marshal(settings)
	if e != nil {
		return e
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var exists bool
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", id).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			return apiError{404, "site not found"}
		}
		if _, e := tx.Exec(ctx, "INSERT INTO traffic_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", id, data); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "traffic.settings.saved", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, settings)
	return nil
}
func (a *App) listTrafficEvents(w http.ResponseWriter, r *http.Request, _ identity) error {
	var site int64
	if raw := r.URL.Query().Get("site_id"); raw != "" {
		var e error
		site, e = strconv.ParseInt(raw, 10, 64)
		if e != nil || site < 1 {
			return invalid("invalid site_id")
		}
	}
	var data []byte
	e := a.db.QueryRow(r.Context(), "SELECT coalesce(jsonb_agg(x),'[]'::jsonb) FROM (SELECT id,at,site_id,least(expires_at,at+"+evidenceRetentionWindowSQL+") AS expires_at,data FROM traffic_evidence WHERE expires_at>now() AND at>now()-"+evidenceRetentionWindowSQL+" AND ($1::bigint=0 OR site_id=$1) ORDER BY at DESC LIMIT 100) x", site).Scan(&data)
	if e != nil {
		return e
	}
	respond(w, 200, json.RawMessage(data))
	return nil
}
func (a *App) replayRule(w http.ResponseWriter, r *http.Request, _ identity) error {
	var body struct {
		Rule     RuleSpec `json:"rule"`
		EventIDs []string `json:"event_ids"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	compiled, e := compileRule(body.Rule)
	if e != nil {
		return e
	}
	if len(body.EventIDs) < 1 || len(body.EventIDs) > 200 {
		return refused("select 1–200 event IDs", refusalProblem{Code: codeOutOfRange, Field: "event_ids", Received: len(body.EventIDs), Limit: rangeLimit(1, 200), Hint: "select between 1 and 200 event ids"})
	}
	seen := map[string]bool{}
	for n, id := range body.EventIDs {
		if len(id) < 1 || len(id) > 128 {
			return refused("invalid event ID", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("event_ids[%d]", n), Limit: rangeLimit(1, 128), Hint: "use event ids of 1–128 bytes"})
		}
		seen[id] = true
	}
	rows, e := a.db.Query(r.Context(), "SELECT id,data FROM traffic_evidence WHERE site_id=$1 AND id=ANY($2) AND expires_at>now() AND at>now()-"+evidenceRetentionWindowSQL+" ORDER BY at", body.Rule.Scope.SiteID, body.EventIDs)
	if e != nil {
		return e
	}
	defer rows.Close()
	type result struct {
		EventID string `json:"event_id"`
		Result  string `json:"result"`
	}
	results := []result{}
	counts := map[string]int{"matched": 0, "not_matched": 0, "unknown": 0}
	for rows.Next() {
		var id string
		var data []byte
		if e = rows.Scan(&id, &data); e != nil {
			return e
		}
		var evidence TrafficEvidence
		outcome := "unknown"
		if json.Unmarshal(data, &evidence) == nil && evidence.SchemaVersion == 1 {
			outcome = compiled.evaluate(func(field, key string) Fact { return evidenceFact(evidence, field, key) })
		}
		counts[outcome]++
		results = append(results, result{id, outcome})
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if len(results) != len(seen) {
		return refused("one or more events are expired, unavailable, or outside this site", refusalProblem{Code: codeNotFound, Field: "event_ids", Hint: "read GET /api/traffic-events for this application and use retained event ids"})
	}
	respond(w, 200, map[string]any{"counts": counts, "results": results, "live_requests_sent": 0})
	return nil
}

func (a *App) loadPolicies(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	next.rules = map[int64][]compiledRule{}
	pool := next.compilePool()
	next.capture = map[int64]*capturePolicy{}
	rows, e := tx.Query(ctx, "SELECT id,site_id,spec,expires_at FROM rules WHERE enabled AND expires_at>now() ORDER BY id LIMIT 1001")
	if e != nil {
		return e
	}
	total := 0
	for rows.Next() {
		var id, site int64
		var data []byte
		var expires time.Time
		if e = rows.Scan(&id, &site, &data, &expires); e != nil {
			rows.Close()
			return e
		}
		var spec RuleSpec
		if e = json.Unmarshal(data, &spec); e != nil {
			rows.Close()
			return e
		}
		if spec.Scope.SiteID != site {
			rows.Close()
			return errors.New("invalid stored rule")
		}
		body, e := pool.intern(spec, spec.Action)
		if e != nil {
			rows.Close()
			return errors.New("invalid stored rule")
		}
		compiled := compiledRule{compiledRuleBody: body, ID: id, SiteID: site, Action: spec.Action, Expires: expires}
		next.rules[site] = append(next.rules[site], compiled)
		total++
		if total > maxRulesTotal || len(next.rules[site]) > maxRulesPerSite {
			rows.Close()
			return errors.New("stored rule capacity exceeded")
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	rows, e = tx.Query(ctx, "SELECT site_id,settings FROM traffic_settings")
	if e != nil {
		return e
	}
	old := a.active.Load()
	for rows.Next() {
		var site int64
		var data []byte
		if e = rows.Scan(&site, &data); e != nil {
			rows.Close()
			return e
		}
		var settings TrafficSettings
		if e = json.Unmarshal(data, &settings); e != nil {
			rows.Close()
			return e
		}
		if e = validateTrafficSettings(settings); e != nil {
			rows.Close()
			return e
		}
		budget := &captureBudget{}
		if old != nil && old.capture[site] != nil {
			budget = old.capture[site].budget
		}
		next.capture[site] = &capturePolicy{Settings: settings, budget: budget, redactors: evidenceRedactors(settings)}
	}
	e = rows.Err()
	rows.Close()
	return e
}
func ruleAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/rules", a.wrap(true, a.listRules))
	m.HandleFunc("POST /api/rules", a.wrap(true, a.saveRule))
	m.HandleFunc("PUT /api/rules/{id}", a.wrap(true, a.saveRule))
	m.HandleFunc("DELETE /api/rules/{id}", a.wrap(true, a.deleteRule))
	m.HandleFunc("POST /api/rules/{id}/activate", a.wrap(true, a.activateRule))
	m.HandleFunc("POST /api/rules/{id}/disable", a.wrap(true, a.disableRule))
	m.HandleFunc("POST /api/rules/{id}/rollback", a.wrap(true, a.rollbackRule))
	m.HandleFunc("GET /api/rules/{id}/history", a.wrap(true, a.listRuleHistory))
	m.HandleFunc("POST /api/rules/replay", a.wrap(true, a.replayRule))
	m.HandleFunc("GET /api/rules/schema", a.wrap(true, func(w http.ResponseWriter, _ *http.Request, _ identity) error {
		respond(w, 200, json.RawMessage(ruleSchema))
		return nil
	}))
	m.HandleFunc("GET /api/traffic-settings", a.wrap(true, a.listTrafficSettings))
	m.HandleFunc("PUT /api/traffic-settings/{id}", a.wrap(true, a.saveTrafficSettings))
	m.HandleFunc("GET /api/traffic-events", a.wrap(true, a.listTrafficEvents))
}

func init() { registerRoutes(ruleAPI) }

// validateRuleEvidence checks that the evidence ids a rule edit names are
// retained traffic evidence of the rule's application.
func validateRuleEvidence(ctx context.Context, tx pgx.Tx, spec RuleSpec) error {
	if len(spec.EvidenceIDs) == 0 {
		return nil
	}
	var n int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM traffic_evidence WHERE site_id=$1 AND id=ANY($2) AND expires_at>now() AND at>now()-"+evidenceRetentionWindowSQL, spec.Scope.SiteID, spec.EvidenceIDs).Scan(&n); e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, id := range spec.EvidenceIDs {
		seen[id] = true
	}
	if n != len(seen) {
		return refused("one or more evidence IDs are unavailable for this site", refusalProblem{Code: codeNotFound, Field: "evidence_ids", Hint: "use evidence ids returned by GET /api/traffic-events for this application"})
	}
	return nil
}

// tightenRuleEdit refuses a tighten-only key's rule edit that would weaken
// the rule's action or exceed the bounded block lifetime (#224, #1416).
func (a *App) tightenRuleEdit(ctx context.Context, i identity, prior, next RuleSpec) error {
	if !i.TightenOnly {
		return nil
	}
	if ruleActionWeakens(prior.Action, next.Action) {
		a.auditTightenRefusal(ctx, i.Username, "tighten-only keys cannot turn a rule into a weaker action")
		return refused("tighten-only keys cannot turn a rule into a weaker action", refusalProblem{Code: codeTightenOnly, Field: "action", Received: next.Action, Hint: "keep the rule's action or a stronger one, or save this rule as a key without tighten_only"})
	}
	if next.Action == "block" && next.TTLSeconds != 0 && (next.TTLSeconds < 60 || next.TTLSeconds > 3600) {
		a.auditTightenRefusal(ctx, i.Username, "tighten-only keys must keep blocking rules between 60 and 3600 seconds")
		return refused("tighten-only keys must keep blocking rules between 60 and 3600 seconds", refusalProblem{Code: codeTightenOnly, Field: "ttl_seconds", Received: next.TTLSeconds, Limit: rangeLimit(60, 3600), Hint: "keep blocking rules between 60 and 3600 seconds"})
	}
	return nil
}

// refuseRuleChangeUnderForeignEntry refuses a tighten-only key changing a
// rule another actor attached as an active or permanent emergency entry:
// the entry enforces the rule's stored specification, so the protection in
// force is not the key's to rewrite. A key that created the entry itself
// keeps its editing freedom, and so do keys without the boundary and
// administrators.
func (a *App) refuseRuleChangeUnderForeignEntry(ctx context.Context, tx pgx.Tx, i identity, ruleID int64) error {
	if !i.TightenOnly {
		return nil
	}
	attached, e := ruleAttachedToForeignActiveEmergencyRule(ctx, tx, ruleID, i.Username)
	if e != nil {
		return e
	}
	if attached {
		return a.agentRefuseTightenOnly(ctx, i, "tighten-only keys may not change a rule another actor attached as an emergency entry", refusalProblem{Code: codeTightenOnly, Field: "id", Received: ruleID, Hint: "create a rule of your own instead"})
	}
	return nil
}

// refuseActivationSpecChangeUnderForeignEntry refuses a tighten-only key's
// activation that would change the stored specification of a rule another
// actor attached as an active or permanent emergency entry: the entry
// enforces that specification. An activation that leaves the stored
// specification unchanged only tends the rule's own activation and stays
// allowed.
func (a *App) refuseActivationSpecChangeUnderForeignEntry(ctx context.Context, tx pgx.Tx, i identity, record ruleRecord, body ruleActivationInput) error {
	if !i.TightenOnly {
		return nil
	}
	next := record.Spec
	next.Action = body.Action
	next.TTLSeconds = body.TTLSeconds
	priorJSON, e := json.Marshal(record.Spec)
	if e != nil {
		return e
	}
	nextJSON, e := json.Marshal(next)
	if e != nil {
		return e
	}
	if bytes.Equal(priorJSON, nextJSON) {
		return nil
	}
	return a.refuseRuleChangeUnderForeignEntry(ctx, tx, i, record.ID)
}

// tightenRuleActivation refuses a tighten-only key's activation that would
// weaken a rule protecting traffic now (#224): a weaker action than the
// stored one always — the rule protects through its own live activation or
// through an active emergency entry, whoever created the rule or the entry —
// and, for a rule another actor owns, an earlier end than the rule's current
// activation ends. An emergency entry carries its own end, so the earlier-end
// refusal concerns only the rule's own activation, and activating a rule
// that protects nothing now only adds protection and stays allowed, whoever
// created it.
func (a *App) tightenRuleActivation(ctx context.Context, tx pgx.Tx, i identity, record ruleRecord, body ruleActivationInput) error {
	if !i.TightenOnly {
		return nil
	}
	if e := a.refuseActivationWeakening(ctx, tx, i, record, body); e != nil {
		return e
	}
	if !ruleActivationLive(record, time.Now()) {
		return nil // the rule's own activation ends nothing now; an entry's end is its own
	}
	return a.refuseEarlierForeignEnd(ctx, tx, i, record, body)
}

// ruleActivationLive reports whether the rule's own activation is in force.
func ruleActivationLive(record ruleRecord, now time.Time) bool {
	return record.Enabled && record.ExpiresAt != nil && now.Before(*record.ExpiresAt)
}

// refuseActivationWeakening refuses the weaker-action activation shape
// whenever the rule protects traffic now: through its own live activation or
// through an active emergency entry, whoever created the rule or the entry.
func (a *App) refuseActivationWeakening(ctx context.Context, tx pgx.Tx, i identity, record ruleRecord, body ruleActivationInput) error {
	attached, e := ruleAttachedToActiveEmergencyRule(ctx, tx, record.ID)
	if e != nil {
		return e
	}
	if (ruleActivationLive(record, time.Now()) || attached) && ruleActionWeakens(record.Spec.Action, body.Action) {
		return a.agentRefuseTightenOnly(ctx, i, "tighten-only keys cannot turn a rule into a weaker action", refusalProblem{Code: codeTightenOnly, Field: "action", Received: body.Action, Hint: "keep the rule's action or a stronger one, or use a key without tighten_only"})
	}
	return nil
}

// refuseEarlierForeignEnd refuses, for a rule another actor owns, an
// activation that would end the rule's own live activation earlier.
func (a *App) refuseEarlierForeignEnd(ctx context.Context, tx pgx.Tx, i identity, record ruleRecord, body ruleActivationInput) error {
	owned, e := ruleOwnedByActor(ctx, tx, record.ID, i.Username)
	if e != nil {
		return e
	}
	if owned {
		return nil
	}
	if time.Now().Add(time.Duration(body.TTLSeconds) * time.Second).Before(*record.ExpiresAt) {
		return a.agentRefuseTightenOnly(ctx, i, "tighten-only keys cannot replace another actor's rule with an earlier end", refusalProblem{Code: codeTightenOnly, Field: "ttl_seconds", Received: body.TTLSeconds, Hint: "keep the rule's current end or add a rule of your own"})
	}
	return nil
}

// recordRuleEditTx keeps the prior version in rule history and stores the
// replacement specification, clearing the standalone activation state exactly
// as PUT /api/rules/{id} does.
func recordRuleEditTx(ctx context.Context, tx pgx.Tx, id int64, spec RuleSpec, actor string) error {
	if e := ruleHistory(ctx, tx, id, actor); e != nil {
		return e
	}
	data, e := json.Marshal(spec)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "UPDATE rules SET site_id=$2,spec=$3,enabled=false,expires_at=NULL,revision=revision+1,updated_at=now(),updated_by=$4 WHERE id=$1", id, spec.Scope.SiteID, data, actor)
	return e
}

// updateRuleTx applies one complete rule edit inside the caller's
// transaction: the row is locked, ownership and tighten-only rules are
// checked, and the replacement specification is stored in the rule's
// application. A policy save carrying the edit inline (#555) cannot move the
// rule to another application.
func (a *App) updateRuleTx(ctx context.Context, tx pgx.Tx, id int64, spec RuleSpec, i identity) (ruleRecord, error) {
	prior, e := readRule(ctx, tx, id, true)
	if e != nil {
		return prior, e
	}
	if e = a.agentOwnRule(ctx, tx, i, id); e != nil {
		return prior, e
	}
	if spec.Scope.SiteID != prior.Spec.Scope.SiteID {
		return prior, refused("rule_updates cannot move a rule to another application; scope.site_id must stay "+strconv.FormatInt(prior.Spec.Scope.SiteID, 10), refusalProblem{Code: codeInvalidValue, Field: "rule_updates", Received: spec.Scope.SiteID, Hint: "keep scope.site_id on the rule's current application"})
	}
	if e = a.refuseRuleChangeUnderForeignEntry(ctx, tx, i, id); e != nil {
		return prior, e
	}
	if e = a.tightenRuleEdit(ctx, i, prior.Spec, spec); e != nil {
		return prior, e
	}
	return prior, recordRuleEditTx(ctx, tx, id, spec, i.Username)
}

func init() { registerSnapshotSection(40, "policies", (*App).loadPolicies) }
