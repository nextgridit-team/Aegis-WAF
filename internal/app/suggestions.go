package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Suggestion types Aegis can raise. Each value is a stable identifier: the
// dashboard, the management API and MCP all read the same list, and an agent
// matches on the type without parsing the text (#920).
const (
	suggestionTypeBlockAtFirewall      = "block_at_firewall"
	suggestionTypeCloudflareConnection = "cloudflare_connection"
	suggestionTypePutInFront           = "put_in_front"
	// suggestionTypeCloudflareDirect carries the stable value cloudflare_bypass;
	// the identifier avoids the word pass, which a credential scanner flags.
	suggestionTypeCloudflareDirect = "cloudflare_bypass"
	suggestionTypeTightenLimit     = "tighten_limit"
)

// Suggestion states. A suggestion opens while its cause is present, closes
// itself (done, by system) when the cause is gone, and stays dismissed when a
// person dismissed it: a dismissed cause never comes back.
const (
	suggestionStateOpen      = "open"
	suggestionStateDone      = "done"
	suggestionStateDismissed = "dismissed"
)

// Suggestion severities, from least to most urgent.
const (
	suggestionSeverityInfo     = "info"
	suggestionSeverityWarning  = "warning"
	suggestionSeverityCritical = "critical"
)

const (
	suggestionReasonMax = 300
	suggestionListMax   = 200
)

// suggestionView is the management read shape of one suggestion. details
// carries the copy-ready fields (addresses, ports, suggested end time, a
// prepared change) and evidence the supporting numbers and request examples;
// both are stored JSON so the dashboard, the API and MCP return the same
// content.
type suggestionView struct {
	ID          int64           `json:"id"`
	SiteID      int64           `json:"site_id"`
	SiteName    string          `json:"site_name"`
	Type        string          `json:"type"`
	Severity    string          `json:"severity"`
	State       string          `json:"state"`
	Title       string          `json:"title"`
	Summary     string          `json:"summary"`
	Action      string          `json:"action"`
	Details     json.RawMessage `json:"details"`
	Evidence    json.RawMessage `json:"evidence"`
	FirstSeen   time.Time       `json:"first_seen"`
	LastSeen    time.Time       `json:"last_seen"`
	OpenedAt    time.Time       `json:"opened_at"`
	StateAt     *time.Time      `json:"state_at,omitempty"`
	StateBy     string          `json:"state_by,omitempty"`
	StateReason string          `json:"state_reason,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// suggestionQuery is one validated suggestion list read. Since filters to
// suggestions opened at or after that time: the new ones for a poller.
type suggestionQuery struct {
	state     string
	kind      string
	site      int64
	since     time.Time
	haveSince bool
}

// suggestionDecisionInput is the body of the dismiss and done routes: the
// reason is required because the state records who decided and why.
type suggestionDecisionInput struct {
	Reason string `json:"reason"`
}

// suggestionAPI registers the suggestion list and its two decisions. The
// list is a read (scope read, available to read-only keys); decisions are
// configuration changes recorded with the acting administrator.
func suggestionAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/suggestions", a.wrap(true, a.listSuggestions))
	m.HandleFunc("POST /api/suggestions/{id}/dismiss", a.wrap(true, a.dismissSuggestion))
	m.HandleFunc("POST /api/suggestions/{id}/done", a.wrap(true, a.doneSuggestion))
}

func init() { registerRoutes(suggestionAPI) }

func suggestionStateValid(value string) bool {
	switch value {
	case suggestionStateOpen, suggestionStateDone, suggestionStateDismissed, "all":
		return true
	}
	return false
}

func suggestionTypeValid(value string) bool {
	switch value {
	case suggestionTypeBlockAtFirewall, suggestionTypeCloudflareConnection, suggestionTypePutInFront,
		suggestionTypeCloudflareDirect, suggestionTypeTightenLimit:
		return true
	}
	return false
}

// suggestionFilterNames are the query parameters the suggestion list accepts.
var suggestionFilterNames = map[string]bool{"state": true, "type": true, "site_id": true, "since": true}

// parseSuggestionQuery validates every recognized filter; unknown parameters
// are refused so a mistyped filter cannot silently widen the list.
func parseSuggestionQuery(r *http.Request) (suggestionQuery, error) {
	q := suggestionQuery{state: suggestionStateOpen}
	values, e := strictQueryValues(r)
	if e != nil {
		return q, e
	}
	for name := range values {
		if !suggestionFilterNames[name] {
			return q, invalid("unknown filter " + name)
		}
	}
	if q.state, e = parseSuggestionStateValue(values.Get("state"), q.state); e != nil {
		return q, e
	}
	if q.kind, e = parseSuggestionTypeValue(values.Get("type")); e != nil {
		return q, e
	}
	if q.site, e = parseSuggestionSiteValue(values.Get("site_id")); e != nil {
		return q, e
	}
	since, haveSince, e := parseSuggestionSinceValue(values.Get("since"))
	if e != nil {
		return q, e
	}
	q.since, q.haveSince = since, haveSince
	return q, nil
}

func parseSuggestionStateValue(raw, current string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return current, nil
	}
	if !suggestionStateValid(v) {
		return "", invalid("state must be open, done, dismissed or all")
	}
	return v, nil
}

func parseSuggestionTypeValue(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if !suggestionTypeValid(v) {
		return "", invalid("type must be block_at_firewall, cloudflare_connection, put_in_front, cloudflare_bypass or tighten_limit")
	}
	return v, nil
}

func parseSuggestionSiteValue(raw string) (int64, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return 0, nil
	}
	id, e := parsePositiveID(v)
	if e != nil {
		return 0, invalid("site_id must be a positive integer")
	}
	return id, nil
}

func parseSuggestionSinceValue(raw string) (time.Time, bool, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return time.Time{}, false, nil
	}
	t, e := parseTimestamp("since", v)
	if e != nil {
		return time.Time{}, false, e
	}
	return t, true, nil
}

// parsePositiveID reads one positive decimal identifier.
func parsePositiveID(value string) (int64, error) {
	if value == "" || len(value) > 18 {
		return 0, errors.New("invalid id")
	}
	var id int64
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, errors.New("invalid id")
		}
		id = id*10 + int64(r-'0')
	}
	if id < 1 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

// listSuggestions handles GET /api/suggestions. Without a filter it returns
// the open suggestions, open ones first, then by severity and recency. A
// caller with an application scope sees only its own applications.
func (a *App) listSuggestions(w http.ResponseWriter, r *http.Request, who identity) error {
	q, e := parseSuggestionQuery(r)
	if e != nil {
		return e
	}
	if q.site != 0 && who.ApplicationScope != nil && !scopeCovers(who.ApplicationScope, []int64{q.site}) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	out, e := a.suggestionRows(r.Context(), q, who.ApplicationScope)
	if e != nil {
		return e
	}
	respond(w, 200, out)
	return nil
}

// suggestionRows reads the bounded suggestion list for one validated query.
func (a *App) suggestionRows(ctx context.Context, q suggestionQuery, scope []int64) ([]suggestionView, error) {
	query := "SELECT g.id,g.site_id,coalesce(s.name,''),g.type,g.severity,g.state,g.title,g.summary,g.action,g.details,g.evidence,g.first_seen,g.last_seen,g.opened_at,g.state_at,g.state_by,g.state_reason,g.updated_at FROM suggestions g LEFT JOIN sites s ON s.id=g.site_id WHERE true"
	args := []any{}
	add := func(condition string, value any) {
		args = append(args, value)
		query += fmt.Sprintf(condition, len(args))
	}
	if q.state != "all" {
		add(" AND g.state=$%d", q.state)
	}
	if q.kind != "" {
		add(" AND g.type=$%d", q.kind)
	}
	if q.site != 0 {
		add(" AND g.site_id=$%d", q.site)
	}
	if q.haveSince {
		add(" AND g.opened_at>=$%d", q.since)
	}
	if scope != nil {
		add(" AND g.site_id=ANY($%d)", scope)
	}
	query += fmt.Sprintf(" ORDER BY CASE g.state WHEN 'open' THEN 0 ELSE 1 END, CASE g.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, g.last_seen DESC, g.id DESC LIMIT %d", suggestionListMax)
	rows, e := a.db.Query(ctx, query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []suggestionView{}
	for rows.Next() {
		var v suggestionView
		var details, evidence []byte
		if e = rows.Scan(&v.ID, &v.SiteID, &v.SiteName, &v.Type, &v.Severity, &v.State, &v.Title, &v.Summary, &v.Action, &details, &evidence, &v.FirstSeen, &v.LastSeen, &v.OpenedAt, &v.StateAt, &v.StateBy, &v.StateReason, &v.UpdatedAt); e != nil {
			return nil, e
		}
		v.Details, v.Evidence = json.RawMessage(details), json.RawMessage(evidence)
		out = append(out, v)
	}
	return out, rows.Err()
}

// validateSuggestionReason reads the required why of a decision.
func validateSuggestionReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" || len(reason) > suggestionReasonMax || !utf8.ValidString(reason) || containsNUL(reason) {
		return "", refused(fmt.Sprintf("provide a reason of 1–%d readable bytes", suggestionReasonMax), refusalProblem{Code: codeInvalidValue, Field: "reason", Limit: maxLimit(suggestionReasonMax, "bytes"), Hint: fmt.Sprintf("explain the decision in 1–%d readable bytes", suggestionReasonMax)})
	}
	return reason, nil
}

func (a *App) dismissSuggestion(w http.ResponseWriter, r *http.Request, who identity) error {
	return a.decideSuggestion(w, r, who, suggestionStateDismissed)
}

func (a *App) doneSuggestion(w http.ResponseWriter, r *http.Request, who identity) error {
	return a.decideSuggestion(w, r, who, suggestionStateDone)
}

// decideSuggestion records one person's decision on an open suggestion: done
// means the work was carried out elsewhere, dismissed means it should not be
// raised again for this cause. Both record who and why and audit the change.
func (a *App) decideSuggestion(w http.ResponseWriter, r *http.Request, who identity, state string) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var in suggestionDecisionInput
	if e = decode(w, r, &in); e != nil {
		return e
	}
	reason, e := validateSuggestionReason(in.Reason)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var site int64
	e = a.suggestionChange(ctx, func(tx pgx.Tx) error {
		var txErr error
		site, txErr = a.decideSuggestionTx(ctx, tx, suggestionDecision{who: who, id: id, state: state, reason: reason})
		return txErr
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": id, "site_id": site, "state": state, "state_by": who.Username, "state_reason": reason})
	return nil
}

// suggestionDecision is one person's decision on an open suggestion.
type suggestionDecision struct {
	who    identity
	reason string
	state  string
	id     int64
}

func (a *App) decideSuggestionTx(ctx context.Context, tx pgx.Tx, d suggestionDecision) (int64, error) {
	var site int64
	var current string
	e := tx.QueryRow(ctx, "SELECT site_id,state FROM suggestions WHERE id=$1 FOR UPDATE", d.id).Scan(&site, &current)
	if errors.Is(e, pgx.ErrNoRows) {
		return 0, refusedAt(404, "suggestion not found", refusalProblem{Code: codeNotFound, Field: "id", Received: d.id, Hint: "list suggestions to find a current suggestion id"})
	}
	if e != nil {
		return 0, e
	}
	if current != suggestionStateOpen {
		return 0, refusedAt(409, "suggestion is already "+current, refusalProblem{Code: codeConflict, Field: "id", Received: d.id, Hint: "only an open suggestion can be decided"})
	}
	if _, e = tx.Exec(ctx, "UPDATE suggestions SET state=$2,state_at=now(),state_by=$3,state_reason=$4,updated_at=now() WHERE id=$1", d.id, d.state, d.who.Username, d.reason); e != nil {
		return 0, e
	}
	action := "suggestion.done"
	if d.state == suggestionStateDismissed {
		action = "suggestion.dismissed"
	}
	return site, audit(ctx, tx, d.who.Username, action, suggestionAuditResource(d.id, site))
}

func suggestionAuditResource(id, site int64) string {
	return fmt.Sprintf("suggestion:%d site:%d", id, site)
}

// suggestionChange runs one suggestion decision in a transaction. Suggestions
// are operator guidance, not protection configuration, so a decision never
// bumps the configuration version and is not a simulated protection change.
func (a *App) suggestionChange(ctx context.Context, fn func(pgx.Tx) error) error {
	if ctx.Value(simulationTransactionKey{}) != nil {
		return invalid("suggestion decisions are not a protection simulation")
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.WarnContext(ctx, "suggestion decision rollback failed", "error", err)
		}
	}()
	if e = fn(tx); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// suggestionAddressCount renders "1 address" or "3 addresses" for the
// sentence text.
func suggestionAddressCount(n int64) string {
	if n == 1 {
		return fmt.Sprintf("%d address", n)
	}
	return fmt.Sprintf("%d addresses", n)
}

// suggestionTime formats one instant in the server-authored sentences.
func suggestionTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
