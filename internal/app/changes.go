package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The change feed: one bounded, cursor-based read that answers "what changed
// since my last check". Every entry comes from an append-only record the
// gateway already keeps: the administrative audit trail (configuration changes
// with actor and object, rule and feed updates, certificate, ACME and
// geolocation state) and the alert inbox (new incidents). There is no new
// table and no stored bookmark: the cursor carries a per-source id watermark
// anchored to the database clock, so any replica answers it. Because the
// watermark is the shared database id, entries written by every replica are
// covered by one cursor. Delivery is at least once: the watermark only passes
// rows that are settled (see changesSettleGrace), so a row committed by a
// slower transaction is never skipped, and a follower deduplicates on the
// entry's type and id.

const (
	changesTypeConfig   = "config"
	changesTypeRule     = "rule"
	changesTypeUpstream = "upstream"
	changesTypeIncident = "incident"

	changesSourceAudit = "audit"
	changesSourceAlert = "alert"

	changesPageSizeDefault = 20
	changesPageSizeMax     = 200
	changesMinutesDefault  = 60
	changesMinutesMax      = 1440

	changesCursorVersion = 1
	changesCursorMax     = 512
	changesResourceMax   = 256
	changesTitleMax      = 160

	// Alerts are pruned after 30 days (720 hours) and beyond the newest
	// 1,000, so a cursor older than the shorter of that and the audit window
	// can no longer answer for every incident.
	changesAlertRetentionHours = 720

	// changesSettleGrace is how old a row's at must be before a cursor
	// watermark may pass it. Audit rows are written inside the change's own
	// transaction and become visible only when it commits, while row ids are
	// allocated at insert, so a later row can commit before an earlier one.
	// Only rows older than this grace are known to be past any write
	// transaction; newer rows are still returned, repeat on the following
	// call and advance the watermark once they settle.
	changesSettleGrace = 30 * time.Second
)

// changeParamNames are the query parameters the change feed accepts.
var changeParamNames = map[string]bool{"cursor": true, "minutes": true, "limit": true, "site_id": true}

// changeEntry is one thing that changed. The type names the kind of change
// and which of the optional fields it carries: audit entries (config, rule,
// upstream) carry actor, action and resource; an incident carries kind, title
// and count. site_id is set when the change belongs to one application.
type changeEntry struct {
	Type     string    `json:"type"`
	At       time.Time `json:"at"`
	ID       int64     `json:"id"`
	Actor    string    `json:"actor,omitempty"`
	Action   string    `json:"action,omitempty"`
	Resource string    `json:"resource,omitempty"`
	Kind     string    `json:"kind,omitempty"`
	Title    string    `json:"title,omitempty"`
	Count    int64     `json:"count,omitempty"`
	SiteID   int64     `json:"site_id,omitempty"`

	source string
}

// changesResponse is the body GET /api/changes and the MCP get_changes tool
// return. from and to are the database-clock window this answer covers.
type changesResponse struct {
	Cursor  string        `json:"cursor"`
	From    time.Time     `json:"from"`
	To      time.Time     `json:"to"`
	Changes []changeEntry `json:"changes"`
	More    bool          `json:"more"`
}

// changesCursor is the opaque per-source id watermark. at is the database
// time of the answer that issued it, which is also the anchor of the
// "too old" check.
type changesCursor struct {
	Version int
	At      time.Time
	Audit   int64
	Alert   int64
}

// changesCursorWire is the encoded form of the cursor: the database time as
// an RFC3339Nano string and the per-source row-id watermarks.
type changesCursorWire struct {
	Version int    `json:"v"`
	At      string `json:"at"`
	Audit   int64  `json:"audit,omitempty"`
	Alert   int64  `json:"alert,omitempty"`
}

// changesQuery is one validated change-feed read.
type changesQuery struct {
	cursor    changesCursor
	hasCursor bool
	minutes   int
	limit     int
	site      int64
}

// changesAPI registers the change feed route.
func changesAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/changes", a.wrap(true, a.listChanges))
}

func init() { registerRoutes(changesAPI) }

// parseChangesQuery validates every recognized parameter; unknown parameters
// are refused so a mistyped filter cannot silently widen the answer.
func parseChangesQuery(r *http.Request) (changesQuery, error) {
	values := r.URL.Query()
	for name := range values {
		if !changeParamNames[name] {
			return changesQuery{}, invalid("unknown filter " + name)
		}
	}
	q := changesQuery{minutes: changesMinutesDefault, limit: changesPageSizeDefault}
	if e := q.parseCursor(values.Get("cursor")); e != nil {
		return q, e
	}
	if e := q.parseMinutes(values.Get("minutes")); e != nil {
		return q, e
	}
	if e := q.parseLimit(values.Get("limit")); e != nil {
		return q, e
	}
	if e := q.parseSite(values.Get("site_id")); e != nil {
		return q, e
	}
	return q, nil
}

// parseCursor reads the optional opaque cursor.
func (q *changesQuery) parseCursor(value string) error {
	if value == "" {
		return nil
	}
	cursor, e := decodeChangesCursor(value)
	if e != nil {
		return e
	}
	q.cursor, q.hasCursor = cursor, true
	return nil
}

// parseMinutes reads the starting window, which only applies when no cursor
// is given: a cursor carries its own window.
func (q *changesQuery) parseMinutes(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if q.hasCursor {
		return invalid("minutes applies only without a cursor; the cursor carries the window")
	}
	minutes, e := strconv.Atoi(value)
	if e != nil || minutes < 1 || minutes > changesMinutesMax {
		return invalid(fmt.Sprintf("minutes must be between 1 and %d", changesMinutesMax))
	}
	q.minutes = minutes
	return nil
}

// parseLimit reads the per-source page size.
func (q *changesQuery) parseLimit(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	limit, e := strconv.Atoi(value)
	if e != nil || limit < 1 || limit > changesPageSizeMax {
		return invalid(fmt.Sprintf("limit must be between 1 and %d", changesPageSizeMax))
	}
	q.limit = limit
	return nil
}

// parseSite reads the optional application filter.
func (q *changesQuery) parseSite(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	site, e := strconv.ParseInt(value, 10, 64)
	if e != nil || site < 1 {
		return invalid("site_id must be a positive integer")
	}
	q.site = site
	return nil
}

// encodeChangesCursor renders one cursor as an opaque token.
func encodeChangesCursor(c changesCursor) (string, error) {
	payload, e := json.Marshal(changesCursorWire{Version: c.Version, At: c.At.UTC().Format(time.RFC3339Nano), Audit: c.Audit, Alert: c.Alert})
	if e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

// decodeChangesCursor reads one opaque cursor strictly: one JSON object of
// the expected shape and version, a nonzero timestamp and non-negative ids.
func decodeChangesCursor(value string) (changesCursor, error) {
	var c changesCursor
	if len(value) == 0 || len(value) > changesCursorMax {
		return c, invalid("invalid cursor")
	}
	payload, e := base64.RawURLEncoding.DecodeString(value)
	if e != nil {
		return c, invalid("invalid cursor")
	}
	var wire changesCursorWire
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&wire); e != nil || decoder.Decode(new(any)) != io.EOF {
		return c, invalid("invalid cursor")
	}
	at, e := time.Parse(time.RFC3339Nano, wire.At)
	if e != nil || wire.Version != changesCursorVersion || wire.Audit < 0 || wire.Alert < 0 {
		return c, invalid("invalid cursor")
	}
	return changesCursor{Version: wire.Version, At: at, Audit: wire.Audit, Alert: wire.Alert}, nil
}

// listChanges serves GET /api/changes. The caller's application scope is
// applied to every entry: a scoped caller sees only entries attributed to its
// applications, and workspace-wide entries are left out.
func (a *App) listChanges(w http.ResponseWriter, r *http.Request, who identity) error {
	query, e := parseChangesQuery(r)
	if e != nil {
		return e
	}
	if query.site != 0 && who.ApplicationScope != nil && !scopeCovers(who.ApplicationScope, []int64{query.site}) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	payload, e := a.changesBody(ctx, query, who.ApplicationScope)
	if e != nil {
		return e
	}
	respond(w, 200, json.RawMessage(payload))
	return nil
}

// changesClock reads the database time and the configured audit window.
func (a *App) changesClock(ctx context.Context) (time.Time, int, error) {
	var now time.Time
	var auditHours int
	e := a.db.QueryRow(ctx, "SELECT now(), coalesce((SELECT audit_retention_hours FROM log_settings WHERE id), 720)").Scan(&now, &auditHours)
	return now, auditHours, e
}

// changesStartCursor puts a first, cursorless read at the start of its
// window: the newest id of each source recorded at or before from.
func (a *App) changesStartCursor(ctx context.Context, from time.Time) (changesCursor, error) {
	c := changesCursor{Version: changesCursorVersion, At: from}
	e := a.db.QueryRow(ctx, `SELECT
		coalesce((SELECT max(id) FROM audit_events WHERE at <= $1), 0),
		coalesce((SELECT max(id) FROM alerts WHERE at <= $1), 0)`, from).Scan(&c.Audit, &c.Alert)
	return c, e
}

// changesStart resolves the read's starting cursor and reported window: the
// caller's cursor once the retention check passes, or a fresh start at the
// beginning of the minutes window.
func (a *App) changesStart(ctx context.Context, query changesQuery, now time.Time, auditHours int) (changesCursor, time.Time, error) {
	if query.hasCursor {
		horizonHours := min(auditHours, changesAlertRetentionHours)
		if query.cursor.At.Before(now.Add(-time.Duration(horizonHours) * time.Hour)) {
			return changesCursor{}, time.Time{}, changesTooOld(horizonHours)
		}
		pruned, e := a.changesCursorPruned(ctx, query.cursor)
		if e != nil {
			return changesCursor{}, time.Time{}, e
		}
		if pruned {
			return changesCursor{}, time.Time{}, changesTooOld(horizonHours)
		}
		return query.cursor, query.cursor.At, nil
	}
	from := now.Add(-time.Duration(query.minutes) * time.Minute)
	cursor, e := a.changesStartCursor(ctx, from)
	if e != nil {
		return changesCursor{}, time.Time{}, e
	}
	return cursor, from, nil
}

// changesTooOld is the clear answer for a cursor whose window is no longer
// fully retained: a list built from it would silently miss entries.
func changesTooOld(horizonHours int) error {
	return apiError{410, "cursor is older than the retained change history (" + strconv.Itoa(horizonHours) + " hours); read again without a cursor"}
}

// changesCursorPruned reports whether either watermark names a row that is no
// longer retained: entries recorded between the cursor and the oldest
// retained row can then no longer be listed. A watermark ahead of the newest
// row is not pruned - it simply has nothing new to return.
func (a *App) changesCursorPruned(ctx context.Context, cursor changesCursor) (bool, error) {
	var auditMax, alertMax int64
	var auditSeen, alertSeen bool
	e := a.db.QueryRow(ctx, `SELECT
		(SELECT coalesce(max(id),0) FROM audit_events),
		(SELECT coalesce(max(id),0) FROM alerts),
		CASE WHEN $1::bigint > 0 THEN EXISTS(SELECT 1 FROM audit_events WHERE id=$1) ELSE true END,
		CASE WHEN $2::bigint > 0 THEN EXISTS(SELECT 1 FROM alerts WHERE id=$2) ELSE true END`, cursor.Audit, cursor.Alert).Scan(&auditMax, &alertMax, &auditSeen, &alertSeen)
	if e != nil {
		return false, e
	}
	if cursor.Audit > 0 && !auditSeen && cursor.Audit <= auditMax {
		return true, nil
	}
	return cursor.Alert > 0 && !alertSeen && cursor.Alert <= alertMax, nil
}

// changesBody computes one answer: it resolves the window, reads up to limit
// entries per source, merges them in time order and returns the next cursor.
func (a *App) changesBody(ctx context.Context, query changesQuery, scope []int64) ([]byte, error) {
	now, auditHours, e := a.changesClock(ctx)
	if e != nil {
		return nil, e
	}
	cursor, from, e := a.changesStart(ctx, query, now, auditHours)
	if e != nil {
		return nil, e
	}
	settled := now.Add(-changesSettleGrace)
	auditEntries, auditLast, auditMore, e := a.changesAudit(ctx, cursor.Audit, query.limit, settled)
	if e != nil {
		return nil, e
	}
	if e = a.changesAttributeSites(ctx, auditEntries); e != nil {
		return nil, e
	}
	alerts, alertLast, alertMore, e := a.changesAlerts(ctx, cursor.Alert, query.limit, settled)
	if e != nil {
		return nil, e
	}
	next, e := encodeChangesCursor(changesCursor{Version: changesCursorVersion, At: now, Audit: auditLast, Alert: alertLast})
	if e != nil {
		return nil, e
	}
	entries := changesMerge(query.site, scope, auditEntries, alerts)
	return json.Marshal(changesResponse{Cursor: next, From: from, To: now, Changes: entries, More: auditMore || alertMore})
}

// changesMerge keeps the entries the caller may see from every source and
// orders them by time.
func changesMerge(site int64, scope []int64, lists ...[]changeEntry) []changeEntry {
	entries := []changeEntry{}
	for _, list := range lists {
		for _, entry := range list {
			if changesVisible(entry, site, scope) {
				entries = append(entries, entry)
			}
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return changesBefore(entries[i], entries[j]) })
	return entries
}

// changesBefore orders two entries by time, then by type and source id so
// equal timestamps keep one stable order.
func changesBefore(a, b changeEntry) bool {
	if !a.At.Equal(b.At) {
		return a.At.Before(b.At)
	}
	if a.source != b.source {
		return a.source < b.source
	}
	return a.ID < b.ID
}

// changesVisible applies the caller's site filter and application scope to
// one entry. A workspace-wide entry (no application) is left out for an
// application-scoped caller.
func changesVisible(entry changeEntry, site int64, scope []int64) bool {
	if site != 0 && entry.SiteID != site {
		return false
	}
	if scope == nil {
		return true
	}
	return entry.SiteID != 0 && scopeCovers(scope, []int64{entry.SiteID})
}

// truncateChangeText bounds one server-written text field so every entry
// stays small.
func truncateChangeText(value string, max int) string {
	if len(value) <= max {
		return value
	}
	cut := max - 1
	for cut > 0 && value[cut]&0xc0 == 0x80 {
		cut--
	}
	return value[:cut] + "…"
}
