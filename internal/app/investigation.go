package app

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Investigation history: filtered, cursor-paginated reads over access_logs and
// audit_events. Every path is bounded — a capped page size, a keyset cursor
// that cannot skip or repeat rows, and an export whose window must fit an
// explicit row cap (over-cap windows are rejected, never silently truncated).
// Query parameters are validated strictly: an unrecognized or malformed filter
// fails with 400 instead of silently returning the unfiltered view.

const (
	accessPageSizeMax      = 200
	auditPageSizeMax       = 200
	accessExportRowCap     = 10000
	accessFilterTextMax    = 512
	investigationCursorMax = 256
	peerShapePattern       = `^[0-9A-Fa-f:.]+$`
)

// accessLogQuery is the validated filter set shared by the listing and export
// endpoints. The zero value means "no filters".
type accessLogQuery struct {
	from, to     time.Time
	siteID       int64
	clientPrefix netip.Prefix
	blocked      *bool
	status       int
	ruleID       int64
	requestID    string
	host         string
	policyID     int64
	pathClass    string
	minRiskTier  string
	country      string
	source       string
	kind         string
	result       string
	search       string
	method       string
	afterID      int64
	hasAfterID   bool
}

// riskTierSignalLadder maps one tier name to the access-row signals that
// evidence a client at or above it (design part 6: risk_elevated is the log
// tier's signal; challenge and block have their own; a long block is a
// block until stage 3 names a distinct signal). The investigation filter
// shares the ladder with the risk column the activity view renders.
func riskTierSignalLadder(tier string) ([]string, bool) {
	switch tier {
	case "log":
		return []string{"risk_elevated", "risk_challenge", "risk_block"}, true
	case "challenge":
		return []string{"risk_challenge", "risk_block"}, true
	case "block", "long_block":
		return []string{"risk_block"}, true
	}
	return nil, false
}

// parseTimestamp reads one RFC3339 timestamp parameter.
func parseTimestamp(name, value string) (time.Time, error) {
	t, e := time.Parse(time.RFC3339, value)
	if e != nil {
		return time.Time{}, invalid(name + " must be an RFC3339 timestamp")
	}
	return t, nil
}

// accessFilterNames lists the query parameters GET /api/access-logs accepts.
var accessFilterNames = map[string]bool{
	"from": true, "to": true, "site_id": true, "client_ip": true, "blocked": true, "status": true,
	"rule_id": true, "request_id": true, "host": true, "policy_id": true, "path_class": true,
	"min_risk_tier": true, "limit": true, "cursor": true, "country": true, "source": true,
	"kind": true, "result": true, "q": true, "method": true, "after_id": true,
}

// parseAccessLogQuery validates every recognized query parameter. Unknown
// parameters are rejected so a mistyped filter cannot silently widen the view.
func parseAccessLogQuery(r *http.Request) (accessLogQuery, error) {
	var q accessLogQuery
	query, e := strictQueryValues(r)
	if e != nil {
		return q, e
	}
	if e := requireKnownAccessFilters(query); e != nil {
		return q, e
	}
	if e := parseAccessFilterValues(query, &q); e != nil {
		return q, e
	}
	return q, nil
}

// requireKnownAccessFilters refuses any access-log parameter that is not part
// of the documented filter set.
func requireKnownAccessFilters(query url.Values) error {
	for name := range query {
		if !accessFilterNames[name] {
			return invalid("unknown filter " + name)
		}
	}
	return nil
}

// parseAccessFilterValues fills the validated filter set group by group, in
// the order the endpoint reports the first invalid value.
func parseAccessFilterValues(query url.Values, q *accessLogQuery) error {
	shared, e := parseLiveFilter(query)
	if e != nil {
		return e
	}
	q.country, q.source, q.kind, q.result, q.search = shared.country, shared.source, shared.kind, shared.result, shared.q
	if e := parseAccessTimeFilters(query, q); e != nil {
		return e
	}
	if e := parseAccessSiteFilters(query, q); e != nil {
		return e
	}
	if e := parseAccessRowFilters(query, q); e != nil {
		return e
	}
	return parseAccessTextFilters(query, q)
}

// parseAccessTimeFilters reads the from/to window and refuses an inverted one.
func parseAccessTimeFilters(query url.Values, q *accessLogQuery) error {
	if v := query.Get("from"); v != "" {
		t, e := parseTimestamp("from", v)
		if e != nil {
			return e
		}
		q.from = t
	}
	if v := query.Get("to"); v != "" {
		t, e := parseTimestamp("to", v)
		if e != nil {
			return e
		}
		q.to = t
	}
	if !q.from.IsZero() && !q.to.IsZero() && q.to.Before(q.from) {
		return invalid("to must not be before from")
	}
	return nil
}

// parseAccessSiteFilters reads the site, client address and blocked filters.
func parseAccessSiteFilters(query url.Values, q *accessLogQuery) error {
	if v := query.Get("site_id"); v != "" {
		id, e := strconv.ParseInt(v, 10, 64)
		if e != nil || id < 1 {
			return invalid("site_id must be a positive integer")
		}
		q.siteID = id
	}
	if v := query.Get("client_ip"); v != "" {
		if len(v) > accessFilterTextMax {
			return invalid("client_ip is too long")
		}
		prefix, e := parseClientFilter(v)
		if e != nil {
			return e
		}
		q.clientPrefix = prefix
	}
	if v := query.Get("blocked"); v != "" {
		if v != "true" && v != "false" {
			return invalid("blocked must be true or false")
		}
		blocked := v == "true"
		q.blocked = &blocked
	}
	return nil
}

// parseAccessRowFilters reads the response and matched-object id filters.
func parseAccessRowFilters(query url.Values, q *accessLogQuery) error {
	if v := query.Get("status"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 100 || n > 599 {
			return invalid("status must be an HTTP status between 100 and 599")
		}
		q.status = n
	}
	return parseAccessObjectFilters(query, q)
}

// parseAccessObjectFilters reads the optional rule and policy id filters.
func parseAccessObjectFilters(query url.Values, q *accessLogQuery) error {
	if v := query.Get("rule_id"); v != "" {
		id, e := strconv.ParseInt(v, 10, 64)
		if e != nil || id < 1 {
			return invalid("rule_id must be a positive integer")
		}
		q.ruleID = id
	}
	if v := query.Get("policy_id"); v != "" {
		id, e := strconv.ParseInt(v, 10, 64)
		if e != nil || id < 1 {
			return invalid("policy_id must be a positive integer")
		}
		q.policyID = id
	}
	return nil
}

// parseAccessTextFilters reads the text filters, risk tier, method and the
// newer-than row id.
func parseAccessTextFilters(query url.Values, q *accessLogQuery) error {
	for name, target := range map[string]*string{"request_id": &q.requestID, "host": &q.host, "path_class": &q.pathClass} {
		v := strings.TrimSpace(query.Get(name))
		if len(v) > accessFilterTextMax {
			return invalid(name + " is too long")
		}
		*target = v
	}
	if v := query.Get("min_risk_tier"); v != "" {
		if _, ok := riskTierSignalLadder(v); !ok {
			return invalid("min_risk_tier must be log, challenge, block or long_block")
		}
		q.minRiskTier = v
	}
	if v := strings.TrimSpace(query.Get("method")); v != "" {
		method, e := parseMethodFilter(v)
		if e != nil {
			return e
		}
		q.method = method
	}
	if v := strings.TrimSpace(query.Get("after_id")); v != "" {
		id, e := parseAfterID(v)
		if e != nil {
			return e
		}
		q.afterID, q.hasAfterID = id, true
	}
	return nil
}

// parseMethodFilter reads one HTTP method filter. Methods are recorded in the
// upper case an HTTP method is written in; the filter is case-insensitive and
// accepts letters only, plus '-' and '_' after the first letter.
func parseMethodFilter(value string) (string, error) {
	method := strings.ToUpper(value)
	if len(method) == 0 || len(method) > 16 {
		return "", invalid("method must be an HTTP method name of 1–16 characters")
	}
	for i, r := range method {
		letter := r >= 'A' && r <= 'Z'
		tail := r == '-' || r == '_'
		if !letter && (i == 0 || !tail) {
			return "", invalid("method must be letters, with '-' or '_' after the first")
		}
	}
	return method, nil
}

// parseAfterID reads the "newer than this row id" filter. Zero means every
// row, matching GET /api/alerts?after_id=0.
func parseAfterID(value string) (int64, error) {
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, invalid("after_id must be a non-negative integer")
		}
	}
	id, e := strconv.ParseInt(value, 10, 64)
	if e != nil {
		return 0, invalid("after_id is out of range")
	}
	return id, nil
}

// parseClientFilter accepts one IP address or CIDR and returns its canonical
// masked prefix. The full-length prefix makes an exact address a containment
// check, so both forms share one SQL predicate.
func parseClientFilter(value string) (netip.Prefix, error) {
	if strings.Contains(value, "/") {
		prefix, e := netip.ParsePrefix(value)
		if e != nil {
			return netip.Prefix{}, invalid("client_ip must be an IP address or CIDR")
		}
		return prefix.Masked(), nil
	}
	addr, e := netip.ParseAddr(value)
	if e != nil {
		return netip.Prefix{}, invalid("client_ip must be an IP address or CIDR")
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// sqlConditionBuilder accumulates parameterized WHERE fragments and their
// arguments in the order they are appended.
type sqlConditionBuilder struct {
	conds []string
	args  []any
}

// add appends one parameterized condition and its argument.
func (b *sqlConditionBuilder) add(fragment string, value any) {
	b.args = append(b.args, value)
	b.conds = append(b.conds, fmt.Sprintf(fragment, len(b.args)))
}

// where builds the parameterized WHERE fragment for the filter set, shared by
// the listing and the export so both select identical rows.
func (q accessLogQuery) where() (string, []any) {
	shared := liveTrafficFilter{
		site: q.siteID, siteSet: q.siteID != 0, client: q.clientPrefix, ruleID: q.ruleID,
		country: q.country, source: q.source, kind: q.kind, result: q.result, q: q.search,
	}
	liveWhere, args := shared.where("access_logs", nil)
	b := &sqlConditionBuilder{conds: []string{"true", "(" + liveWhere + ")"}, args: args}
	q.addTimeConditions(b)
	q.addMatchConditions(b)
	return strings.Join(b.conds, " AND "), b.args
}

// addTimeConditions appends the window, blocked and status predicates.
func (q accessLogQuery) addTimeConditions(b *sqlConditionBuilder) {
	if !q.from.IsZero() {
		b.add("at >= $%d", q.from)
	}
	if !q.to.IsZero() {
		b.add("at <= $%d", q.to)
	}
	if q.blocked != nil {
		b.add("blocked = $%d", *q.blocked)
	}
	if q.status != 0 {
		b.add("status = $%d", q.status)
	}
}

// addMatchConditions appends the request metadata predicates.
func (q accessLogQuery) addMatchConditions(b *sqlConditionBuilder) {
	if q.requestID != "" {
		b.add("request_id = $%d", q.requestID)
	}
	if q.host != "" {
		b.add("host = $%d", q.host)
	}
	if q.policyID != 0 {
		b.add("policy_id = $%d", q.policyID)
	}
	if q.pathClass != "" {
		b.add("path_class = $%d", q.pathClass)
	}
	if q.minRiskTier != "" {
		signals, _ := riskTierSignalLadder(q.minRiskTier)
		// Any-of over the tier's signal ladder: a row whose client reached
		// at least this tier carries one of its signals.
		b.add("signals ?| $%d", signals)
	}
	if q.method != "" {
		b.add("method = $%d", q.method)
	}
	if q.hasAfterID {
		b.add("id > $%d", q.afterID)
	}
}

// pageCursor is the opaque keyset position: rows strictly before (at,id) in
// the (at DESC, id DESC) ordering. New inserts sort ahead of the cursor, so
// paging through a window never shifts, duplicates or skips it.
type pageCursor struct {
	at time.Time
	id int64
}

func encodePageCursor(c pageCursor) string {
	payload, marshalErr := json.Marshal(struct {
		AT string `json:"at"`
		ID int64  `json:"id"`
	}{c.at.UTC().Format(time.RFC3339Nano), c.id})
	if marshalErr != nil {
		// Only a formatted timestamp and an integer are encoded, so this
		// cannot happen for this type; never emit a partial cursor.
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(payload)
}

func decodePageCursor(value string) (pageCursor, error) {
	var c pageCursor
	if len(value) == 0 || len(value) > investigationCursorMax {
		return c, invalid("invalid cursor")
	}
	payload, e := base64.RawURLEncoding.DecodeString(value)
	if e != nil {
		return c, invalid("invalid cursor")
	}
	var decoded struct {
		AT string `json:"at"`
		ID int64  `json:"id"`
	}
	if e := json.Unmarshal(payload, &decoded); e != nil || decoded.ID < 1 || decoded.AT == "" {
		return c, invalid("invalid cursor")
	}
	at, e := time.Parse(time.RFC3339Nano, decoded.AT)
	if e != nil {
		return c, invalid("invalid cursor")
	}
	return pageCursor{at: at, id: decoded.ID}, nil
}

func parseLimit(r *http.Request, maximum int) (int, error) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return maximum, nil
	}
	n, e := strconv.Atoi(v)
	if e != nil || n < 1 || n > maximum {
		return 0, invalid(fmt.Sprintf("limit must be between 1 and %d", maximum))
	}
	return n, nil
}

func parseCursorParam(r *http.Request) (pageCursor, bool, error) {
	v := r.URL.Query().Get("cursor")
	if v == "" {
		return pageCursor{}, false, nil
	}
	c, e := decodePageCursor(v)
	if e != nil {
		return pageCursor{}, false, e
	}
	return c, true, nil
}

// trimPage drops the lookahead row and returns the next-page cursor encoded
// from the last returned row.
func trimPage(rows []json.RawMessage, limit int) ([]json.RawMessage, string, error) {
	if len(rows) <= limit {
		return rows, "", nil
	}
	rows = rows[:limit]
	var last struct {
		ID int64     `json:"id"`
		AT time.Time `json:"at"`
	}
	if e := json.Unmarshal(rows[limit-1], &last); e != nil || last.ID < 1 {
		return rows, "", invalid("invalid cursor")
	}
	return rows, encodePageCursor(pageCursor{at: last.AT, id: last.ID}), nil
}

// accessPageRequest carries the validated listing inputs shared by the page
// query and its response writer.
type accessPageRequest struct {
	query     accessLogQuery
	limit     int
	cursor    pageCursor
	hasCursor bool
}

// parseAccessPageRequest validates the shared filters, the page size and the
// cursor of one access-log listing request.
func parseAccessPageRequest(r *http.Request) (accessPageRequest, error) {
	var req accessPageRequest
	q, e := parseAccessLogQuery(r)
	if e != nil {
		return req, e
	}
	limit, e := parseLimit(r, accessPageSizeMax)
	if e != nil {
		return req, e
	}
	cursor, hasCursor, e := parseCursorParam(r)
	if e != nil {
		return req, e
	}
	if hasCursor && q.hasAfterID {
		return req, invalid("after_id and cursor cannot be combined")
	}
	req.query, req.limit, req.cursor, req.hasCursor = q, limit, cursor, hasCursor
	return req, nil
}

// queryRawRows runs one aggregate query and decodes the JSON array it returns.
func (a *App) queryRawRows(ctx context.Context, sql string, args ...any) ([]json.RawMessage, error) {
	var raw []byte
	if e := a.db.QueryRow(ctx, sql, args...).Scan(&raw); e != nil {
		return nil, e
	}
	var rows []json.RawMessage
	if e := json.Unmarshal(raw, &rows); e != nil {
		return nil, e
	}
	return rows, nil
}

// queryAccessPage runs the bounded access-log listing query and trims the
// lookahead row into the next-page cursor.
func (a *App) queryAccessPage(ctx context.Context, req accessPageRequest) ([]json.RawMessage, string, error) {
	q := req.query
	where, args := q.where()
	if req.hasCursor {
		args = append(args, req.cursor.at, req.cursor.id)
		where += fmt.Sprintf(" AND (at,id) < ($%d,$%d)", len(args)-1, len(args))
	}
	args = append(args, req.limit+1)
	// Rows newer than a known row are read forward from that row's id, so a
	// poll repeats nothing; the ordinary listing is newest first.
	order := "at DESC, id DESC"
	if q.hasAfterID {
		order = "id ASC"
	}
	sql := "SELECT coalesce(jsonb_agg(t),'[]'::jsonb) FROM (SELECT *,(" + liveObservedSQL("access_logs") + ") AS observed FROM access_logs WHERE " + where + " ORDER BY " + order + " LIMIT $" + itoa(int64(len(args))) + ") t"
	rows, e := a.queryRawRows(ctx, sql, args...)
	if e != nil {
		return nil, "", e
	}
	if q.hasAfterID {
		// The next poll passes the greatest returned id as after_id.
		if len(rows) > req.limit {
			rows = rows[:req.limit]
		}
		return rows, "", nil
	}
	return trimPage(rows, req.limit)
}

// annotateAccessRows attaches address-object display names to the rows.
func (a *App) annotateAccessRows(ctx context.Context, rows []json.RawMessage) ([]json.RawMessage, error) {
	names, e := loadAddressNames(ctx, a.db)
	if e != nil {
		return nil, e
	}
	for n := range rows {
		annotated, e := names.annotate(rows[n])
		if e != nil {
			return nil, e
		}
		rows[n] = annotated
	}
	return rows, nil
}

// writePagePayload answers one listing page with the {rows,next_cursor}
// envelope.
func writePagePayload(w http.ResponseWriter, rows []json.RawMessage, next string) error {
	payload, e := json.Marshal(struct {
		Rows       []json.RawMessage `json:"rows"`
		NextCursor string            `json:"next_cursor"`
	}{rows, next})
	if e != nil {
		return e
	}
	respond(w, 200, json.RawMessage(payload))
	return nil
}

// listAccess serves the filtered, cursor-paginated access-log view.
func (a *App) listAccess(w http.ResponseWriter, r *http.Request, _ identity) error {
	req, e := parseAccessPageRequest(r)
	if e != nil {
		return e
	}
	rows, next, e := a.queryAccessPage(r.Context(), req)
	if e != nil {
		return e
	}
	rows, e = a.annotateAccessRows(r.Context(), rows)
	if e != nil {
		return e
	}
	return writePagePayload(w, rows, next)
}

// auditQuery is the validated filter set of the administrative audit view.
type auditQuery struct {
	from, to time.Time
	actor    string
	action   string
	resource string
	ruleID   int64
	policyID int64
}

// auditFilterNames lists the query parameters GET /api/audit accepts.
var auditFilterNames = map[string]bool{
	"from": true, "to": true, "actor": true, "action": true, "resource": true,
	"rule_id": true, "policy_id": true, "limit": true, "cursor": true,
}

// parseAuditQuery validates every recognized audit filter. Unknown filters
// are rejected like on the access-log listing.
func parseAuditQuery(query url.Values) (auditQuery, error) {
	var q auditQuery
	for name := range query {
		if !auditFilterNames[name] {
			return q, invalid("unknown filter " + name)
		}
	}
	if e := parseAuditWindow(query, &q); e != nil {
		return q, e
	}
	if e := parseAuditTextFilters(query, &q); e != nil {
		return q, e
	}
	if e := parseAuditObjectFilters(query, &q); e != nil {
		return q, e
	}
	return q, nil
}

// parseAuditWindow reads the audit from/to window and refuses an inverted one.
func parseAuditWindow(query url.Values, q *auditQuery) error {
	if v := query.Get("from"); v != "" {
		t, e := parseTimestamp("from", v)
		if e != nil {
			return e
		}
		q.from = t
	}
	if v := query.Get("to"); v != "" {
		t, e := parseTimestamp("to", v)
		if e != nil {
			return e
		}
		q.to = t
	}
	if !q.from.IsZero() && !q.to.IsZero() && q.to.Before(q.from) {
		return invalid("to must not be before from")
	}
	return nil
}

// parseAuditTextFilters reads the bounded audit text filters.
func parseAuditTextFilters(query url.Values, q *auditQuery) error {
	q.actor = strings.TrimSpace(query.Get("actor"))
	q.action = strings.TrimSpace(query.Get("action"))
	q.resource = strings.TrimSpace(query.Get("resource"))
	if len(q.actor) > accessFilterTextMax || len(q.action) > accessFilterTextMax || len(q.resource) > accessFilterTextMax {
		return invalid("filter value is too long")
	}
	return nil
}

// parseAuditObjectFilters reads the optional positive object id filters.
func parseAuditObjectFilters(query url.Values, q *auditQuery) error {
	ruleID, e := parseAuditObjectFilter(query.Get("rule_id"), "rule_id")
	if e != nil {
		return e
	}
	policyID, e := parseAuditObjectFilter(query.Get("policy_id"), "policy_id")
	if e != nil {
		return e
	}
	q.ruleID, q.policyID = ruleID, policyID
	return nil
}

// auditWhere builds the audit listing's WHERE fragment and arguments,
// including the page lookahead bound. A nil cursor starts at the newest row.
func auditWhere(q auditQuery, cursor *pageCursor, limit int) (string, []any) {
	b := &sqlConditionBuilder{conds: []string{"true"}}
	if !q.from.IsZero() {
		b.add("at >= $%d", q.from)
	}
	if !q.to.IsZero() {
		b.add("at <= $%d", q.to)
	}
	if q.actor != "" {
		b.add("actor = $%d", q.actor)
	}
	if q.action != "" {
		b.add("action = $%d", q.action)
	}
	if q.resource != "" {
		b.add("resource = $%d", q.resource)
	}
	if q.ruleID > 0 {
		b.add("resource = $%d", strconv.FormatInt(q.ruleID, 10))
		b.conds = append(b.conds, "action LIKE 'rule.%'")
	}
	if q.policyID > 0 {
		b.add("resource = $%d", strconv.FormatInt(q.policyID, 10))
		b.conds = append(b.conds, "action LIKE 'policy.%'")
	}
	where := strings.Join(b.conds, " AND ")
	if cursor != nil {
		b.args = append(b.args, cursor.at, cursor.id)
		where += fmt.Sprintf(" AND (at,id) < ($%d,$%d)", len(b.args)-1, len(b.args))
	}
	b.args = append(b.args, limit+1)
	return where, b.args
}

// listAudit serves the filtered, cursor-paginated administrative audit view.
func (a *App) listAudit(w http.ResponseWriter, r *http.Request, _ identity) error {
	query, e := strictQueryValues(r)
	if e != nil {
		return e
	}
	q, e := parseAuditQuery(query)
	if e != nil {
		return e
	}
	limit, e := parseLimit(r, auditPageSizeMax)
	if e != nil {
		return e
	}
	cursor, hasCursor, e := parseCursorParam(r)
	if e != nil {
		return e
	}
	var cursorPtr *pageCursor
	if hasCursor {
		cursorPtr = &cursor
	}
	where, args := auditWhere(q, cursorPtr, limit)
	sql := "SELECT coalesce(jsonb_agg(t),'[]'::jsonb) FROM (SELECT * FROM audit_events WHERE " + where + " ORDER BY at DESC, id DESC LIMIT $" + itoa(int64(len(args))) + ") t"
	rows, e := a.queryRawRows(r.Context(), sql, args...)
	if e != nil {
		return e
	}
	rows, next, e := trimPage(rows, limit)
	if e != nil {
		return e
	}
	return writePagePayload(w, rows, next)
}

// accessLogExportColumns is the explicit export column set: the same metadata
// the listing shows, and nothing from retained request evidence.
const accessLogExportColumns = "id,at,site_id,site_name,host,method,path_class,status,blocked,response_source,listener,peer,request_id,policy_id,policy_revision,policy_name,duration_ms,upstream_us,observed_country,region_code,rule_results,signals,client_fingerprint,replica,sequence,api_contract_violations"

const accessExportHeader = "id,at,site_id,site_name,host,method,path_class,status,blocked,response_source,listener,client_ip,request_id,policy_id,policy_revision,policy_name,duration_ms,upstream_us,observed_country,region_code,rule_ids,signals,client_fingerprint,replica,sequence,api_contract_violations"

// csvNeutralize prefixes a cell that spreadsheet applications would otherwise
// interpret as a live formula. Request-derived text (host, method, path_class,
// names) can carry attacker-chosen leading characters, and an investigator
// opening a forensic export must not execute traffic-controlled formulas.
func csvNeutralize(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// accessExportRow is one bounded export row, scanned before any byte of the
// export is sent.
type accessExportRow struct {
	id, siteID, policyID, policyRevision, duration, upstream             int64
	at                                                                   time.Time
	status                                                               int
	blocked                                                              bool
	siteName, host, method, pathClass, source, listener, peer, requestID string
	policyName, country, region, fingerprint, replica                    string
	sequence                                                             int64
	ruleResults, signalsJSON, violationsJSON                             []byte
}

// accessExportRequest is one validated export query: its format, the shared
// filter's WHERE fragment and arguments, and the row ordering.
type accessExportRequest struct {
	format string
	where  string
	args   []any
	order  string
}

// parseAccessExportFormat validates the export-only parameters and returns the
// requested format, defaulting to csv.
func parseAccessExportFormat(r *http.Request) (string, error) {
	// The whole query must be representable before this route strips its own
	// parameter: the rewrite below re-encodes the parsed map, which would
	// make an unrepresentable pair disappear before the shared strict reader
	// in parseAccessLogQuery could refuse it.
	if _, e := strictQueryValues(r); e != nil {
		return "", e
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		return "", invalid("format must be csv or json")
	}
	if r.URL.Query().Get("cursor") != "" {
		return "", invalid("export does not accept a cursor; it returns the whole filtered window")
	}
	if r.URL.Query().Get("limit") != "" {
		return "", invalid("export does not accept a limit; the window is bounded by the row cap")
	}
	return format, nil
}

// parseAccessExportRequest validates one export query and builds its bounded
// filter and ordering.
func parseAccessExportRequest(r *http.Request) (accessExportRequest, error) {
	var req accessExportRequest
	format, e := parseAccessExportFormat(r)
	if e != nil {
		return req, e
	}
	// The export route owns "format"; parseAccessLogQuery must not accept it
	// on the listing route (strict-400 doctrine), so strip it before parsing.
	query := r.URL.Query()
	query.Del("format")
	r.URL.RawQuery = query.Encode()
	q, e := parseAccessLogQuery(r)
	if e != nil {
		return req, e
	}
	req.format = format
	req.where, req.args = q.where()
	// An after_id window is the forward listing: oldest first in ascending
	// row-id order, the same order the listing endpoint returns it in.
	req.order = "at DESC, id DESC"
	if q.hasAfterID {
		req.order = "id ASC"
	}
	return req, nil
}

// countAccessExportRows counts the filtered export window before it is fetched.
func (a *App) countAccessExportRows(ctx context.Context, where string, args []any) (int64, error) {
	var count int64
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE "+where, args...).Scan(&count); e != nil {
		return 0, e
	}
	return count, nil
}

// scanAccessExportRows scans the whole bounded window into memory.
func scanAccessExportRows(rows pgx.Rows) ([]accessExportRow, error) {
	window := []accessExportRow{}
	for rows.Next() {
		var row accessExportRow
		if e := rows.Scan(&row.id, &row.at, &row.siteID, &row.siteName, &row.host, &row.method, &row.pathClass, &row.status, &row.blocked, &row.source, &row.listener, &row.peer, &row.requestID, &row.policyID, &row.policyRevision, &row.policyName, &row.duration, &row.upstream, &row.country, &row.region, &row.ruleResults, &row.signalsJSON, &row.fingerprint, &row.replica, &row.sequence, &row.violationsJSON); e != nil {
			return nil, e
		}
		window = append(window, row)
	}
	if e := rows.Err(); e != nil {
		return nil, e
	}
	return window, nil
}

// accessCSVRecord formats one export row as CSV cells, neutralizing
// request-derived text that a spreadsheet would evaluate as a formula.
func accessCSVRecord(row accessExportRow) []string {
	ruleIDs := []string{}
	var results []RuleResult
	if json.Unmarshal(row.ruleResults, &results) == nil {
		for _, result := range results {
			ruleIDs = append(ruleIDs, strconv.FormatInt(result.RuleID, 10))
		}
	}
	signals := []string{}
	var parsed []string
	if json.Unmarshal(row.signalsJSON, &parsed) == nil {
		signals = parsed
	}
	return []string{
		strconv.FormatInt(row.id, 10), row.at.UTC().Format(time.RFC3339Nano), strconv.FormatInt(row.siteID, 10), csvNeutralize(row.siteName), csvNeutralize(row.host), csvNeutralize(row.method), csvNeutralize(row.pathClass),
		strconv.Itoa(row.status), strconv.FormatBool(row.blocked), csvNeutralize(row.source), csvNeutralize(row.listener), csvNeutralize(row.peer), csvNeutralize(row.requestID), strconv.FormatInt(row.policyID, 10), strconv.FormatInt(row.policyRevision, 10), csvNeutralize(row.policyName),
		strconv.FormatInt(row.duration, 10), strconv.FormatInt(row.upstream, 10), csvNeutralize(row.country), csvNeutralize(row.region), csvNeutralize(strings.Join(ruleIDs, ";")), csvNeutralize(strings.Join(signals, ";")), csvNeutralize(row.fingerprint),
		csvNeutralize(row.replica), strconv.FormatInt(row.sequence, 10), csvNeutralize(string(row.violationsJSON)),
	}
}

// writeAccessCSV streams the scanned window as a CSV attachment.
func writeAccessCSV(w http.ResponseWriter, window []accessExportRow) error {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="access-logs.csv"`)
	w.WriteHeader(200)
	csvOut := csv.NewWriter(w)
	if e := csvOut.Write(strings.Split(accessExportHeader, ",")); e != nil {
		return e
	}
	for _, row := range window {
		if e := csvOut.Write(accessCSVRecord(row)); e != nil {
			return e
		}
	}
	csvOut.Flush()
	return csvOut.Error()
}

// exportAccessJSON answers the export as a JSON document.
func (a *App) exportAccessJSON(w http.ResponseWriter, r *http.Request, req accessExportRequest) error {
	sql := "SELECT coalesce(jsonb_agg(t),'[]'::jsonb) FROM (SELECT " + accessLogExportColumns + " FROM access_logs WHERE " + req.where + " ORDER BY " + req.order + " LIMIT " + strconv.FormatInt(accessExportRowCap+1, 10) + ") t"
	var raw []byte
	if e := a.db.QueryRow(r.Context(), sql, req.args...).Scan(&raw); e != nil {
		return e
	}
	var window []json.RawMessage
	if e := json.Unmarshal(raw, &window); e != nil {
		return e
	}
	if int64(len(window)) > accessExportRowCap {
		return apiError{409, fmt.Sprintf("export window grew past the %d-row cap between count and fetch; narrow the filters and retry", accessExportRowCap)}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="access-logs.json"`)
	w.WriteHeader(200)
	if _, e := w.Write(raw); e != nil {
		return e
	}
	return nil
}

// exportAccessCSV answers the export as a bounded CSV attachment.
func (a *App) exportAccessCSV(w http.ResponseWriter, r *http.Request, req accessExportRequest) error {
	rows, e := a.db.Query(r.Context(), "SELECT "+accessLogExportColumns+" FROM access_logs WHERE "+req.where+" ORDER BY "+req.order+" LIMIT "+strconv.FormatInt(accessExportRowCap+1, 10), req.args...)
	if e != nil {
		return e
	}
	defer rows.Close()
	// Scan the whole bounded window first so a growth past the cap between
	// count and fetch is rejected before a single byte of the export is sent.
	window, e := scanAccessExportRows(rows)
	if e != nil {
		return e
	}
	if int64(len(window)) > accessExportRowCap {
		return apiError{409, fmt.Sprintf("export window grew past the %d-row cap between count and fetch; narrow the filters and retry", accessExportRowCap)}
	}
	return writeAccessCSV(w, window)
}

// exportAccessLogs serves a bounded CSV or JSON export of one filtered window.
// The window is counted first; anything over the row cap is rejected so an
// export is never silently truncated. The fetch itself is also bounded by the
// cap: rows inserted between the count and the fetch cannot push the export
// past the cap.
func (a *App) exportAccessLogs(w http.ResponseWriter, r *http.Request, _ identity) error {
	req, e := parseAccessExportRequest(r)
	if e != nil {
		return e
	}
	count, e := a.countAccessExportRows(r.Context(), req.where, req.args)
	if e != nil {
		return e
	}
	if count > accessExportRowCap {
		return apiError{409, fmt.Sprintf("export window has %d rows, over the %d-row cap; narrow the filters (from/to, site, client IP) and retry", count, accessExportRowCap)}
	}
	if req.format == "json" {
		return a.exportAccessJSON(w, r, req)
	}
	return a.exportAccessCSV(w, r, req)
}

// parseAuditObjectFilter reads an optional positive object id filter for the
// audit listing (#557). An empty value means the filter is absent.
func parseAuditObjectFilter(raw, name string) (int64, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, nil
	}
	id, e := strconv.ParseInt(value, 10, 64)
	if e != nil || id < 1 {
		return 0, invalid("invalid " + name)
	}
	return id, nil
}

// accessLogQueryFromInput translates an agent tool input object into the query
// string for GET /api/access-logs. Only the documented filter keys are
// accepted; the endpoint re-validates every value.
func accessLogQueryFromInput(input json.RawMessage) (string, error) {
	if len(input) == 0 {
		return "", nil
	}
	var filters map[string]any
	if e := json.Unmarshal(input, &filters); e != nil {
		return "", refused("input must be a filter object", refusalProblem{Code: codeInvalidType, Field: "input", Hint: "pass the filters as one JSON object"})
	}
	allowed := map[string]bool{"site_id": true, "blocked": true, "status": true, "rule_id": true, "request_id": true, "host": true, "client_ip": true, "policy_id": true, "path_class": true, "min_risk_tier": true, "from": true, "to": true, "limit": true, "cursor": true,
		"country": true, "source": true, "kind": true, "result": true, "q": true, "method": true, "after_id": true}
	allowedList := sortedSetKeys(allowed)
	values := url.Values{}
	for key, value := range filters {
		if !allowed[key] {
			return "", refused(fmt.Sprintf("unknown filter %q", key), refusalProblem{Code: codeUnknownField, Field: "input." + key, Allowed: allowedList, Hint: "remove the unknown filter; accepted filters: " + strings.Join(allowedList, ", ")})
		}
		switch typed := value.(type) {
		case string:
			values.Set(key, typed)
		case bool:
			values.Set(key, strconv.FormatBool(typed))
		case float64:
			values.Set(key, strconv.FormatInt(int64(typed), 10))
		default:
			return "", refused(fmt.Sprintf("filter %q must be a string, number or boolean", key), refusalProblem{Code: codeInvalidType, Field: "input." + key, Hint: "provide a string, number or boolean"})
		}
	}
	if len(values) == 0 {
		return "", nil
	}
	return "?" + values.Encode(), nil
}
