package app

import (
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

// parseAccessLogQuery validates every recognized query parameter. Unknown
// parameters are rejected so a mistyped filter cannot silently widen the view.
func parseAccessLogQuery(r *http.Request) (accessLogQuery, error) {
	var q accessLogQuery
	query, e := strictQueryValues(r)
	if e != nil {
		return q, e
	}
	for name := range query {
		switch name {
		case "from", "to", "site_id", "client_ip", "blocked", "status", "rule_id", "request_id", "host", "policy_id", "path_class", "min_risk_tier", "limit", "cursor",
			"country", "source", "kind", "result", "q", "method", "after_id":
		default:
			return q, invalid("unknown filter " + name)
		}
	}
	shared, e := parseLiveFilter(query)
	if e != nil {
		return q, e
	}
	q.country, q.source, q.kind, q.result, q.search = shared.country, shared.source, shared.kind, shared.result, shared.q
	if v := query.Get("from"); v != "" {
		t, e := parseTimestamp("from", v)
		if e != nil {
			return q, e
		}
		q.from = t
	}
	if v := query.Get("to"); v != "" {
		t, e := parseTimestamp("to", v)
		if e != nil {
			return q, e
		}
		q.to = t
	}
	if !q.from.IsZero() && !q.to.IsZero() && q.to.Before(q.from) {
		return q, invalid("to must not be before from")
	}
	if v := query.Get("site_id"); v != "" {
		id, e := strconv.ParseInt(v, 10, 64)
		if e != nil || id < 1 {
			return q, invalid("site_id must be a positive integer")
		}
		q.siteID = id
	}
	if v := query.Get("client_ip"); v != "" {
		if len(v) > accessFilterTextMax {
			return q, invalid("client_ip is too long")
		}
		prefix, e := parseClientFilter(v)
		if e != nil {
			return q, e
		}
		q.clientPrefix = prefix
	}
	if v := query.Get("blocked"); v != "" {
		if v != "true" && v != "false" {
			return q, invalid("blocked must be true or false")
		}
		blocked := v == "true"
		q.blocked = &blocked
	}
	if v := query.Get("status"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 100 || n > 599 {
			return q, invalid("status must be an HTTP status between 100 and 599")
		}
		q.status = n
	}
	if v := query.Get("rule_id"); v != "" {
		id, e := strconv.ParseInt(v, 10, 64)
		if e != nil || id < 1 {
			return q, invalid("rule_id must be a positive integer")
		}
		q.ruleID = id
	}
	if v := query.Get("policy_id"); v != "" {
		id, e := strconv.ParseInt(v, 10, 64)
		if e != nil || id < 1 {
			return q, invalid("policy_id must be a positive integer")
		}
		q.policyID = id
	}
	for name, target := range map[string]*string{"request_id": &q.requestID, "host": &q.host, "path_class": &q.pathClass} {
		v := strings.TrimSpace(query.Get(name))
		if len(v) > accessFilterTextMax {
			return q, invalid(name + " is too long")
		}
		*target = v
	}
	if v := query.Get("min_risk_tier"); v != "" {
		if _, ok := riskTierSignalLadder(v); !ok {
			return q, invalid("min_risk_tier must be log, challenge, block or long_block")
		}
		q.minRiskTier = v
	}
	if v := strings.TrimSpace(query.Get("method")); v != "" {
		method, e := parseMethodFilter(v)
		if e != nil {
			return q, e
		}
		q.method = method
	}
	if v := strings.TrimSpace(query.Get("after_id")); v != "" {
		id, e := parseAfterID(v)
		if e != nil {
			return q, e
		}
		q.afterID, q.hasAfterID = id, true
	}
	return q, nil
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

// where builds the parameterized WHERE fragment for the filter set. The caller
// supplies the argument slice so listing and export share identical semantics.
func (q accessLogQuery) where(args []any) (string, []any) {
	conds := []string{"true"}
	shared := liveTrafficFilter{
		site: q.siteID, siteSet: q.siteID != 0, client: q.clientPrefix, ruleID: q.ruleID,
		country: q.country, source: q.source, kind: q.kind, result: q.result, q: q.search,
	}
	liveWhere, args := shared.where("access_logs", args)
	conds = append(conds, "("+liveWhere+")")
	add := func(fragment string, value any) {
		args = append(args, value)
		conds = append(conds, fmt.Sprintf(fragment, len(args)))
	}
	if !q.from.IsZero() {
		add("at >= $%d", q.from)
	}
	if !q.to.IsZero() {
		add("at <= $%d", q.to)
	}
	if q.blocked != nil {
		add("blocked = $%d", *q.blocked)
	}
	if q.status != 0 {
		add("status = $%d", q.status)
	}
	if q.requestID != "" {
		add("request_id = $%d", q.requestID)
	}
	if q.host != "" {
		add("host = $%d", q.host)
	}
	if q.policyID != 0 {
		add("policy_id = $%d", q.policyID)
	}
	if q.pathClass != "" {
		add("path_class = $%d", q.pathClass)
	}
	if q.minRiskTier != "" {
		signals, _ := riskTierSignalLadder(q.minRiskTier)
		// Any-of over the tier's signal ladder: a row whose client reached
		// at least this tier carries one of its signals.
		add("signals ?| $%d", signals)
	}
	if q.method != "" {
		add("method = $%d", q.method)
	}
	if q.hasAfterID {
		add("id > $%d", q.afterID)
	}
	return strings.Join(conds, " AND "), args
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

// listAccess serves the filtered, cursor-paginated access-log view.
func (a *App) listAccess(w http.ResponseWriter, r *http.Request, _ identity) error {
	q, e := parseAccessLogQuery(r)
	if e != nil {
		return e
	}
	limit, e := parseLimit(r, accessPageSizeMax)
	if e != nil {
		return e
	}
	cursor, hasCursor, e := parseCursorParam(r)
	if e != nil {
		return e
	}
	if hasCursor && q.hasAfterID {
		return invalid("after_id and cursor cannot be combined")
	}
	where, args := q.where(nil)
	if hasCursor {
		args = append(args, cursor.at, cursor.id)
		where += fmt.Sprintf(" AND (at,id) < ($%d,$%d)", len(args)-1, len(args))
	}
	args = append(args, limit+1)
	// Rows newer than a known row are read forward from that row's id, so a
	// poll repeats nothing; the ordinary listing is newest first.
	order := "at DESC, id DESC"
	if q.hasAfterID {
		order = "id ASC"
	}
	sql := "SELECT coalesce(jsonb_agg(t),'[]'::jsonb) FROM (SELECT *,(" + liveObservedSQL("access_logs") + ") AS observed FROM access_logs WHERE " + where + " ORDER BY " + order + " LIMIT $" + itoa(int64(len(args))) + ") t"
	var raw []byte
	if e := a.db.QueryRow(r.Context(), sql, args...).Scan(&raw); e != nil {
		return e
	}
	var rows []json.RawMessage
	if e := json.Unmarshal(raw, &rows); e != nil {
		return e
	}
	next := ""
	if q.hasAfterID {
		// The next poll passes the greatest returned id as after_id.
		if len(rows) > limit {
			rows = rows[:limit]
		}
	} else if rows, next, e = trimPage(rows, limit); e != nil {
		return e
	}
	names, e := loadAddressNames(r.Context(), a.db)
	if e != nil {
		return e
	}
	for n := range rows {
		annotated, e := names.annotate(rows[n])
		if e != nil {
			return e
		}
		rows[n] = annotated
	}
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

// listAudit serves the filtered, cursor-paginated administrative audit view.
func (a *App) listAudit(w http.ResponseWriter, r *http.Request, _ identity) error {
	query, e := strictQueryValues(r)
	if e != nil {
		return e
	}
	for name := range query {
		switch name {
		case "from", "to", "actor", "action", "resource", "rule_id", "policy_id", "limit", "cursor":
		default:
			return invalid("unknown filter " + name)
		}
	}
	var from, to time.Time
	if v := query.Get("from"); v != "" {
		t, e := parseTimestamp("from", v)
		if e != nil {
			return e
		}
		from = t
	}
	if v := query.Get("to"); v != "" {
		t, e := parseTimestamp("to", v)
		if e != nil {
			return e
		}
		to = t
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		return invalid("to must not be before from")
	}
	actor := strings.TrimSpace(query.Get("actor"))
	action := strings.TrimSpace(query.Get("action"))
	resource := strings.TrimSpace(query.Get("resource"))
	if len(actor) > accessFilterTextMax || len(action) > accessFilterTextMax || len(resource) > accessFilterTextMax {
		return invalid("filter value is too long")
	}
	ruleID, e := parseAuditObjectFilter(query.Get("rule_id"), "rule_id")
	if e != nil {
		return e
	}
	policyID, e := parseAuditObjectFilter(query.Get("policy_id"), "policy_id")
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
	conds := []string{"true"}
	args := []any{}
	add := func(fragment string, value any) {
		args = append(args, value)
		conds = append(conds, fmt.Sprintf(fragment, len(args)))
	}
	if !from.IsZero() {
		add("at >= $%d", from)
	}
	if !to.IsZero() {
		add("at <= $%d", to)
	}
	if actor != "" {
		add("actor = $%d", actor)
	}
	if action != "" {
		add("action = $%d", action)
	}
	if resource != "" {
		add("resource = $%d", resource)
	}
	if ruleID > 0 {
		add("resource = $%d", strconv.FormatInt(ruleID, 10))
		conds = append(conds, "action LIKE 'rule.%'")
	}
	if policyID > 0 {
		add("resource = $%d", strconv.FormatInt(policyID, 10))
		conds = append(conds, "action LIKE 'policy.%'")
	}
	where := strings.Join(conds, " AND ")
	if hasCursor {
		args = append(args, cursor.at, cursor.id)
		where += fmt.Sprintf(" AND (at,id) < ($%d,$%d)", len(args)-1, len(args))
	}
	args = append(args, limit+1)
	sql := "SELECT coalesce(jsonb_agg(t),'[]'::jsonb) FROM (SELECT * FROM audit_events WHERE " + where + " ORDER BY at DESC, id DESC LIMIT $" + itoa(int64(len(args))) + ") t"
	var raw []byte
	if e := a.db.QueryRow(r.Context(), sql, args...).Scan(&raw); e != nil {
		return e
	}
	var rows []json.RawMessage
	if e := json.Unmarshal(raw, &rows); e != nil {
		return e
	}
	rows, next, e := trimPage(rows, limit)
	if e != nil {
		return e
	}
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

// exportAccessLogs serves a bounded CSV or JSON export of one filtered window.
// The window is counted first; anything over the row cap is rejected so an
// export is never silently truncated. The fetch itself is also bounded by the
// cap: rows inserted between the count and the fetch cannot push the export
// past the cap.
func (a *App) exportAccessLogs(w http.ResponseWriter, r *http.Request, _ identity) error {
	// The whole query must be representable before this route strips its own
	// parameter: the rewrite below re-encodes the parsed map, which would
	// make an unrepresentable pair disappear before the shared strict reader
	// in parseAccessLogQuery could refuse it.
	if _, e := strictQueryValues(r); e != nil {
		return e
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		return invalid("format must be csv or json")
	}
	if r.URL.Query().Get("cursor") != "" {
		return invalid("export does not accept a cursor; it returns the whole filtered window")
	}
	if r.URL.Query().Get("limit") != "" {
		return invalid("export does not accept a limit; the window is bounded by the row cap")
	}
	// The export route owns "format"; parseAccessLogQuery must not accept it
	// on the listing route (strict-400 doctrine), so strip it before parsing.
	query := r.URL.Query()
	query.Del("format")
	r.URL.RawQuery = query.Encode()
	q, e := parseAccessLogQuery(r)
	if e != nil {
		return e
	}
	where, args := q.where(nil)
	var count int64
	if e := a.db.QueryRow(r.Context(), "SELECT count(*) FROM access_logs WHERE "+where, args...).Scan(&count); e != nil {
		return e
	}
	if count > accessExportRowCap {
		return apiError{409, fmt.Sprintf("export window has %d rows, over the %d-row cap; narrow the filters (from/to, site, client IP) and retry", count, accessExportRowCap)}
	}
	// An after_id window is the forward listing: oldest first in ascending
	// row-id order, the same order the listing endpoint returns it in.
	order := "at DESC, id DESC"
	if q.hasAfterID {
		order = "id ASC"
	}
	if format == "json" {
		sql := "SELECT coalesce(jsonb_agg(t),'[]'::jsonb) FROM (SELECT " + accessLogExportColumns + " FROM access_logs WHERE " + where + " ORDER BY " + order + " LIMIT " + strconv.FormatInt(accessExportRowCap+1, 10) + ") t"
		var raw []byte
		if e := a.db.QueryRow(r.Context(), sql, args...).Scan(&raw); e != nil {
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
	rows, e := a.db.Query(r.Context(), "SELECT "+accessLogExportColumns+" FROM access_logs WHERE "+where+" ORDER BY "+order+" LIMIT "+strconv.FormatInt(accessExportRowCap+1, 10), args...)
	if e != nil {
		return e
	}
	defer rows.Close()
	// Scan the whole bounded window first so a growth past the cap between
	// count and fetch is rejected before a single byte of the export is sent.
	type exportRow struct {
		id, siteID, policyID, policyRevision, duration, upstream                                          int64
		at                                                                                                time.Time
		status                                                                                            int
		blocked                                                                                           bool
		siteName, host, method, pathClass, source, listener, peer, requestID, policyName, country, region string
		fingerprint                                                                                       string
		replica                                                                                           string
		sequence                                                                                          int64
		ruleResults, signalsJSON                                                                          []byte
		violationsJSON                                                                                    []byte
	}
	window := []exportRow{}
	for rows.Next() {
		var row exportRow
		if e := rows.Scan(&row.id, &row.at, &row.siteID, &row.siteName, &row.host, &row.method, &row.pathClass, &row.status, &row.blocked, &row.source, &row.listener, &row.peer, &row.requestID, &row.policyID, &row.policyRevision, &row.policyName, &row.duration, &row.upstream, &row.country, &row.region, &row.ruleResults, &row.signalsJSON, &row.fingerprint, &row.replica, &row.sequence, &row.violationsJSON); e != nil {
			return e
		}
		window = append(window, row)
	}
	if e := rows.Err(); e != nil {
		return e
	}
	if int64(len(window)) > accessExportRowCap {
		return apiError{409, fmt.Sprintf("export window grew past the %d-row cap between count and fetch; narrow the filters and retry", accessExportRowCap)}
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="access-logs.csv"`)
	w.WriteHeader(200)
	csvOut := csv.NewWriter(w)
	if e := csvOut.Write(strings.Split(accessExportHeader, ",")); e != nil {
		return e
	}
	for _, row := range window {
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
		record := []string{
			strconv.FormatInt(row.id, 10), row.at.UTC().Format(time.RFC3339Nano), strconv.FormatInt(row.siteID, 10), csvNeutralize(row.siteName), csvNeutralize(row.host), csvNeutralize(row.method), csvNeutralize(row.pathClass),
			strconv.Itoa(row.status), strconv.FormatBool(row.blocked), csvNeutralize(row.source), csvNeutralize(row.listener), csvNeutralize(row.peer), csvNeutralize(row.requestID), strconv.FormatInt(row.policyID, 10), strconv.FormatInt(row.policyRevision, 10), csvNeutralize(row.policyName),
			strconv.FormatInt(row.duration, 10), strconv.FormatInt(row.upstream, 10), csvNeutralize(row.country), csvNeutralize(row.region), csvNeutralize(strings.Join(ruleIDs, ";")), csvNeutralize(strings.Join(signals, ";")), csvNeutralize(row.fingerprint),
			csvNeutralize(row.replica), strconv.FormatInt(row.sequence, 10), csvNeutralize(string(row.violationsJSON)),
		}
		if e := csvOut.Write(record); e != nil {
			return e
		}
	}
	csvOut.Flush()
	return csvOut.Error()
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
