package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// accessLogRequest builds an access-log listing request with the raw query
// string set verbatim, so refusals may include unencoded filter values.
func accessLogRequest(query string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/access-logs", nil)
	r.URL.RawQuery = query
	return r
}

// parseAccessLogQuery turns every documented filter into its typed field.
func TestParseAccessLogQueryFilters(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/access-logs?site_id=7&client_ip=198.51.100.0/25&blocked=true&status=403&rule_id=942100&policy_id=5&request_id=req-1&host=a.example.com&path_class=/login&min_risk_tier=challenge&method=post&after_id=12&country=us&source=internet&result=blocked&q=chair&from=2026-01-01T00:00:00Z&to=2026-01-01T01:00:00Z", nil)
	q, err := parseAccessLogQuery(r)
	if err != nil {
		t.Fatalf("parseAccessLogQuery: %v", err)
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	if !q.from.Equal(from) || !q.to.Equal(to) {
		t.Fatalf("window = %v..%v, want %v..%v", q.from, q.to, from, to)
	}
	if q.siteID != 7 || q.clientPrefix.String() != "198.51.100.0/25" {
		t.Fatalf("site/client = %d/%v", q.siteID, q.clientPrefix)
	}
	if q.blocked == nil || !*q.blocked || q.status != 403 || q.ruleID != 942100 || q.policyID != 5 {
		t.Fatalf("row filters = %v/%d/%d/%d", q.blocked, q.status, q.ruleID, q.policyID)
	}
	if q.requestID != "req-1" || q.host != "a.example.com" || q.pathClass != "/login" {
		t.Fatalf("text filters = %q/%q/%q", q.requestID, q.host, q.pathClass)
	}
	if q.minRiskTier != "challenge" || q.method != "POST" || !q.hasAfterID || q.afterID != 12 {
		t.Fatalf("trailing filters = %q/%q/%v/%d", q.minRiskTier, q.method, q.hasAfterID, q.afterID)
	}
	if q.country != "US" || q.source != "internet" || q.result != "blocked" || q.search != "chair" {
		t.Fatalf("shared filters = %q/%q/%q/%q", q.country, q.source, q.result, q.search)
	}
}

// Each invalid access-log filter is refused with its own sentence, in the
// order the endpoint has always reported the first invalid value.
func TestParseAccessLogQueryRefusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		query string
		want  string
	}{
		{"mystery_filter=1", "unknown filter mystery_filter"},
		{"from=banana", "from must be an RFC3339 timestamp"},
		{"to=banana", "to must be an RFC3339 timestamp"},
		{"from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z", "to must not be before from"},
		{"site_id=abc", "site_id must be a positive integer"},
		{"client_ip=not-an-ip", "client_ip must be an IP address or CIDR"},
		{"blocked=maybe", "blocked must be true or false"},
		{"status=99", "status must be an HTTP status between 100 and 599"},
		{"rule_id=0", "rule_id must be a positive integer"},
		{"policy_id=-2", "policy_id must be a positive integer"},
		{"min_risk_tier=quarantine", "min_risk_tier must be log, challenge, block or long_block"},
		{"method=ge t", "method must be letters, with '-' or '_' after the first"},
		{"after_id=1.5", "after_id must be a non-negative integer"},
		{"host=" + strings.Repeat("a", accessFilterTextMax+1), "host is too long"},
	}
	for _, tc := range cases {
		_, err := parseAccessLogQuery(accessLogRequest(tc.query))
		if err == nil || err.Error() != tc.want {
			t.Fatalf("%s: error = %v, want %q", tc.query, err, tc.want)
		}
	}
}

// An access-log page refuses the after_id and cursor combination that parse
// each validate on their own.
func TestParseAccessPageRequestRefusesCursorWithAfterID(t *testing.T) {
	t.Parallel()
	cursor := encodePageCursor(pageCursor{at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), id: 5})
	_, err := parseAccessPageRequest(accessLogRequest("after_id=12&cursor=" + cursor))
	if err == nil || err.Error() != "after_id and cursor cannot be combined" {
		t.Fatalf("error = %v, want the after_id and cursor refusal", err)
	}
}

// The filter WHERE builder keeps the original predicate order and parameter
// numbering across every access-log filter.
func TestAccessLogQueryWhereBuildsPredicates(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	blocked := true
	q := accessLogQuery{
		from: from, to: to, blocked: &blocked, status: 403, requestID: "req-1",
		host: "a.example.com", policyID: 5, pathClass: "/login", minRiskTier: "block",
		method: "POST", afterID: 12, hasAfterID: true,
	}
	where, args := q.where()
	want := "true AND (true) AND at >= $1 AND at <= $2 AND blocked = $3 AND status = $4 AND request_id = $5 AND host = $6 AND policy_id = $7 AND path_class = $8 AND signals ?| $9 AND method = $10 AND id > $11"
	if where != want {
		t.Fatalf("where = %s\nwant    %s", where, want)
	}
	if len(args) != 11 {
		t.Fatalf("args = %d, want 11", len(args))
	}
	if got, ok := args[0].(time.Time); !ok || !got.Equal(from) {
		t.Fatalf("args[0] = %v, want from", args[0])
	}
	if got, ok := args[2].(bool); !ok || !got {
		t.Fatalf("args[2] = %v, want true", args[2])
	}
	if got, ok := args[8].([]string); !ok || len(got) != 1 || got[0] != "risk_block" {
		t.Fatalf("args[8] = %v, want the block tier ladder", args[8])
	}
	if got, ok := args[10].(int64); !ok || got != 12 {
		t.Fatalf("args[10] = %v, want 12", args[10])
	}
	emptyWhere, emptyArgs := (accessLogQuery{}).where()
	if emptyWhere != "true AND (true)" || len(emptyArgs) != 0 {
		t.Fatalf("empty filter = %q with %d args", emptyWhere, len(emptyArgs))
	}
}

// The audit query parser trims text filters and refuses unknown, inverted and
// oversized filters.
func TestParseAuditQueryFilters(t *testing.T) {
	t.Parallel()
	query := url.Values{
		"from": {"2026-01-01T00:00:00Z"}, "to": {"2026-01-01T01:00:00Z"},
		"actor": {" admin "}, "action": {" rule.save "}, "resource": {" 12 "},
		"rule_id": {"12"}, "policy_id": {"7"},
	}
	q, err := parseAuditQuery(query)
	if err != nil {
		t.Fatalf("parseAuditQuery: %v", err)
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	if !q.from.Equal(from) || !q.to.Equal(to) {
		t.Fatalf("window = %v..%v", q.from, q.to)
	}
	if q.actor != "admin" || q.action != "rule.save" || q.resource != "12" || q.ruleID != 12 || q.policyID != 7 {
		t.Fatalf("filters = %+v", q)
	}
	refusals := []struct {
		query url.Values
		want  string
	}{
		{url.Values{"mystery": {"1"}}, "unknown filter mystery"},
		{url.Values{"from": {"2026-01-02T00:00:00Z"}, "to": {"2026-01-01T00:00:00Z"}}, "to must not be before from"},
		{url.Values{"actor": {strings.Repeat("a", accessFilterTextMax+1)}}, "filter value is too long"},
		{url.Values{"rule_id": {"abc"}}, "invalid rule_id"},
	}
	for _, tc := range refusals {
		if _, err := parseAuditQuery(tc.query); err == nil || err.Error() != tc.want {
			t.Fatalf("%v: error = %v, want %q", tc.query, err, tc.want)
		}
	}
}

// The audit WHERE builder keeps the object-filter pairs, the keyset cursor and
// the lookahead bound in their original order.
func TestAuditWhereBuildsPredicates(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := time.Date(2026, 1, 1, 0, 30, 0, 0, time.UTC)
	q := auditQuery{from: from, actor: "admin", ruleID: 12, policyID: 7}
	where, args := auditWhere(q, &pageCursor{at: at, id: 40}, 25)
	want := "true AND at >= $1 AND actor = $2 AND resource = $3 AND action LIKE 'rule.%' AND resource = $4 AND action LIKE 'policy.%' AND (at,id) < ($5,$6)"
	if where != want {
		t.Fatalf("where = %s\nwant    %s", where, want)
	}
	if len(args) != 7 {
		t.Fatalf("args = %d, want 7", len(args))
	}
	if args[2] != "12" || args[3] != "7" {
		t.Fatalf("object args = %v/%v, want 12/7", args[2], args[3])
	}
	if got, ok := args[5].(int64); !ok || got != 40 {
		t.Fatalf("cursor id arg = %v, want 40", args[5])
	}
	if got, ok := args[6].(int); !ok || got != 26 {
		t.Fatalf("lookahead arg = %v, want 26", args[6])
	}
	plainWhere, plainArgs := auditWhere(auditQuery{}, nil, 10)
	if plainWhere != "true" || len(plainArgs) != 1 || plainArgs[0] != 11 {
		t.Fatalf("plain audit filter = %q args %v", plainWhere, plainArgs)
	}
}

// The export request parses its format, validates the export-only parameters
// and strips format before the shared access-log parser sees it.
func TestParseAccessExportRequest(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/api/access-logs/export?site_id=3&status=200", nil)
	req, err := parseAccessExportRequest(r)
	if err != nil {
		t.Fatalf("parseAccessExportRequest: %v", err)
	}
	if req.format != "csv" || req.order != "at DESC, id DESC" {
		t.Fatalf("request = %+v, want csv newest-first", req)
	}
	if !strings.Contains(req.where, "access_logs.site_id = $1") || !strings.Contains(req.where, "status = $2") {
		t.Fatalf("where = %s", req.where)
	}
	if strings.Contains(r.URL.RawQuery, "format") {
		t.Fatalf("format parameter was not stripped: %s", r.URL.RawQuery)
	}
	// An after_id window is ordered oldest first, and format=json is honoured.
	r = httptest.NewRequestWithContext(context.Background(), "GET", "/api/access-logs/export?format=json&after_id=5", nil)
	req, err = parseAccessExportRequest(r)
	if err != nil {
		t.Fatalf("parseAccessExportRequest json: %v", err)
	}
	if req.format != "json" || req.order != "id ASC" {
		t.Fatalf("request = %+v, want json forward order", req)
	}
	refusals := []struct {
		query string
		want  string
	}{
		{"format=xml", "format must be csv or json"},
		{"cursor=AAAA", "export does not accept a cursor; it returns the whole filtered window"},
		{"limit=10", "export does not accept a limit; the window is bounded by the row cap"},
		{"format=csv&client_ip=bogus", "client_ip must be an IP address or CIDR"},
	}
	for _, tc := range refusals {
		r = httptest.NewRequestWithContext(context.Background(), "GET", "/api/access-logs/export?"+tc.query, nil)
		if _, err := parseAccessExportRequest(r); err == nil || err.Error() != tc.want {
			t.Fatalf("%s: error = %v, want %q", tc.query, err, tc.want)
		}
	}
}

// oneExportTestRow is a complete export row for the CSV formatting tests.
func oneExportTestRow() accessExportRow {
	return accessExportRow{
		id: 9, at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), siteID: 2,
		siteName: "=cmd|' /C calc'!A0", host: "\t=HYPERLINK(\"http://evil.example\")", method: "GET",
		pathClass: "/login", status: 403, blocked: true, source: "waf", listener: "https",
		peer: "198.51.100.7", requestID: "req-1", policyID: 5, policyRevision: 2, policyName: "P",
		duration: 4, upstream: 0, country: "US", region: "CA", fingerprint: "fp", replica: "r1",
		sequence: 3, ruleResults: []byte(`[{"rule_id":942100},{"rule_id":942101}]`),
		signalsJSON: []byte(`["risk_block","client_rate"]`), violationsJSON: []byte(`["x"]`),
	}
}

// The CSV record joins rule ids and signals and neutralizes every formula
// starter in request-derived cells.
func TestAccessCSVRecordNeutralizesAndJoins(t *testing.T) {
	t.Parallel()
	record := accessCSVRecord(oneExportTestRow())
	if len(record) != len(strings.Split(accessExportHeader, ",")) {
		t.Fatalf("record has %d cells, header has %d", len(record), len(strings.Split(accessExportHeader, ",")))
	}
	if record[3] != "'=cmd|' /C calc'!A0" {
		t.Fatalf("site_name cell = %q", record[3])
	}
	if record[4] != "'\t=HYPERLINK(\"http://evil.example\")" {
		t.Fatalf("host cell = %q", record[4])
	}
	if record[20] != "942100;942101" || record[21] != "risk_block;client_rate" {
		t.Fatalf("join cells = %q / %q", record[20], record[21])
	}
	if record[25] != `["x"]` {
		t.Fatalf("violations cell = %q", record[25])
	}
	// Unparseable evidence JSON falls back to empty joined cells, never an error.
	empty := accessExportRow{}
	emptyRecord := accessCSVRecord(empty)
	if emptyRecord[20] != "" || emptyRecord[21] != "" {
		t.Fatalf("empty joins = %q / %q", emptyRecord[20], emptyRecord[21])
	}
}

// The CSV writer answers the attachment headers and one line per window row.
func TestWriteAccessCSVOutputsAttachment(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	if err := writeAccessCSV(rec, []accessExportRow{oneExportTestRow()}); err != nil {
		t.Fatalf("writeAccessCSV: %v", err)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Fatalf("content type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="access-logs.csv"` {
		t.Fatalf("content disposition = %q", cd)
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("csv lines = %d, want header + 1 row", len(lines))
	}
	if lines[0] != accessExportHeader {
		t.Fatalf("header line = %q", lines[0])
	}
}
