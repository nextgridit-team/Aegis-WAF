package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Used only by management/evidence queries, never routing or inspection.
const evidenceRetentionWindowSQL = "(SELECT make_interval(hours=>retention_hours) FROM log_settings WHERE id)"

// TrafficSettings selects which traffic fields are captured, which are redacted and
// the sampling limits. Capture is disabled by default. Field values require a
// per-site allowlist.
type TrafficSettings struct {
	SecurityEventsDisabled bool     `json:"security_events_disabled"`
	SecuritySamples        bool     `json:"security_samples"`
	RedactPatterns         []string `json:"redact_patterns,omitempty"`
	Enabled                bool     `json:"enabled"`
	CapturePath            bool     `json:"capture_path"`
	QueryKeys              []string `json:"query_keys"`
	HeaderKeys             []string `json:"header_keys"`
	JSONBodyKeys           []string `json:"json_body_keys"`
	SampleEvery            int      `json:"sample_every"`
	MaxPerMinute           int      `json:"max_per_minute"`
	RetentionHours         int      `json:"retention_hours"`
}
type captureBudget struct {
	mu          sync.Mutex
	window      int64
	seen, count int
}
type capturePolicy struct {
	redactors []*regexp.Regexp
	Settings  TrafficSettings
	budget    *captureBudget
}

// TrafficEvidence is the stored record of one captured request and its rule results.
type TrafficEvidence struct {
	SchemaVersion int             `json:"schema_version"`
	Facts         map[string]Fact `json:"facts"`
	ContentType   string          `json:"content_type,omitempty"`
	BodyLength    int64           `json:"body_length"`
	Results       []RuleResult    `json:"rule_results"`
}
type evidenceEvent struct {
	id          string
	at, expires time.Time
	site        int64
	data        []byte
}

func validateTrafficSettings(s TrafficSettings) error {
	if len(s.RedactPatterns) > 8 {
		return errors.New("at most eight evidence redaction patterns")
	}
	for _, pattern := range s.RedactPatterns {
		if len(pattern) == 0 || len(pattern) > 256 {
			return errors.New("redaction patterns must be 1–256 bytes")
		}
		if _, e := regexp.Compile(pattern); e != nil {
			return errors.New("invalid evidence redaction pattern")
		}
	}
	if s.QueryKeys == nil || s.HeaderKeys == nil || s.JSONBodyKeys == nil {
		return errors.New("capture allowlists must be arrays; use [] for empty lists")
	}
	if s.SampleEvery < 1 || s.SampleEvery > 10000 {
		return errors.New("sample_every must be 1–10000")
	}
	if s.MaxPerMinute < 1 || s.MaxPerMinute > 600 {
		return errors.New("max_per_minute must be 1–600 per replica")
	}
	if s.RetentionHours < 1 || s.RetentionHours > 168 {
		return errors.New("retention_hours must be 1–168")
	}
	for _, set := range []struct {
		field string
		keys  []string
	}{{"query", s.QueryKeys}, {"header", s.HeaderKeys}, {"json_body", s.JSONBodyKeys}} {
		if len(set.keys) > 4 {
			return errors.New("at most four keys per field type may be captured")
		}
		seen := map[string]bool{}
		for _, key := range set.keys {
			if e := validSelector(set.field, key); e != nil {
				return e
			}
			id := factKey(set.field, key)
			if seen[id] {
				return errors.New("duplicate capture key")
			}
			seen[id] = true
		}
	}
	return nil
}
func (p *capturePolicy) permit(now time.Time) bool {
	if p == nil || !p.Settings.Enabled {
		return false
	}
	b := p.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	minute := now.Unix() / 60
	if b.window != minute {
		b.window = minute
		b.seen = 0
		b.count = 0
	}
	b.seen++
	if b.seen%p.Settings.SampleEvery != 0 || b.count >= p.Settings.MaxPerMinute {
		return false
	}
	b.count++
	return true
}

var valueSecrets = regexp.MustCompile(`(?i)(?:bearer|basic)[ \t]+[a-z0-9._~+/=-]+|eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+|(?:AKIA|ASIA)[A-Z0-9]{16}|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,}`)
var opaqueSegment = regexp.MustCompile(`^[A-Za-z0-9_=-]{24,}$|^[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}$|^[0-9]{4,}$`)
var pathEmail = regexp.MustCompile(`^[^ /@]+@[^ /@]+\.[^ /@]+$`)

func redactPath(path string) (string, bool) {
	parts := strings.Split(path, "/")
	redacted := false
	previousSensitive := false
	for i, part := range parts {
		if previousSensitive || opaqueSegment.MatchString(part) || pathEmail.MatchString(part) {
			parts[i] = "[redacted]"
			redacted = true
		}
		previousSensitive = sensitiveKey(part) || strings.EqualFold(part, "reset") || strings.EqualFold(part, "verify") || strings.EqualFold(part, "verification")
	}
	joined := strings.Join(parts, "/")
	if len(joined) > 1024 {
		joined = truncateUTF8(joined, 1024)
		redacted = true
	}
	return joined, redacted
}
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s
}

// hostField renders the host stored on an access row. requestHost's
// strings.ToLower happens to rewrite invalid UTF-8 to U+FFFD, but that repair
// is a side effect of case folding and NUL is valid UTF-8, so NUL survives it
// unannounced. Either byte sequence fails the access_logs CopyFrom inside
// storeAccessBatch (SQLSTATE 22021, invalid byte sequence for encoding
// "UTF8") and takes the batch's sibling rows down with it. Every wire path
// rejects such a Host today, so this is defence in depth: repair the bytes
// explicitly here (#82) rather than relying on a second-order property of
// ToLower. The result is capped at 253 bytes — the shared host-field budget
// every access path stores through, including application_access_runtime.
// Rows written before the cap can exceed it (the column is text, so there is
// no failure class): they are left as-is, reads impose no length, and no new
// write reproduces them.
func hostField(raw string) string {
	h := strings.ReplaceAll(requestHost(raw), "\x00", "")
	return truncateUTF8(strings.ToValidUTF8(h, "\ufffd"), 253)
}

// pathFactRewrittenState marks a captured path fact whose stored text is not
// the path the request carried: capture strips NUL and the jsonb write
// replaces invalid UTF-8 with the replacement rune, so the retained value
// names a path the visitor never spelled. It stays readable for an operator,
// but nothing may take it as the recorded request's own path (#1401).
const pathFactRewrittenState = "rewritten"

// pathFactRewritten reports whether a captured path value had bytes
// rewritten before it could be stored: NUL is stripped by capturedFact and
// invalid UTF-8 is replaced on the way into jsonb.
func pathFactRewritten(value string) bool {
	return strings.IndexByte(value, 0) >= 0 || !utf8.ValidString(value)
}

func capturedFact(field string, f Fact) Fact {
	if f.State != "present" {
		return f
	}
	out := Fact{State: "present", Values: []string{}}
	if len(f.Values) > 2 {
		out.State = "truncated"
	}
	for i, v := range f.Values {
		if i == 2 {
			break
		}
		if field == "path" && pathFactRewritten(v) {
			out.State = pathFactRewrittenState
		}
		// NUL is valid UTF-8, but json.Marshal escapes it as \u0000 and
		// PostgreSQL jsonb rejects that escape (SQLSTATE 22P05): one
		// captured value carrying NUL — a %00 path, a percent-decoded
		// query value, a JSON body value — fails the traffic_evidence
		// CopyFrom inside storeAccessBatch's transaction and rolls back
		// the whole access batch with it (#81). Strip it here (path_class
		// replaces it with the replacement rune, #75) so every
		// attacker-influenced byte that reaches the jsonb is NUL-free.
		v = strings.ReplaceAll(v, "\x00", "")
		clean := valueSecrets.ReplaceAllString(v, "[redacted]")
		if clean != v {
			out.State = "redacted"
		}
		if field == "path" {
			var redacted bool
			clean, redacted = redactPath(clean)
			if redacted {
				out.State = "redacted"
			}
		}
		if len(clean) > 192 {
			clean = truncateUTF8(clean, 192)
			if out.State == "present" {
				out.State = "truncated"
			}
		}
		out.Values = append(out.Values, clean)
	}
	return out
}
func (p *capturePolicy) captureFact(field string, f Fact) Fact {
	if f.State != "present" || len(p.redactors) == 0 {
		return capturedFact(field, f)
	}
	clean := Fact{State: f.State, Values: append([]string{}, f.Values...)}
	redacted := false
	for n, value := range clean.Values {
		for _, pattern := range p.redactors {
			if pattern.MatchString(value) {
				clean.Values[n] = "[redacted]"
				redacted = true
				break
			}
		}
	}
	clean = capturedFact(field, clean)
	if redacted {
		clean.State = "redacted"
	}
	return clean
}
func evidenceRedactors(s TrafficSettings) []*regexp.Regexp {
	out := []*regexp.Regexp{}
	for _, pattern := range s.RedactPatterns {
		compiled, e := regexp.Compile(pattern)
		if e == nil {
			out = append(out, compiled)
		}
	}
	return out
}
func (p *capturePolicy) captureAllowed(f *requestFacts, results []RuleResult, now time.Time) *evidenceEvent {
	s := p.Settings
	e := TrafficEvidence{SchemaVersion: 1, Facts: map[string]Fact{}, Results: results, BodyLength: f.request.ContentLength}
	// A malformed Content-Type is optional metadata: leave the recorded type
	// empty instead of storing a partial parse.
	if mediaType, _, parseErr := mime.ParseMediaType(f.request.Header.Get("Content-Type")); parseErr == nil {
		e.ContentType = mediaType
	}
	if len(e.ContentType) > 128 {
		e.ContentType = "[truncated]"
	}
	for _, field := range []string{"method", "client_ip"} {
		e.Facts[factKey(field, "")] = p.captureFact(field, f.get(field, ""))
	}
	// The fingerprint fact exists only for applications that opted in; its
	// absence must not mark every other application's evidence as missing a
	// client fingerprint.
	if fact := f.get("client_fingerprint", ""); fact.State == "present" {
		e.Facts[factKey("client_fingerprint", "")] = p.captureFact("client_fingerprint", fact)
	}
	if s.CapturePath {
		e.Facts[factKey("path", "")] = p.captureFact("path", f.get("path", ""))
	}
	for _, set := range []struct {
		field string
		keys  []string
	}{{"query", s.QueryKeys}, {"header", s.HeaderKeys}, {"json_body", s.JSONBodyKeys}} {
		for _, key := range set.keys {
			e.Facts[factKey(set.field, key)] = p.captureFact(set.field, f.get(set.field, key))
		}
	}
	data, err := json.Marshal(e)
	if err != nil || len(data) > 16384 {
		return nil
	}
	return &evidenceEvent{id: token(), at: now, expires: now.Add(time.Duration(s.RetentionHours) * time.Hour), site: 0, data: data}
}
func evidenceFact(e TrafficEvidence, field, key string) Fact {
	if v, ok := e.Facts[factKey(field, key)]; ok {
		return v
	}
	return Fact{State: "unavailable"}
}

// Lock existing parent sites for this short batch so deletion cannot invalidate
// evidence inserts. Requests from a recently deleted cached route still get
// metadata access logs, but their content samples are discarded.
func (a *App) storeAccessBatch(ctx context.Context, batch []accessEvent) error {
	for n := range batch {
		batch[n].enrich()
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer evidenceRollback(ctx, tx)
	sites := []int64{}
	seen := map[int64]bool{}
	for _, event := range batch {
		if event.evidence != nil && !seen[event.site] {
			seen[event.site] = true
			sites = append(sites, event.site)
		}
	}
	existing := map[int64]bool{}
	if len(sites) > 0 {
		rows, e := tx.Query(ctx, "SELECT id FROM sites WHERE id=ANY($1) ORDER BY id FOR KEY SHARE", sites)
		if e != nil {
			return e
		}
		for rows.Next() {
			var id int64
			if e = rows.Scan(&id); e != nil {
				rows.Close()
				return e
			}
			existing[id] = true
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
	}
	items := make([][]any, len(batch))
	evidenceRows := [][]any{}
	for i, event := range batch {
		results := event.results
		if results == nil {
			results = []RuleResult{}
		}
		resultJSON, marshalErr := json.Marshal(results)
		if marshalErr != nil {
			return marshalErr
		}
		id := ""
		if event.evidence != nil && existing[event.site] {
			ev := event.evidence
			id = ev.id
			evidenceRows = append(evidenceRows, []any{ev.id, ev.at, ev.site, ev.expires, ev.data})
		}
		signalJSON, marshalErr := json.Marshal(event.signals)
		if marshalErr != nil {
			return marshalErr
		}
		if event.signals == nil {
			signalJSON = []byte("[]")
		}
		violationJSON, marshalErr := json.Marshal(event.violations)
		if marshalErr != nil {
			return marshalErr
		}
		if event.violations == nil {
			violationJSON = []byte("[]")
		}
		exemptJSON, marshalErr := json.Marshal(event.exemptions)
		if marshalErr != nil {
			return marshalErr
		}
		if event.exemptions == nil {
			exemptJSON = []byte("[]")
		}
		botJSON, marshalErr := json.Marshal(event.bot)
		if marshalErr != nil {
			return marshalErr
		}
		managedJSON, marshalErr := json.Marshal(event.managed)
		if marshalErr != nil {
			return marshalErr
		}
		networkJSON, marshalErr := json.Marshal(event.network)
		if marshalErr != nil {
			return marshalErr
		}
		websocketJSON := []byte("{}")
		if event.websocket != nil {
			var marshalErr error
			websocketJSON, marshalErr = json.Marshal(event.websocket)
			if marshalErr != nil {
				return marshalErr
			}
		}
		items[i] = []any{event.at, event.site, event.method, event.status, event.duration, event.peer, resultJSON, id, event.country, event.blocked, signalJSON, exemptJSON, event.policyID, event.policyRevision, event.policyName, managedJSON, networkJSON, event.regionCode, event.regionName, event.responseSource, event.listener, event.observedCountry, event.locationSource, event.locationReferenceIP, botJSON, event.requestID, event.host, event.siteName, event.stdoutEmitted, event.pathClass, event.upstreamUS, event.fingerprint, event.replica, event.sequence, violationJSON, liveSourceNetwork(event.peer, event.locationSource), websocketJSON}
	}
	if _, e = tx.CopyFrom(ctx, pgx.Identifier{"access_logs"}, []string{"at", "site_id", "method", "status", "duration_ms", "peer", "rule_results", "event_id", "country", "blocked", "signals", "protection_exemptions", "policy_id", "policy_revision", "policy_name", "managed_signatures", "network_access", "region_code", "region_name", "response_source", "listener", "observed_country", "location_source", "location_reference_ip", "bot", "request_id", "host", "site_name", "stdout_emitted", "path_class", "upstream_us", "client_fingerprint", "replica", "sequence", "api_contract_violations", "source_network", "websocket"}, pgx.CopyFromRows(items)); e != nil {
		return e
	}
	if len(evidenceRows) > 0 {
		if _, e = tx.CopyFrom(ctx, pgx.Identifier{"traffic_evidence"}, []string{"id", "at", "site_id", "expires_at", "data"}, pgx.CopyFromRows(evidenceRows)); e != nil {
			return e
		}
	}
	if e = storeContractTraffic(ctx, tx, batch); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// evidenceRollback aborts an unfinished access batch transaction. A rollback
// after a commit returns ErrTxClosed, which is expected and not logged.
func evidenceRollback(ctx context.Context, tx pgx.Tx) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.Warn("evidence transaction rollback failed", "error", e)
	}
}
