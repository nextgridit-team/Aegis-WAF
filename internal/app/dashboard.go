package app

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/oschwald/maxminddb-golang/v2"
)

type connectionKey struct{}
type liveMetrics struct {
	mu          sync.Mutex
	connections map[net.Conn]map[int64]bool
	requests    map[int64]int64
}
type liveCounts struct {
	Connections               int64 `json:"connections"`
	Inflight                  int64 `json:"inflight"`
	ConnectionRefusals        int64 `json:"connection_refusals,omitempty"`
	ConnectionRefusalsTotal   int64 `json:"connection_refusals_total,omitempty"`
	ConnectionRefusalsAddress int64 `json:"connection_refusals_per_address,omitempty"`
	ConnectionRefusalsMemory  int64 `json:"connection_refusals_memory,omitempty"`
}

// ConnectionContext stores the client connection and its TLS state in ctx for later request handling.
func (a *App) ConnectionContext(ctx context.Context, c net.Conn) context.Context {
	ctx = context.WithValue(ctx, connectionKey{}, c)
	if provider, ok := c.(tlsStateProvider); ok {
		ctx = context.WithValue(ctx, connectionTLSKey{}, provider)
	}
	return ctx
}

// ConnectionState tracks connection lifecycle metrics for the management dashboard.
func (a *App) ConnectionState(c net.Conn, state http.ConnState) {
	a.metrics.mu.Lock()
	defer a.metrics.mu.Unlock()
	if a.metrics.connections == nil {
		a.metrics.connections = map[net.Conn]map[int64]bool{}
	}
	if state == http.StateClosed {
		delete(a.metrics.connections, c)
	} else if _, ok := a.metrics.connections[c]; !ok {
		a.metrics.connections[c] = map[int64]bool{}
	}
}
func (m *liveMetrics) begin(r *http.Request, site int64) func() {
	m.mu.Lock()
	if m.requests == nil {
		m.requests = map[int64]int64{}
	}
	m.requests[site]++
	if c, ok := r.Context().Value(connectionKey{}).(net.Conn); ok {
		if sites, exists := m.connections[c]; exists {
			sites[site] = true
		}
	}
	m.mu.Unlock()
	return func() { m.mu.Lock(); m.requests[site]--; m.mu.Unlock() }
}
func (m *liveMetrics) counts() map[int64]liveCounts {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[int64]liveCounts{0: {Connections: int64(len(m.connections))}}
	for _, sites := range m.connections {
		for site := range sites {
			v := out[site]
			v.Connections++
			out[site] = v
		}
	}
	for site, count := range m.requests {
		v := out[site]
		v.Inflight = count
		out[site] = v
		v = out[0]
		v.Inflight += count
		out[0] = v
	}
	return out
}
func (a *App) publishMetrics(ctx context.Context) {
	c, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	counts := a.metrics.counts()
	a.attachConnectionCounts(counts)
	data, err := json.Marshal(counts)
	if err != nil {
		slog.Warn("encoding replica metrics failed", "error", err)
		return
	}
	system, sampleErr := json.Marshal(a.system.sample())
	if sampleErr != nil {
		// The heartbeat still carries the replica counters and counters remain
		// the source of truth; store an empty system sample rather than
		// failing the insert on the NOT NULL jsonb column.
		slog.Warn("encoding replica system metrics failed", "error", sampleErr)
		system = []byte("{}")
	}
	loss := a.loss.snapshot()
	if _, e := a.db.Exec(c, "INSERT INTO replica_metrics(id,at,data,dropped_logs,system,emitted_logs,dropped_queue_full,dropped_database_logs,dropped_crash_recovery) VALUES($1,clock_timestamp(),$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(id) DO UPDATE SET at=excluded.at,data=excluded.data,dropped_logs=excluded.dropped_logs,system=excluded.system,emitted_logs=excluded.emitted_logs,dropped_queue_full=excluded.dropped_queue_full,dropped_database_logs=excluded.dropped_database_logs,dropped_crash_recovery=excluded.dropped_crash_recovery", a.replicaID, data, loss.Total, system, a.accessSequence.Load(), loss.QueueFull, loss.DatabaseUnavailable, loss.CrashRecovery); e != nil {
		// The heartbeat is best-effort: the next beat rewrites the row, and the
		// in-process counters remain the source of truth until then.
		slog.Warn("replica metrics heartbeat unavailable")
	}
	if _, e := a.db.Exec(c, "DELETE FROM replica_metrics WHERE at<now()-interval '1 hour'"); e != nil {
		slog.Warn("replica metrics cleanup unavailable", "error", e)
	}
}
func countryFor(db *maxminddb.Reader, ip netip.Addr) string {
	if db == nil || !ip.IsValid() || ip.IsPrivate() || ip.IsLoopback() || !ip.IsGlobalUnicast() {
		return ""
	}
	var country string
	if e := db.Lookup(ip).DecodePath(&country, "country", "iso_code"); e != nil || len(country) != 2 {
		return ""
	}
	return country
}
func (a *App) loadGeo(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	var data []byte
	e := tx.QueryRow(ctx, "SELECT data FROM geo_database WHERE id").Scan(&data)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	s.geoData = data
	s.geo, e = maxminddb.OpenBytes(data)
	return e
}
func (a *App) updateGeo(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct {
		AcceptLicense bool `json:"accept_license"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	if !body.AcceptLicense {
		return invalid("accept DB-IP's CC BY 4.0 license before downloading")
	}
	// Only this fixed vendor endpoint is used. No administrator URL or visitor IP is sent.
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", "https://download.db-ip.com/free/dbip-country-lite-"+time.Now().UTC().Format("2006-01")+".mmdb.gz", nil)
	if e != nil {
		return apiError{502, "country database download failed; existing database retained"}
	}
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, e := client.Do(req)
	if e != nil {
		return apiError{502, "country database download failed; existing database retained"}
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return apiError{502, "country database is unavailable; retry later"}
	}
	reader, e := gzip.NewReader(io.LimitReader(response.Body, 32<<20))
	if e != nil {
		return apiError{502, "invalid country database archive"}
	}
	defer reader.Close()
	data, e := io.ReadAll(io.LimitReader(reader, (32<<20)+1))
	if e != nil || len(data) > 32<<20 {
		return apiError{502, "invalid or oversized country database"}
	}
	db, e := maxminddb.OpenBytes(data)
	if e != nil {
		return apiError{502, "invalid country database"}
	}
	defer db.Close()
	if e = db.Verify(); e != nil {
		return apiError{502, "country database validation failed"}
	}
	if e = a.change(ctx, func(tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, "INSERT INTO geo_database(id,data) VALUES(true,$1) ON CONFLICT(id) DO UPDATE SET data=excluded.data,updated_at=now()", data); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "geolocation.updated", "DB-IP Lite")
	}); e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"updated": true})
	return nil
}

type dashboardParams struct {
	excludeLocal bool
	site         int64
	minutes      int
}

func parseDashboardParams(r *http.Request) (dashboardParams, error) {
	p := dashboardParams{minutes: 15}
	var e error
	if p.excludeLocal, e = localMapFilter(r, "map_exclude_local"); e != nil {
		return p, e
	}
	if raw := r.URL.Query().Get("site_id"); raw != "" {
		p.site, e = strconv.ParseInt(raw, 10, 64)
		if e != nil || p.site < 1 {
			return p, invalid("invalid site_id")
		}
	}
	if raw := r.URL.Query().Get("minutes"); raw != "" {
		p.minutes, e = strconv.Atoi(raw)
		if e != nil || (p.minutes != 5 && p.minutes != 15 && p.minutes != 60) {
			return p, invalid("minutes must be 5, 15 or 60")
		}
	}
	return p, nil
}

type dashboardCounters struct {
	totals, series, countries, statuses, responseStatuses, signals, recent []byte
}

func (a *App) dashboard(w http.ResponseWriter, r *http.Request, i identity) error {
	params, e := parseDashboardParams(r)
	if e != nil {
		return e
	}
	payload, e := a.dashboardPayloadFor(r.Context(), params, i.ApplicationScope)
	if e != nil {
		return e
	}
	respond(w, 200, payload)
	return nil
}

func (a *App) dashboardPayloadFor(parent context.Context, params dashboardParams, scope []int64) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	// One consistent snapshot for totals, chart, countries and replica heartbeats.
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return nil, e
	}
	defer func() {
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			slog.Warn("dashboard transaction rollback failed", "error", rollbackErr)
		}
	}()
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT now()").Scan(&now); e != nil {
		return nil, e
	}
	counters, e := loadDashboardCounters(ctx, tx, params, now)
	if e != nil {
		return nil, e
	}
	replicas, e := loadReplicaSummaries(ctx, tx, params.site)
	if e != nil {
		return nil, e
	}
	var geoUpdated *time.Time
	if e = tx.QueryRow(ctx, "SELECT (SELECT updated_at FROM geo_database WHERE id)").Scan(&geoUpdated); e != nil {
		return nil, e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, e
	}
	geoSources, applications, protectionTotals, e := a.dashboardExtras(ctx, scope)
	if e != nil {
		return nil, e
	}
	result := dashboardPayloadResult{params: params, now: now, geoSources: geoSources, geoUpdated: geoUpdated, counters: counters, replicas: replicas, applications: applications, protectionTotals: protectionTotals}
	return dashboardPayload(result), nil
}

func (a *App) dashboardExtras(ctx context.Context, scope []int64) ([]byte, []protectionApplication, protectionTotals, error) {
	var geoSources []byte
	if e := a.db.QueryRow(ctx, "SELECT coalesce(jsonb_agg(x),'[]') FROM ("+geoStatusSQL+") x").Scan(&geoSources); e != nil {
		return nil, nil, protectionTotals{}, e
	}
	applications, totals, e := a.scopeProtectionStatuses(ctx, scope, "")
	if e != nil {
		return nil, nil, protectionTotals{}, e
	}
	return geoSources, applications, totals, nil
}

type dashboardPayloadResult struct {
	params           dashboardParams
	now              time.Time
	geoSources       []byte
	geoUpdated       *time.Time
	counters         dashboardCounters
	replicas         replicaSummary
	applications     []protectionApplication
	protectionTotals protectionTotals
}

func dashboardPayload(result dashboardPayloadResult) map[string]any {
	params, now, geoSources, geoUpdated, counters, replicas, applications, protectionTotals := result.params, result.now, result.geoSources, result.geoUpdated, result.counters, result.replicas, result.applications, result.protectionTotals
	return map[string]any{
		"geo_sources": json.RawMessage(geoSources), "at": now, "minutes": params.minutes, "site_id": params.site,
		"totals": json.RawMessage(counters.totals), "series": json.RawMessage(counters.series), "countries": json.RawMessage(counters.countries),
		"statuses": json.RawMessage(counters.statuses), "response_statuses": json.RawMessage(counters.responseStatuses), "signals": json.RawMessage(counters.signals),
		"recent": json.RawMessage(counters.recent), "systems": replicas.systems, "protection_totals": protectionTotals, "application_statuses": applications,
		"dropped_logs": replicas.dropped, "dropped_logs_by_cause": replicas.causes, "access_events_generated": replicas.emitted,
		"connections": replicas.connections, "inflight": replicas.inflight, "reporting_replicas": replicas.replicas, "geo_updated_at": geoUpdated,
		"log_delay_seconds": 1, "connection_note": "Open gateway sockets, including keep-alive. Application sockets may be shared; do not sum application counts. Heartbeats expire after 10 seconds. Rates use completed requests over 10 seconds. Access events carry a per-replica sequence number; gaps in it plus dropped_logs_by_cause account for every event a replica generated.",
	}
}

func loadDashboardCounters(ctx context.Context, tx pgx.Tx, params dashboardParams, now time.Time) (dashboardCounters, error) {
	var out dashboardCounters
	since := now.Add(-time.Duration(params.minutes) * time.Minute)
	filter := " FROM access_logs WHERE at >= $1 AND at < $3::timestamptz AND ($2::bigint=0 OR site_id=$2)"
	countriesFilter := filter
	if params.excludeLocal {
		countriesFilter += localLogExclusion
	}
	queries := []struct {
		sql    string
		target *[]byte
	}{
		{`SELECT jsonb_build_object('requests',count(*),'blocked',count(*) FILTER(WHERE blocked),'flagged',count(*) FILTER(WHERE signals<>'[]'::jsonb),'exempt',count(*) FILTER(WHERE protection_exemptions<>'[]'::jsonb),'errors',count(*) FILTER(WHERE status>=500),'rps',count(*) FILTER(WHERE at >= $3::timestamptz-interval '10 seconds')/10.0,'clients',count(DISTINCT peer),'mean_duration_ms',coalesce(avg(duration_ms),0))` + filter, &out.totals},
		{`SELECT coalesce(jsonb_agg(x ORDER BY x.at),'[]') FROM (SELECT date_bin(interval '10 seconds',at,timestamptz '2000-01-01') at,count(*) requests,count(*) FILTER(WHERE blocked) blocked` + filter + ` GROUP BY 1) x`, &out.series},
		{`SELECT coalesce(jsonb_agg(x ORDER BY x.requests DESC),'[]') FROM (SELECT country,count(*) requests,count(*) FILTER(WHERE blocked) blocked` + countriesFilter + ` GROUP BY country) x`, &out.countries},
		{`SELECT coalesce(jsonb_agg(x ORDER BY x.status),'[]') FROM (SELECT status,count(*) requests` + filter + ` GROUP BY status) x`, &out.statuses},
		{`SELECT coalesce(jsonb_agg(x ORDER BY x.requests DESC,x.site_id,x.status,x.response_source),'[]') FROM (SELECT grouped.*,s.name site_name,coalesce(s.hostnames,'{}'::text[]) hostnames FROM (SELECT site_id,status,CASE WHEN response_source<>'' THEN response_source WHEN blocked THEN 'waf' ELSE 'unknown' END response_source,count(*) requests` + filter + ` GROUP BY site_id,status,CASE WHEN response_source<>'' THEN response_source WHEN blocked THEN 'waf' ELSE 'unknown' END) grouped LEFT JOIN sites s ON s.id=grouped.site_id ORDER BY grouped.requests DESC,grouped.site_id,grouped.status,grouped.response_source LIMIT 100) x`, &out.responseStatuses},
		{`SELECT coalesce(jsonb_agg(x ORDER BY x.requests DESC),'[]') FROM (SELECT signal,count(*) requests FROM (SELECT jsonb_array_elements_text(signals) signal` + filter + `) s GROUP BY signal) x`, &out.signals},
		{`SELECT coalesce(jsonb_agg(x ORDER BY x.id DESC),'[]') FROM (SELECT id,at,site_id,method,status,duration_ms,peer,country,blocked,path_class,(` + liveObservedSQL("access_logs") + `) AS observed,signals,rule_results,response_source,protection_exemptions,policy_id,policy_revision,policy_name,managed_signatures,bot,network_access,region_code,region_name,observed_country,location_source,location_reference_ip` + filter + ` ORDER BY at DESC LIMIT 20) x`, &out.recent},
	}
	for index, q := range queries {
		if e := tx.QueryRow(ctx, q.sql, since, params.site, now).Scan(q.target); e != nil {
			return out, fmt.Errorf("dashboard query %d: %w", index, e)
		}
	}
	names, e := loadAddressNames(ctx, tx)
	if e != nil {
		return out, e
	}
	if out.recent, e = names.annotateList(out.recent); e != nil {
		return out, e
	}
	return out, nil
}

type replicaSummary struct {
	systems               []replicaSystem
	connections, inflight int64
	replicas              int
	dropped, emitted      uint64
	causes                accessLossSnapshot
}

type replicaSystem struct {
	ID string `json:"id"`
	systemMetrics
}

func loadReplicaSummaries(ctx context.Context, tx pgx.Tx, site int64) (replicaSummary, error) {
	out := replicaSummary{systems: []replicaSystem{}}
	rows, e := tx.Query(ctx, "SELECT id,data,dropped_logs,system,emitted_logs,dropped_queue_full,dropped_database_logs,dropped_crash_recovery FROM replica_metrics WHERE at>now()-interval '10 seconds' ORDER BY id")
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		if e = readReplicaSummary(rows, site, &out); e != nil {
			return out, e
		}
		out.replicas++
	}
	out.causes.Total = out.causes.QueueFull + out.causes.DatabaseUnavailable + out.causes.CrashRecovery
	return out, rows.Err()
}

func readReplicaSummary(rows pgx.Rows, site int64, out *replicaSummary) error {
	var raw, systemRaw []byte
	var replicaDropped, replicaEmitted, replicaQueueFull, replicaDatabase, replicaCrash uint64
	var system replicaSystem
	if e := rows.Scan(&system.ID, &raw, &replicaDropped, &systemRaw, &replicaEmitted, &replicaQueueFull, &replicaDatabase, &replicaCrash); e != nil {
		return e
	}
	var counts map[int64]liveCounts
	if e := json.Unmarshal(raw, &counts); e != nil {
		return e
	}
	if e := json.Unmarshal(systemRaw, &system.systemMetrics); e != nil {
		return e
	}
	if len(system.ID) > 8 {
		system.ID = system.ID[:8]
	}
	out.systems = append(out.systems, system)
	out.dropped += replicaDropped
	out.emitted += replicaEmitted
	out.causes.QueueFull += replicaQueueFull
	out.causes.DatabaseUnavailable += replicaDatabase
	out.causes.CrashRecovery += replicaCrash
	out.connections += counts[site].Connections
	out.inflight += counts[site].Inflight
	return nil
}

func dashboardAPI(a *App, m *http.ServeMux) {
	localLocationAPI(a, m)
	m.HandleFunc("GET /api/live-traffic", a.wrap(true, a.liveTraffic))
	m.HandleFunc("GET /api/live-traffic/summary", a.wrap(true, a.liveSummary))
	m.HandleFunc("GET /api/live-traffic/applications/{id}", a.wrap(true, a.liveTrafficApplication))
	m.HandleFunc("GET /api/dashboard", a.wrap(true, a.dashboard))
	m.HandleFunc("GET /api/dashboard/regions", a.wrap(true, a.regionDashboard))
	m.HandleFunc("POST /api/geolocation/update", a.wrap(true, a.updateGeo))
	m.HandleFunc("POST /api/geolocation/sync", a.wrap(true, a.queueGeoSync))
	m.HandleFunc("GET /api/geolocation/status", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error { return a.list(w, r, geoStatusSQL) }))
	m.HandleFunc("GET /api/protection-settings", a.wrap(true, a.listProtectionSettings))
	m.HandleFunc("PUT /api/protection-settings/{id}", a.wrap(true, a.saveProtection))
}

func init() { registerRoutes(dashboardAPI) }

func init() { registerSnapshotSection(140, "geo", (*App).loadGeo) }
