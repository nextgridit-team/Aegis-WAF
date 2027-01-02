package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const maxRequestMetricPairs = 4096

type requestMetricPair struct {
	status int
	rule   string
}
type gatewayTelemetry struct {
	registry   *prometheus.Registry
	handler    http.Handler
	requests   *prometheus.CounterVec
	decisions  *prometheus.CounterVec
	inspection *prometheus.HistogramVec
	actions    *prometheus.CounterVec
	mu         sync.Mutex
	pairs      map[requestMetricPair]prometheus.Counter
}

func newGatewayTelemetry(a *App) *gatewayTelemetry {
	registry := prometheus.NewRegistry()
	p := &gatewayTelemetry{registry: registry, pairs: map[requestMetricPair]prometheus.Counter{}, requests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_requests_total", Help: "Completed public HTTP requests, counted once with one primary rule attribution; overflow IDs use other."}, []string{"status", "rule_id"}), decisions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_decisions_total", Help: "Completed public request decisions: allowed, blocked or challenged."}, []string{"action"}), inspection: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "aegis_inspection_duration_seconds", Help: "Inspection phase duration including bounded body reads and counter checks; excludes the upstream round trip. Streaming windows are separate samples.", Buckets: []float64{.00001, .00005, .0001, .00025, .0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5}}, []string{"phase"}), actions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "aegis_mcp_actions_total", Help: "Dispatched MCP tool calls by bounded tool name and completion status."}, []string{"tool", "status"})}
	registry.MustRegister(p.requests, p.decisions, p.inspection, p.actions, newStorageCollector(a), collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_stdout_logs_dropped", Help: "Access events lost before stdout or rejected by stdout since process startup; stored failures may be replayed."}, func() float64 { return float64(a.stdoutDropped.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_logs_dropped", Help: "Requests whose access logging was dropped since process startup, across all causes."}, func() float64 { return float64(a.loss.total()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_logs_dropped_by_cause", Help: "Requests whose access logging was dropped since process startup, by cause; the spool replay counts torn tails and age-capped records as crash_recovery.", ConstLabels: prometheus.Labels{"cause": "queue_full"}}, func() float64 { return float64(a.loss.queueFull.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_logs_dropped_by_cause", Help: "Requests whose access logging was dropped since process startup, by cause; the spool replay counts torn tails and age-capped records as crash_recovery.", ConstLabels: prometheus.Labels{"cause": "database_unavailable"}}, func() float64 { return float64(a.loss.databaseUnavailable.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_logs_dropped_by_cause", Help: "Requests whose access logging was dropped since process startup, by cause; the spool replay counts torn tails and age-capped records as crash_recovery.", ConstLabels: prometheus.Labels{"cause": "crash_recovery"}}, func() float64 { return float64(a.loss.crashRecovery.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_events_generated", Help: "Access events this replica stamped with a sequence number since process startup; delivered + dropped = generated."}, func() float64 { return float64(a.accessSequence.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_logs_dropped_by_cause", Help: "Requests whose access logging was dropped since process startup, by cause; the spool replay counts torn tails and age-capped records as crash_recovery.", ConstLabels: prometheus.Labels{"cause": "spool_overflow"}}, func() float64 { return float64(a.spoolOverflow.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_logs_dropped_by_cause", Help: "Requests whose access logging was dropped since process startup, by cause; the spool replay counts torn tails and age-capped records as crash_recovery.", ConstLabels: prometheus.Labels{"cause": "spool_expired"}}, func() float64 { return float64(a.spoolExpired.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_logs_dropped_by_cause", Help: "Requests whose access logging was dropped since process startup, by cause; the spool replay counts torn tails and age-capped records as crash_recovery.", ConstLabels: prometheus.Labels{"cause": "spool_corrupt"}}, func() float64 { return float64(a.spoolCorrupt.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_logs_dropped_by_cause", Help: "Requests whose access logging was dropped since process startup, by cause; the spool replay counts torn tails and age-capped records as crash_recovery.", ConstLabels: prometheus.Labels{"cause": "spool_write_failed"}}, func() float64 { return float64(a.spoolWriteFailed.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_spool_bytes", Help: "Bytes currently held by the access spool; shrinks as PostgreSQL accepts drained segments."}, func() float64 { return float64(a.spool.Snapshot().Bytes) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_access_spool_pending_events", Help: "Access events spooled to disk and not yet stored in PostgreSQL."}, func() float64 { return float64(a.spool.Snapshot().PendingEvents) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_stored_logs_unexported", Help: "Stored log rows still waiting for a successful stdout export, by table; grows without bound while the export sink is broken.", ConstLabels: prometheus.Labels{"table": "access_logs"}}, func() float64 { return float64(a.unexportedAccess.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_stored_logs_unexported", Help: "Stored log rows still waiting for a successful stdout export, by table; grows without bound while the export sink is broken.", ConstLabels: prometheus.Labels{"table": "audit_events"}}, func() float64 { return float64(a.unexportedAudit.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_backlog_sample_failures", Help: "Failed samples of the unexported-backlog gauges since process startup; while failing, the gauges hold their last value."}, func() float64 { return float64(a.backlogSampleFailures.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_storage_sample_failures", Help: "Failed samples of the database storage gauges since process startup; while failing, the gauges hold their last value."}, func() float64 { return float64(a.storageSampleFailures.Load()) }), prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_configuration_version", Help: "This replica's active configuration version."}, func() float64 {
		if s := a.active.Load(); s != nil {
			return float64(s.version)
		}
		return 0
	}))
	registry.MustRegister(connectionMetricGauges(a)...)
	registry.MustRegister(inspectionReservationGauges(a)...)
	for _, phase := range []string{"request", "response", "stream_window"} {
		p.inspection.WithLabelValues(phase)
	}
	for _, action := range []string{"allowed", "blocked", "challenged"} {
		p.decisions.WithLabelValues(action)
	}
	p.actions.WithLabelValues("unknown", "error")
	p.pairs[requestMetricPair{200, "none"}] = p.requests.WithLabelValues("200", "none")
	p.handler = promhttp.HandlerFor(registry, promhttp.HandlerOpts{DisableCompression: true, MaxRequestsInFlight: 4, Timeout: 5 * time.Second})
	return p
}
func connectionMetricGauges(a *App) []prometheus.Collector {
	limiter := a.connectionAdmissionLimiter()
	return []prometheus.Collector{
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_open_connections", Help: "Public connections currently admitted across both public listeners; refused connections are counted separately."}, func() float64 { return float64(limiter.openCount()) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_connection_limit", Help: "Configured maximum open public connections on this replica."}, func() float64 { return float64(limiter.maxTotal) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_connection_limit_per_address", Help: "Configured maximum open public connections per transport peer address; trusted proxy addresses are exempt."}, func() float64 { return float64(limiter.maxPerAddress) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "aegis_connections_refused_total", Help: "Public connections refused by connection admission since process startup, by cause: total, per_address or memory.", ConstLabels: prometheus.Labels{"reason": connectionRefusalTotal}}, func() float64 { return float64(limiter.refusalCount(connectionRefusalTotal)) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "aegis_connections_refused_total", Help: "Public connections refused by connection admission since process startup, by cause: total, per_address or memory.", ConstLabels: prometheus.Labels{"reason": connectionRefusalPerAddress}}, func() float64 { return float64(limiter.refusalCount(connectionRefusalPerAddress)) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "aegis_connections_refused_total", Help: "Public connections refused by connection admission since process startup, by cause: total, per_address or memory.", ConstLabels: prometheus.Labels{"reason": connectionRefusalMemory}}, func() float64 { return float64(limiter.refusalCount(connectionRefusalMemory)) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "aegis_connection_memory_pressure", Help: "1 while container memory pressure refuses new public connections, 0 otherwise."}, func() float64 {
			if limiter.memoryActive() {
				return 1
			}
			return 0
		}),
	}
}

func (p *gatewayTelemetry) observeInspection(phase string, duration time.Duration) {
	if p != nil {
		p.inspection.WithLabelValues(phase).Observe(duration.Seconds())
	}
}
func (p *gatewayTelemetry) recordHTTP(status int, rule, action string) {
	if p == nil {
		return
	}
	if status < 100 || status > 599 {
		status = 0
	}
	key := requestMetricPair{status, rule}
	p.mu.Lock()
	counter := p.pairs[key]
	if counter == nil {
		if len(p.pairs) >= maxRequestMetricPairs {
			key.rule = "other"
			counter = p.pairs[key]
		}
		if counter == nil {
			counter = p.requests.WithLabelValues(strconv.Itoa(key.status), key.rule)
			p.pairs[key] = counter
		}
	}
	p.mu.Unlock()
	counter.Inc()
	p.decisions.WithLabelValues(action).Inc()
}
func (p *gatewayTelemetry) observeEvent(event accessEvent) {
	if p == nil {
		return
	}
	rule := "none"
	var native int64
	for _, match := range event.results {
		if match.Result == "matched" && match.RuleID > 0 && (native == 0 || match.RuleID < native) {
			native = match.RuleID
		}
	}
	if native > 0 {
		rule = "custom:" + strconv.FormatInt(native, 10)
	} else {
		var signature int
		for _, id := range event.managed.RuleIDs {
			if id > 0 && (signature == 0 || id < signature) {
				signature = id
			}
		}
		if signature > 0 {
			rule = "crs:" + strconv.Itoa(signature)
		} else if event.network.Blocked || event.network.WouldBlock {
			rule = "network"
		} else if event.bot.Decision != "" && event.bot.Decision != "allow" {
			rule = "bot"
		} else if len(event.signals) > 0 {
			// Attribute to the primary signal instead of one undifferentiated
			// bucket, so flood_capacity_exceeded is distinguishable from
			// client_rate in aegis_requests_total. Signals are a fixed
			// vocabulary, so cardinality stays bounded.
			rule = event.signals[0]
		}
	}
	action := "allowed"
	if event.blocked {
		action = "blocked"
	}
	if event.bot.Decision == "challenge" {
		action = "challenged"
	}
	p.recordHTTP(event.status, rule, action)
}
func boundedAgentTool(name string) string {
	switch name {
	case "list_signature_sets", "get_dashboard", "get_posture", "get_action_report", "get_attacker_view", "list_applications", "list_policies", "get_policy", "list_rules", "get_rule_schema", "list_access_logs", "get_request_details", "list_evidence", "replay_rule", "propose_rule", "activate_rule", "disable_rule", "block_temporary", "cancel_temporary_block", "save_policy", "edit_policy", "list_management_operations", "management_read", "management_operation", "get_management_contract", "get_agent_skill", "simulate_rule_impact", "get_attack_summary", "get_changes", "check_protection", "explain_request", "get_api_contract_inventory", "get_api_contract_violations", "list_undeclared_endpoints", "propose_change", "list_proposals", "get_agent_identity":
		return name
	}
	return "unknown"
}
func (a *App) instrumentAgent(server *mcp.Server) {
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, request mcp.Request) (result mcp.Result, err error) {
			if method != "tools/call" {
				return next(ctx, method, request)
			}
			tool := "unknown"
			if args, ok := request.GetParams().(*mcp.CallToolParamsRaw); ok && args != nil {
				tool = boundedAgentTool(args.Name)
			}
			start := time.Now()
			status := "panic"
			defer func() {
				if recover() != nil {
					result = agentError("tool failed; refresh state before retrying")
					err = nil
					status = "panic"
				}
				if a.prom != nil {
					a.prom.actions.WithLabelValues(tool, status).Inc()
				}
				principal := contextValue[agentPrincipal](ctx, agentContextKey{})
				slog.InfoContext(ctx, "agent action completed", "schema_version", 1, "event", "mcp_action", "timestamp", time.Now().UTC(), "tool", tool, "status", status, "agent_key_id", principal.ID, "duration_ms", time.Since(start).Milliseconds())
			}()
			result, err = next(ctx, method, request)
			status = "success"
			if err != nil {
				status = "error"
			}
			if called, ok := result.(*mcp.CallToolResult); ok && called != nil && called.IsError {
				status = "error"
			}
			return result, err
		}
	})
}
func (a *App) serveMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if a.prom == nil {
		http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
		return
	}
	a.prom.handler.ServeHTTP(w, r)
}
func (a *App) metricsHandler() http.Handler {
	session := a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error { a.serveMetrics(w, r); return nil })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			session.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		r = r.WithContext(ctx)
		if _, e := a.authenticateAgent(r, false); e != nil {
			var api apiError
			if errors.As(e, &api) {
				respondOperatorError(w, api.status, api.message)
			} else {
				respond(w, 503, map[string]string{"error": "metrics authorization unavailable"})
			}
			return
		}
		a.serveMetrics(w, r)
	})
}
