package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func swapDefaultLogger(lines *logTestBuffer) func() {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(lines, nil)))
	return func() { slog.SetDefault(previous) }
}

// A dropped event still consumes its sequence number, so the persisted log
// carries detectable gaps and delivered + lost = generated.
func TestAccessSequenceConsumedByDroppedEvents(t *testing.T) {
	a := &App{access: make(chan accessEvent, 2), replicaID: "sequence-replica"}
	emit := func() {
		r, e := http.NewRequestWithContext(context.Background(), "GET", "http://seq.test/", nil)
		if e != nil {
			t.Fatal(e)
		}
		a.logEarlyRequest(r, time.Now(), 200, "gateway_error", "", "")
	}
	emit()
	emit()
	emit()
	emit()
	if got := a.accessSequence.Load(); got != 4 {
		t.Fatal("emissions did not each consume a sequence number:", got)
	}
	loss := a.loss.snapshot()
	if loss.QueueFull != 2 || loss.Total != 2 || loss.DatabaseUnavailable != 0 || loss.CrashRecovery != 0 {
		t.Fatal("queue-full drops not recorded by cause:", loss)
	}
	delivered := 0
	seen := uint64(0)
	for done := true; done; {
		select {
		case event := <-a.access:
			delivered++
			if event.replica != "sequence-replica" {
				t.Fatal("delivered event missing replica stamp:", event.replica)
			}
			if event.sequence != seen+1 {
				t.Fatal("delivered sequences not dense from one:", event.sequence, seen)
			}
			seen = event.sequence
		default:
			done = false
		}
	}
	if delivered != 2 {
		t.Fatal("queue did not hold exactly its capacity:", delivered)
	}
	if uint64(delivered)+loss.Total != a.accessSequence.Load() {
		t.Fatal("delivered + lost must equal generated:", delivered, loss.Total, a.accessSequence.Load())
	}
}

// A database outage must account every accepted event as lost by the
// database-unavailable cause, never as queue-full, and the stdout evidence
// must carry the replica and sequence so a reader can detect the gap.
func TestAccessDatabaseOutageLossAccounted(t *testing.T) {
	var lines logTestBuffer
	restore := swapDefaultLogger(&lines)
	defer restore()
	a := &App{access: make(chan accessEvent, 8), replicaID: "outage-replica"}
	for range 4 {
		event := accessEvent{requestID: "outage", host: "outage.test", siteName: "Outage", at: time.Now(), method: "GET", status: 200, peer: "192.0.2.10", responseSource: "upstream"}
		a.assignAccessSequence(&event)
		a.access <- event
	}
	var called atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.runAccessLogger(ctx, func(context.Context, []accessEvent) error {
			called.Add(1)
			return errors.New("database unavailable")
		})
		close(done)
	}()
	for attempt := 0; attempt < 50 && called.Load() == 0; attempt++ {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	loss := a.loss.snapshot()
	if loss.DatabaseUnavailable != 4 || loss.QueueFull != 0 || loss.Total != 4 {
		t.Fatal("store failures not recorded as database-unavailable:", loss)
	}
	if called.Load() == 0 {
		t.Fatal("store was never attempted")
	}
	if a.accessSequence.Load() != 4 {
		t.Fatal("generated count changed during the outage:", a.accessSequence.Load())
	}
	out := lines.String()
	if !strings.Contains(out, `"replica":"outage-replica"`) || !strings.Contains(out, `"sequence"`) {
		t.Fatal("stdout evidence missing replica or sequence:", out)
	}
}

// delivered + lost = generated holds across the real store, and a reader of
// the persisted log can detect the sequence gap the loss leaves behind.
func TestAccessLossReconciliationAndGapDetection(t *testing.T) {
	cfg := testDB(t)
	replica := newTestReplica(t, cfg)
	ctx := context.Background()
	a := &App{access: make(chan accessEvent, 8), replicaID: "gap-replica", db: replica.db}
	events := make([]accessEvent, 6)
	for n := range events {
		events[n] = accessEvent{at: time.Now(), site: 1, method: "GET", status: 200, duration: 1, peer: "192.0.2.11", requestID: "gap", host: "gap.test", siteName: "Gap"}
		a.assignAccessSequence(&events[n])
	}
	// Events 3 and 4 never reach the store; they are lost to a full queue.
	a.loss.recordQueueFull(2)
	delivered := []accessEvent{events[0], events[1], events[4], events[5]}
	if e := a.storeAccessBatch(ctx, delivered); e != nil {
		t.Fatal(e)
	}
	rows, e := replica.db.Query(ctx, "SELECT sequence FROM access_logs WHERE replica=$1 ORDER BY sequence", "gap-replica")
	if e != nil {
		t.Fatal(e)
	}
	var persisted []uint64
	for rows.Next() {
		var sequence uint64
		if e = rows.Scan(&sequence); e != nil {
			t.Fatal(e)
		}
		persisted = append(persisted, sequence)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	if len(persisted) != 4 {
		t.Fatal("delivered events not persisted:", persisted)
	}
	// The gap is what a reader detects: 3 and 4 are missing between rows.
	for _, sequence := range persisted {
		if sequence == 3 || sequence == 4 {
			t.Fatal("lost sequences must not appear in the log:", persisted)
		}
	}
	if uint64(len(persisted)) != events[5].sequence-a.loss.total() {
		t.Fatal("delivered + lost must equal generated:", len(persisted), a.loss.total(), events[5].sequence)
	}
	// Draining the queue through the real writer persists the same events
	// without touching the loss accounting.
	for _, event := range delivered {
		a.access <- event
	}
	worker, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		a.runAccessLogger(worker, a.storeAccessBatch)
		close(done)
	}()
	for attempt := 0; attempt < 50 && len(a.access) > 0; attempt++ {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(1200 * time.Millisecond)
	stop()
	<-done
	loss := a.loss.snapshot()
	if loss.Total != 2 || loss.QueueFull != 2 {
		t.Fatal("worker delivery changed the loss accounting:", loss)
	}
	var stored int
	if e = replica.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE replica=$1", "gap-replica").Scan(&stored); e != nil {
		t.Fatal(e)
	}
	if stored != 8 {
		t.Fatal("second delivery did not persist the same events:", stored)
	}
}

// The loss counters surface in metrics, in get_dashboard and in the agent
// status summary, and a non-zero loss raises an access_log_loss alert.
func TestAccessLossSurfacesAndAlert(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	management := httptest.NewServer(a.Management())
	defer management.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "access loss password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "access loss password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	// The loss kind validates like the others and cannot be scoped to an app.
	api.call("POST", "/api/alert-rules", alertRule{Name: "Scoped", Kind: "access_log_loss", SiteID: 1, Threshold: 1, WindowMinutes: 5, CooldownMinutes: 10}, 400)
	rule := mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Access log loss", Enabled: true, Kind: "access_log_loss", Threshold: 1, WindowMinutes: 5, CooldownMinutes: 10}, 200))
	a.loss.recordQueueFull(2)
	a.loss.recordDatabaseUnavailable(1)
	for range 5 {
		event := accessEvent{}
		a.assignAccessSequence(&event)
	}
	// A replica heartbeat carrying the loss is what the alert reads.
	if _, e := a.db.Exec(ctx, "INSERT INTO replica_metrics(id,at,data,dropped_logs,system,emitted_logs,dropped_queue_full,dropped_database_logs,dropped_crash_recovery) VALUES('lossy-replica',now()-interval '2 minutes','{}'::jsonb,0,'{}'::jsonb,10,0,0,0)"); e != nil {
		t.Fatal(e)
	}
	if _, e := a.db.Exec(ctx, "INSERT INTO replica_metrics(id,at,data,dropped_logs,system,emitted_logs,dropped_queue_full,dropped_database_logs,dropped_crash_recovery) VALUES('lossy-replica',now(),'{}'::jsonb,3,'{}'::jsonb,15,2,1,0) ON CONFLICT(id) DO UPDATE SET at=excluded.at,dropped_logs=excluded.dropped_logs,emitted_logs=excluded.emitted_logs,dropped_queue_full=excluded.dropped_queue_full,dropped_database_logs=excluded.dropped_database_logs,dropped_crash_recovery=excluded.dropped_crash_recovery"); e != nil {
		t.Fatal(e)
	}
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	var fired int
	var details string
	if e := a.db.QueryRow(ctx, "SELECT count(*),coalesce(max(data->>'details'),'') FROM alerts WHERE (data->>'rule_id')::bigint=$1", rule).Scan(&fired, &details); e != nil {
		t.Fatal(e)
	}
	if fired != 1 || !strings.Contains(details, "queue full") || !strings.Contains(details, "lossy-re") {
		t.Fatal("loss did not raise the alert:", fired, details)
	}
	// The status summary is the agent's posture read.
	var status struct {
		Dropped   uint64             `json:"dropped_access_logs"`
		ByCause   accessLossSnapshot `json:"dropped_access_logs_by_cause"`
		Generated uint64             `json:"access_events_generated"`
	}
	if e = json.Unmarshal(api.call("GET", "/api/status", nil, 200), &status); e != nil {
		t.Fatal(e)
	}
	if status.Dropped != 3 || status.Generated != 5 || status.ByCause.QueueFull != 2 || status.ByCause.DatabaseUnavailable != 1 {
		t.Fatal("status summary missing the loss accounting:", status)
	}
	// The dashboard aggregates every reporting replica.
	a.publishMetrics(ctx)
	var board struct {
		Dropped   uint64             `json:"dropped_logs"`
		ByCause   accessLossSnapshot `json:"dropped_logs_by_cause"`
		Generated uint64             `json:"access_events_generated"`
	}
	if e = json.Unmarshal(api.call("GET", "/api/dashboard", nil, 200), &board); e != nil {
		t.Fatal(e)
	}
	if board.Dropped < 3 || board.Generated < 5 || board.ByCause.QueueFull < 2 || board.ByCause.DatabaseUnavailable < 1 {
		t.Fatal("dashboard missing the loss accounting:", board)
	}
	// Metrics expose every cause and the generated counter.
	if got := prometheusGauge(t, a.prom, "aegis_access_logs_dropped_by_cause", map[string]string{"cause": "queue_full"}); got != 2 {
		t.Fatal("queue-full gauge missing:", got)
	}
	if got := prometheusGauge(t, a.prom, "aegis_access_logs_dropped_by_cause", map[string]string{"cause": "database_unavailable"}); got != 1 {
		t.Fatal("database-unavailable gauge missing:", got)
	}
	if got := prometheusGauge(t, a.prom, "aegis_access_logs_dropped_by_cause", map[string]string{"cause": "crash_recovery"}); got != 0 {
		t.Fatal("crash-recovery gauge wrong:", got)
	}
	if got := prometheusGauge(t, a.prom, "aegis_access_events_generated", nil); got != 5 {
		t.Fatal("generated gauge missing:", got)
	}
}

func prometheusGauge(t *testing.T, p *gatewayTelemetry, name string, labels map[string]string) float64 {
	t.Helper()
	families, e := p.registry.Gather()
	if e != nil {
		t.Fatal(e)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.Metric {
			match := true
			for key, value := range labels {
				found := false
				for _, label := range metric.Label {
					if label.GetName() == key && label.GetValue() == value {
						found = true
					}
				}
				match = match && found
			}
			if match {
				return metric.GetGauge().GetValue()
			}
		}
	}
	return -1
}
