package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type logTestBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *logTestBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *logTestBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

type failedLogWriter struct{}

func (failedLogWriter) Write([]byte) (int, error) { return 0, errors.New("sink unavailable") }

func TestAllRequestStdoutCoverage(t *testing.T) {
	for name, event := range map[string]accessEvent{
		"normal": {status: 200, responseSource: "upstream"}, "upstream_error": {status: 503, responseSource: "upstream"},
		"redirect": {status: 308, responseSource: "waf"}, "observe": {status: 200, signals: []string{"automation_user_agent"}},
		"blocked": {status: 403, blocked: true}, "bypass": {status: 200, network: networkAccessResult{BypassWAF: true}},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			event.at = time.Now()
			event.requestID = "correlation"
			event.host = "app.test"
			event.siteName = "App"
			event.securityDisabled = true
			if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&out, nil)), event); err != nil {
				t.Fatal(err)
			}
			var record map[string]any
			if err := json.Unmarshal(out.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
			if record["request_id"] != "correlation" || record["site_name"] != "App" || record["host"] != "app.test" {
				t.Fatal(record)
			}
			if event.blocked && record["event"] != "waf_block" {
				t.Fatal(record)
			}
			if name == "upstream_error" && record["event"] != "http_access" {
				t.Fatal(record)
			}
		})
	}
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(failedLogWriter{}, nil)), accessEvent{}); err == nil {
		t.Fatal("lost sink failure")
	}
}
func TestEarlyGatewayRequestsAreLogged(t *testing.T) {
	a := &App{access: make(chan accessEvent, 8)}
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://unknown.test/private?token=secret", nil)
	w := httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
	event := <-a.access
	if event.status != 503 || event.host != "unknown.test" || len(event.signals) != 1 {
		t.Fatal(event)
	}
	a.active.Store(&snapshot{routes: map[string]*route{}})
	w = httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != 421 {
		t.Fatal(w.Code)
	}
	event = <-a.access
	var out bytes.Buffer
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&out, nil)), event); err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if e := json.Unmarshal(out.Bytes(), &record); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(out.String(), "secret") || strings.Contains(out.String(), "token=") || record["path_class"] != "/private" {
		t.Fatal("query string leaked or path class missing", out.String())
	}
}
func TestSlowDatabaseDoesNotStallStdout(t *testing.T) {
	var out logTestBuffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(prior)
	a := &App{access: make(chan accessEvent, 4000)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	var once sync.Once
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runAccessLogger(ctx, func(ctx context.Context, _ []accessEvent) error {
			once.Do(func() { close(entered) })
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	for range 1000 {
		a.access <- accessEvent{at: time.Now(), status: 200}
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("database writer never started")
	}
	for range 1000 {
		a.access <- accessEvent{at: time.Now(), status: 200}
	}
	deadline := time.Now().Add(time.Second)
	for strings.Count(out.String(), `"event":"http_access"`) < 2000 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond * 5)
	}
	if strings.Count(out.String(), `"event":"http_access"`) != 2000 {
		t.Fatal("stdout waited for blocked DB")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("shutdown did not bound DB drain")
	}
	if a.stdoutDropped.Load() != 0 {
		t.Fatal("stdout dropped valid events")
	}
}

func TestLogRetentionExportAndCoordination(t *testing.T) {
	t.Parallel()
	a, b, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	var settings logSettingsInput
	if err := json.Unmarshal(api.call("GET", "/api/log-settings", nil, 200), &settings); err != nil || settings.RetentionHours != 24 {
		t.Fatal(settings, err)
	}
	api.call("PUT", "/api/log-settings", logSettingsInput{RetentionHours: 0, Revision: settings.Revision}, 400)
	api.call("PUT", "/api/log-settings", logSettingsInput{RetentionHours: 12, Revision: settings.Revision}, 200)
	api.call("PUT", "/api/log-settings", logSettingsInput{RetentionHours: 24, Revision: settings.Revision}, 409)
	api.call("PUT", "/api/log-settings", logSettingsInput{RetentionHours: 6, AuditRetentionHours: 6, Revision: settings.Revision + 1}, 200)
	request, e := http.NewRequestWithContext(context.Background(), http.MethodGet, api.base+"/api/log-settings", nil)
	if e != nil {
		t.Fatal(e)
	}
	anonymous, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if err = anonymous.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if anonymous.StatusCode != 401 {
		t.Fatal("unauthenticated settings")
	}
	savedCSRF := api.csrf
	api.csrf = "wrong"
	api.call("PUT", "/api/log-settings", logSettingsInput{RetentionHours: 1, Revision: 3}, 403)
	api.csrf = savedCSRF
	// Stored events from older releases have no stdout flag. Retention must wait.
	var oldAccess, oldAudit, recent int64
	for _, q := range []struct {
		sql string
		id  *int64
	}{
		{"INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer) VALUES(now()-interval '7 hours',0,'GET',200,1,'192.0.2.1') RETURNING id", &oldAccess},
		{"INSERT INTO audit_events(at,actor,action,resource) VALUES(now()-interval '7 hours','admin','test.retained','safe') RETURNING id", &oldAudit},
		{"INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer) VALUES(now(),0,'GET',502,1,'192.0.2.1') RETURNING id", &recent},
	} {
		if err = a.db.QueryRow(ctx, q.sql).Scan(q.id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = a.db.Exec(ctx, "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES('old',now()-interval '7 hours',$1,now()+interval '1 day','{}'),('recent',now(),$1,now()+interval '1 day','{}')", site); err != nil {
		t.Fatal(err)
	}
	if err = a.cleanupLogs(ctx); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err = a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM access_logs WHERE id=$1)", oldAccess).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("deleted unexported access")
	}
	if err = a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM audit_events WHERE id=$1)", oldAudit).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("deleted unexported audit")
	}
	if err = a.exportStoredLogs(ctx, slog.New(slog.NewJSONHandler(failedLogWriter{}, nil))); err == nil {
		t.Fatal("sink failure not reported")
	}
	var pending bool
	if err = a.db.QueryRow(ctx, "SELECT NOT stdout_emitted FROM audit_events WHERE id=$1", oldAudit).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if !pending {
		t.Fatal("failed export acknowledged")
	}
	// An uncommitted audit must never be reported as a completed change.
	tx, err := a.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			t.Error("rollback:", e)
		}
	}()
	if err = audit(ctx, tx, "admin", "test.uncommitted", "safe"); err != nil {
		t.Fatal(err)
	}
	var out logTestBuffer
	logger := slog.New(slog.NewJSONHandler(&out, nil))
	errs := make(chan error, 2)
	go func() { errs <- a.exportStoredLogs(ctx, logger) }()
	go func() { errs <- b.exportStoredLogs(ctx, logger) }()
	for range 2 {
		if err = <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "test.uncommitted") {
		t.Fatal("rolled-back audit exported")
	}
	if strings.Count(out.String(), `"action":"test.retained"`) != 1 {
		t.Fatal("audit missing/duplicated by replicas", out.String())
	}
	if err = a.db.QueryRow(ctx, "SELECT stdout_emitted FROM access_logs WHERE id=$1", oldAccess).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("access export unacknowledged")
	}
	// Reset only test scheduling, then parallel cleanups should perform one pass.
	if _, err = a.db.Exec(ctx, "UPDATE log_maintenance SET last_cleanup_at=NULL WHERE id"); err != nil {
		t.Fatal(err)
	}
	go func() { errs <- a.cleanupLogs(ctx) }()
	go func() { errs <- b.cleanupLogs(ctx) }()
	for range 2 {
		if err = <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if err = a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM access_logs WHERE id=$1)", oldAccess).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("old exported access retained")
	}
	if err = a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM audit_events WHERE id=$1)", oldAudit).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("old exported audit retained")
	}
	if err = a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM access_logs WHERE id=$1)", recent).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("recent access deleted")
	}
	if err = a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM traffic_evidence WHERE id='old')").Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("system evidence ceiling ignored")
	}
	if err = a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM traffic_evidence WHERE id='recent')").Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("recent evidence deleted")
	}
	var count int64
	if err = a.db.QueryRow(ctx, "SELECT access_deleted FROM log_maintenance WHERE id").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("cleanup duplicated", count)
	}
	// Whole management route remains discoverable with explicit configuration scope.
	if agentScopeFor("PUT /api/log-settings") != "configuration" {
		t.Fatal("wrong agent scope")
	}
}

func TestLogRetentionShutdownFlush(t *testing.T) {
	for _, sinkFails := range []bool{false, true} {
		name := "final_commits"
		if sinkFails {
			name = "sink_failure_retains_records"
		}
		t.Run(name, func(t *testing.T) {
			a := newTestReplica(t, testDB(t))
			ctx := context.Background()
			tx, err := a.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
					t.Error("rollback:", e)
				}
			}()
			const audits = storedLogBatchSize + 1
			if _, err = tx.Exec(ctx, "INSERT INTO audit_events(at,actor,action,resource) SELECT now()-interval '7 hours','admin','test.shutdown','safe' FROM generate_series(1,$1)", audits); err != nil {
				t.Fatal(err)
			}
			var out logTestBuffer
			logger := slog.New(slog.NewJSONHandler(&out, nil))
			// The last scheduled export cannot see the transaction still in flight.
			if err = a.exportStoredLogs(ctx, logger); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), `"action":"test.shutdown"`) {
				t.Fatal("exported an uncommitted final audit")
			}
			prior := slog.Default()
			defer slog.SetDefault(prior)
			slog.SetDefault(slog.New(slog.NewJSONHandler(failedLogWriter{}, nil)))
			workerCtx, stopWorkers := context.WithCancel(ctx)
			defer stopWorkers()
			done := make(chan struct{})
			a.access <- accessEvent{at: time.Now().Add(-7 * time.Hour), method: "GET", status: 200, requestID: "shutdown-access"}
			go func() { defer close(done); a.logWorker(workerCtx) }()
			stopWorkers()
			// As in main, wait for access persistence and the last audit producer.
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("access persistence did not finish")
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = a.FlushStoredLogs(workerCtx); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled worker context accepted: %v", err)
			}
			if sinkFails {
				flush, cancel := context.WithTimeout(ctx, 5*time.Second)
				err = a.FlushStoredLogs(flush)
				cancel()
				if err == nil {
					t.Fatal("final sink failure not reported")
				}
				if err = a.cleanupLogs(ctx); err != nil {
					t.Fatal(err)
				}
				var pending int
				if err = a.db.QueryRow(ctx, "SELECT (SELECT count(*) FROM audit_events WHERE NOT stdout_emitted)+(SELECT count(*) FROM access_logs WHERE NOT stdout_emitted)").Scan(&pending); err != nil || pending != audits+1 {
					t.Fatalf("failed final export lost records: pending=%d err=%v", pending, err)
				}
			}
			slog.SetDefault(logger)
			flush, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = a.FlushStoredLogs(flush)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(out.String(), `"action":"test.shutdown"`); got != audits {
				t.Fatalf("final audits exported: got %d want %d", got, audits)
			}
			if got := strings.Count(out.String(), `"request_id":"shutdown-access"`); got != 1 {
				t.Fatalf("final persisted access exported %d times", got)
			}
			var pending int
			if err = a.db.QueryRow(ctx, "SELECT (SELECT count(*) FROM audit_events WHERE NOT stdout_emitted)+(SELECT count(*) FROM access_logs WHERE NOT stdout_emitted)").Scan(&pending); err != nil || pending != 0 {
				t.Fatalf("final export did not drain all batches: pending=%d err=%v", pending, err)
			}
		})
	}
}

// TestFlushStoredLogsWritesRowsLockedByAnEndingTransaction pins the shutdown
// race from #753. A cancelled background export leaves its FOR UPDATE row locks
// in place until the server finishes the connection teardown, because the
// driver delivers the cancel from a background goroutine and returns to the
// caller immediately. The final flush's FOR UPDATE SKIP LOCKED query then
// silently skips exactly those rows and reads the empty batch as "drained", so
// a committed audit entry is never written to the stopped container's output.
// The flush must confirm the pending count and retry within its deadline,
// writing the locked record before the process exits.
func TestFlushStoredLogsWritesRowsLockedByAnEndingTransaction(t *testing.T) {
	a := newTestReplica(t, testDB(t))
	ctx := context.Background()
	var auditID int64
	if err := a.db.QueryRow(ctx, "INSERT INTO audit_events(at,actor,action,resource) VALUES(now(),'admin','test.locked-flush','safe') RETURNING id").Scan(&auditID); err != nil {
		t.Fatal(err)
	}
	// Stand in for the transaction that is ending: it holds the row lock, the
	// window a cancelled export leaves behind where the client has given up but
	// the server still holds the FOR UPDATE lock.
	holder, err := a.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := holder.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			t.Error("rollback holder:", e)
		}
	})
	if _, err = holder.Exec(ctx, "SELECT id FROM audit_events WHERE id=$1 FOR UPDATE", auditID); err != nil {
		t.Fatal(err)
	}
	var out logTestBuffer
	restore := swapDefaultLogger(&out)
	defer restore()
	flushCtx, cancelFlush := context.WithTimeout(ctx, 5*time.Second)
	defer cancelFlush()
	flushDone := make(chan error, 1)
	go func() { flushDone <- a.FlushStoredLogs(flushCtx) }()
	// Let the flush observe the locked row and enter its retry loop, then end
	// the holder the way the server finishes the cancelled connection's teardown.
	time.Sleep(500 * time.Millisecond)
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-flushDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("flush did not finish after the lock was released")
	}
	if got := strings.Count(out.String(), `"action":"test.locked-flush"`); got != 1 {
		t.Fatalf("locked audit exported %d times, want 1: %s", got, out.String())
	}
	var emitted bool
	if err := a.db.QueryRow(ctx, "SELECT stdout_emitted FROM audit_events WHERE id=$1", auditID).Scan(&emitted); err != nil {
		t.Fatal(err)
	}
	if !emitted {
		t.Fatal("locked audit was not marked stdout_emitted")
	}
}

// TestFlushStoredLogsReportsDeadlineForRowsStillLocked pins the other half of
// the shutdown flush contract (#753): when a row stays locked past the flush
// deadline, the flush must report the deadline error and leave the record
// pending for the next start instead of returning success on a short batch.
func TestFlushStoredLogsReportsDeadlineForRowsStillLocked(t *testing.T) {
	a := newTestReplica(t, testDB(t))
	ctx := context.Background()
	var auditID int64
	if err := a.db.QueryRow(ctx, "INSERT INTO audit_events(at,actor,action,resource) VALUES(now(),'admin','test.locked-deadline','safe') RETURNING id").Scan(&auditID); err != nil {
		t.Fatal(err)
	}
	holder, err := a.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := holder.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			t.Error("rollback holder:", e)
		}
	})
	if _, err = holder.Exec(ctx, "SELECT id FROM audit_events WHERE id=$1 FOR UPDATE", auditID); err != nil {
		t.Fatal(err)
	}
	var out logTestBuffer
	restore := swapDefaultLogger(&out)
	defer restore()
	flushCtx, cancelFlush := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancelFlush()
	if err = a.FlushStoredLogs(flushCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("flush with a locked row past the deadline returned %v, want context.DeadlineExceeded", err)
	}
	if got := strings.Count(out.String(), `"action":"test.locked-deadline"`); got != 0 {
		t.Fatalf("locked audit exported %d times under the deadline, want 0: %s", got, out.String())
	}
	var emitted bool
	if err = a.db.QueryRow(ctx, "SELECT stdout_emitted FROM audit_events WHERE id=$1", auditID).Scan(&emitted); err != nil {
		t.Fatal(err)
	}
	if emitted {
		t.Fatal("locked audit was marked stdout_emitted although the flush timed out")
	}
}

func TestLogRetentionCleanupCatchup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, insert, count, deleted string
		perPass                      int
	}{
		{"access", "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,stdout_emitted) SELECT now()-interval '7 hours',0,'GET',200,1,'192.0.2.1',true FROM generate_series(1,$1)", "SELECT count(*) FROM access_logs", "access_deleted", cleanupBatchSize * cleanupAccessBatches},
		{"audit", "INSERT INTO audit_events(at,actor,action,resource,stdout_emitted) SELECT now()-interval '7 hours','admin','test.backlog','safe',true FROM generate_series(1,$1)", "SELECT count(*) FROM audit_events WHERE action='test.backlog'", "audit_deleted", cleanupBatchSize},
		{"evidence", "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) SELECT n::text,now()-interval '7 hours',1,now()+interval '1 day','{}' FROM generate_series(1,$1) n", "SELECT count(*) FROM traffic_evidence", "evidence_deleted", cleanupBatchSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testDB(t)
			a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
			ctx := context.Background()
			if _, err := a.db.Exec(ctx, "INSERT INTO sites(id,name,hostnames,upstream) VALUES(1,'test','{test.invalid}','http://127.0.0.1')"); err != nil {
				t.Fatal(err)
			}
			// Pin a six-hour window and align the audit floor so every case
			// exercises the bounded catch-up sweep it asserts on rather than
			// the installation default.
			if _, err := a.db.Exec(ctx, "UPDATE log_settings SET retention_hours=6, audit_retention_hours=6 WHERE id"); err != nil {
				t.Fatal(err)
			}
			total := tc.perPass*(cleanupCatchupPasses+1) + 1
			if _, err := a.db.Exec(ctx, tc.insert, total); err != nil {
				t.Fatal(err)
			}
			if err := a.cleanupLogs(ctx); err != nil {
				t.Fatal(err)
			}
			var remaining int
			if err := a.db.QueryRow(ctx, tc.count).Scan(&remaining); err != nil || remaining != tc.perPass+1 {
				t.Fatalf("catch-up was not bounded or stopped after one pass: remaining=%d err=%v", remaining, err)
			}
			var due bool
			if err := a.db.QueryRow(ctx, "SELECT last_cleanup_at IS NULL OR last_cleanup_at<now()-interval '5 seconds' FROM log_maintenance WHERE id").Scan(&due); err != nil || !due {
				t.Fatalf("backlog incorrectly entered cooldown: due=%v err=%v", due, err)
			}
			// A second replica must continue immediately without resetting state.
			if err := b.cleanupLogs(ctx); err != nil {
				t.Fatal(err)
			}
			if err := a.db.QueryRow(ctx, tc.count).Scan(&remaining); err != nil || remaining != 0 {
				t.Fatalf("replica failed to finish catch-up: remaining=%d err=%v", remaining, err)
			}
			var deleted int
			if err := a.db.QueryRow(ctx, "SELECT "+tc.deleted+" FROM log_maintenance WHERE id").Scan(&deleted); err != nil || deleted != total {
				t.Fatalf("cleanup count: got %d want %d err=%v", deleted, total, err)
			}
			if _, err := a.db.Exec(ctx, tc.insert, 1); err != nil {
				t.Fatal(err)
			}
			if err := a.cleanupLogs(ctx); err != nil {
				t.Fatal(err)
			}
			if err := a.db.QueryRow(ctx, tc.count).Scan(&remaining); err != nil || remaining != 1 {
				t.Fatalf("cleared backlog did not enter normal cooldown: remaining=%d err=%v", remaining, err)
			}
		})
	}
}

// A failed backlog sample must not be silent: the unexported gauges hold
// their last value, and the failure is counted and exposed so a frozen gauge
// is distinguishable from a fresh one.
func TestBacklogSampleFailureNotSilent(t *testing.T) {
	t.Parallel()
	a, _, _, _, _ := captchaFixture(t)
	ctx := context.Background()
	a.unexportedAccess.Store(41)
	if _, e := a.db.Exec(ctx, "ALTER TABLE access_logs RENAME COLUMN stdout_emitted TO stdout_emitted_broken"); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := a.db.Exec(ctx, "ALTER TABLE access_logs RENAME COLUMN stdout_emitted_broken TO stdout_emitted"); e != nil && !strings.Contains(e.Error(), "does not exist") {
			t.Error(e)
		}
	})
	a.sampleUnexportedBacklog(ctx)
	if a.unexportedAccess.Load() != 41 {
		t.Fatal("gauge did not hold its last value:", a.unexportedAccess.Load())
	}
	expose := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		a.prom.handler.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), "GET", "/metrics", nil))
		return w.Body.String()
	}
	if body := expose(); !strings.Contains(body, "aegis_backlog_sample_failures") {
		t.Fatal("backlog sample failure not exposed in metrics")
	}
	// Recovery clears the failing episode; the counter keeps its history.
	if _, e := a.db.Exec(ctx, "ALTER TABLE access_logs RENAME COLUMN stdout_emitted_broken TO stdout_emitted"); e != nil {
		t.Fatal(e)
	}
	a.sampleUnexportedBacklog(ctx)
	if body := expose(); !strings.Contains(body, "aegis_backlog_sample_failures 1") {
		t.Fatal("failure count not retained after recovery")
	}
}
