package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// databaseErrorRecorder records every error the database server returns to the
// traced pool. PostgreSQL writes those same errors to its log, so an empty
// record means startup produced no database-log error.
type databaseErrorRecorder struct {
	mu   sync.Mutex
	errs []string
}

func (r *databaseErrorRecorder) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (r *databaseErrorRecorder) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if !errors.As(data.Err, &pgErr) {
		return
	}
	r.mu.Lock()
	r.errs = append(r.errs, pgErr.Code+": "+pgErr.Message)
	r.mu.Unlock()
}

func (r *databaseErrorRecorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.errs...)
}

// tracedTestPool opens a pool with the startup settings the product uses and
// records every database error returned on it.
func tracedTestPool(t *testing.T, cfg Config, recorder pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	pc, e := pgxpool.ParseConfig(cfg.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	pc.MaxConns = 20
	pc.ConnConfig.ConnectTimeout = 5 * time.Second
	pc.ConnConfig.RuntimeParams["statement_timeout"] = "15000"
	pc.ConnConfig.Tracer = recorder
	pool, e := pgxpool.NewWithConfig(context.Background(), pc)
	if e != nil {
		t.Fatal(e)
	}
	return pool
}

// TestStartupWorkersWaitForSchemaSetup starts the replica's real worker set on
// an empty database and on the schema of the previous version while another
// session holds the migration lock, as a second replica's running schema setup
// does, and requires that the database reports no error: no worker queries a
// table the schema setup has not created yet. A request answered before the
// schema is ready must still reach the access log afterwards.
func TestStartupWorkersWaitForSchemaSetup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		legacy string
	}{
		{"empty database", ""},
		{"previous schema", previousSchemaSQL(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runStartupWhileMigrationLocked(t, tc.legacy)
		})
	}
}

// previousSchemaSQL returns the embedded schema without its latest version
// block, the state an older release left behind one upgrade short. The cut
// marker follows the schema's own highest version, so a new schema block moves
// the fixture with it instead of leaving it two versions behind.
func previousSchemaSQL(t *testing.T) string {
	t.Helper()
	version := embeddedVersion(t)
	cut := strings.Index(schema, fmt.Sprintf("\n-- Version %d:", version))
	if cut < 0 {
		t.Fatalf("schema.sql lost its version %d block", version)
	}
	return schema[:cut]
}

// embeddedVersion returns the version read from the embedded schema.
func embeddedVersion(t *testing.T) int {
	t.Helper()
	version, e := embeddedSchemaVersion()
	if e != nil {
		t.Fatal(e)
	}
	return version
}

func runStartupWhileMigrationLocked(t *testing.T, legacy string) {
	t.Helper()
	ctx := context.Background()
	cfg := emptyTestDB(t)
	// The configuration's feed interval would otherwise let the feed worker
	// contact its public source during the test.
	cfg.FeedInterval = time.Hour
	holder, e := pgx.Connect(ctx, cfg.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Close(context.Background())
	if legacy != "" {
		if _, e = holder.Exec(ctx, legacy); e != nil {
			t.Fatalf("prepare previous schema: %v", e)
		}
	}
	if _, e = holder.Exec(ctx, "SELECT pg_advisory_lock(700010)"); e != nil {
		t.Fatal(e)
	}
	recorder := &databaseErrorRecorder{}
	pool := tracedTestPool(t, cfg, recorder)
	a, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	a.db.Close()
	a.db = pool
	defer a.Close()
	workerCtx, stopWorkers := context.WithCancel(ctx)
	waitWorkers := a.StartWorkers(workerCtx)
	defer func() {
		stopWorkers()
		waitWorkers()
	}()
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://startup.example.com/", nil)
	a.Public(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("request before schema setup returned %d, want 503", w.Code)
	}
	requestID := w.Header().Get("X-Request-ID")
	if requestID == "" {
		t.Fatal("early response carries no request id")
	}
	// The workers and the configuration loop run while the other session
	// still holds the migration lock.
	time.Sleep(750 * time.Millisecond)
	if a.initialized.Load() {
		t.Fatal("initialization finished while the migration lock was held")
	}
	if _, e = holder.Exec(ctx, "SELECT pg_advisory_unlock(700010)"); e != nil {
		t.Fatal(e)
	}
	eventually(t, func() bool { return a.initialized.Load() && a.dbOK.Load() })
	time.Sleep(200 * time.Millisecond)
	assertNoDatabaseErrors(t, recorder, "startup")
	eventually(t, func() bool {
		var stored int
		if e := pool.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE request_id=$1", requestID).Scan(&stored); e != nil {
			t.Fatal(e)
		}
		return stored == 1
	})
	time.Sleep(200 * time.Millisecond)
	assertNoDatabaseErrors(t, recorder, "startup and early access logging")
}

func assertNoDatabaseErrors(t *testing.T, recorder *databaseErrorRecorder, stage string) {
	t.Helper()
	if errs := recorder.recorded(); len(errs) > 0 {
		t.Fatalf("database reported %d error(s) during %s: %v", len(errs), stage, errs)
	}
}
