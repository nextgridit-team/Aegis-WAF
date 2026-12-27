package app

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The embedded schema and the constant that decides whether a database is
// current must agree, so a new schema block cannot be skipped on upgrade.
func TestLatestSchemaVersionMatchesSchemaFile(t *testing.T) {
	markers := regexp.MustCompile(`INSERT INTO schema_version\s*(?:\(version\))?\s*VALUES\s*\(?\s*(\d+)`).FindAllStringSubmatch(schema, -1)
	if len(markers) == 0 {
		t.Fatal("schema.sql has no version markers")
	}
	latest := 0
	for _, marker := range markers {
		version, e := strconv.Atoi(marker[1])
		if e != nil {
			t.Fatalf("schema version marker %q: %v", marker[0], e)
		}
		if version > latest {
			latest = version
		}
	}
	if latest != latestSchemaVersion {
		t.Fatalf("schema.sql ends at version %d, latestSchemaVersion is %d", latest, latestSchemaVersion)
	}
}

// TestCurrentSchemaSetupTakesNoTableLocks starts initialization on a database
// already at the current schema while another session holds a read lock on
// access_logs, as a second replica's running worker does. Initialization must
// finish without waiting for that lock: the schema statements, which alter
// access_logs and need an exclusive lock, are not run again.
func TestCurrentSchemaSetupTakesNoTableLocks(t *testing.T) {
	ctx := context.Background()
	cfg := testDB(t)
	a, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	reader, e := pgx.Connect(ctx, cfg.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Close(context.Background())
	tx, e := reader.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := tx.Rollback(context.Background()); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			t.Errorf("release read lock: %v", e)
		}
	}()
	var rows int
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM access_logs").Scan(&rows); e != nil {
		t.Fatal(e)
	}
	work, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if e = a.initialize(work); e != nil {
		t.Fatalf("initialization on a current schema waited for or failed on a worker's read lock: %v", e)
	}
	var applied int
	if e = a.db.QueryRow(ctx, "SELECT count(*) FROM schema_version WHERE version BETWEEN 1 AND $1", latestSchemaVersion).Scan(&applied); e != nil || applied != latestSchemaVersion {
		t.Fatalf("schema versions present = %d, err=%v", applied, e)
	}
}

// A deadlock victim is retried a bounded number of times; any other error is
// reported on the first attempt.
func TestRetryDeadlockedRetriesOnlyDeadlocks(t *testing.T) {
	ctx := context.Background()
	deadlock := &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
	calls := 0
	e := retryDeadlocked(ctx, func(context.Context) error {
		calls++
		if calls < schemaSetupAttempts {
			return deadlock
		}
		return nil
	})
	if e != nil || calls != schemaSetupAttempts {
		t.Fatalf("deadlock was not retried to success: err=%v calls=%d", e, calls)
	}
	other := &pgconn.PgError{Code: "42P01", Message: `relation "sites" does not exist`}
	calls = 0
	if e = retryDeadlocked(ctx, func(context.Context) error { calls++; return other }); !errors.Is(e, other) || calls != 1 {
		t.Fatalf("a non-deadlock error was retried: err=%v calls=%d", e, calls)
	}
	calls = 0
	if e = retryDeadlocked(ctx, func(context.Context) error { calls++; return deadlock }); !errors.Is(e, deadlock) || calls != schemaSetupAttempts {
		t.Fatalf("deadlock retries were not bounded: err=%v calls=%d", e, calls)
	}
}
