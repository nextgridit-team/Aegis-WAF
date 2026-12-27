package app

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The schema version that decides whether a database is current is read from
// the embedded schema's own markers, so a new schema block on the default
// branch needs no second edit here.
func TestSchemaVersionReadsHighestMarker(t *testing.T) {
	for _, tc := range []struct {
		name   string
		schema string
		want   int
	}{
		{
			name: "out of order markers",
			schema: "INSERT INTO schema_version VALUES (9) ON CONFLICT DO NOTHING;\n" +
				"INSERT INTO schema_version VALUES (3) ON CONFLICT DO NOTHING;\n" +
				"INSERT INTO schema_version (version) VALUES (17) ON CONFLICT DO NOTHING;\n" +
				"INSERT INTO schema_version VALUES (11) ON CONFLICT DO NOTHING;\n",
			want: 17,
		},
		{
			name:   "single marker",
			schema: "INSERT INTO schema_version VALUES (1) ON CONFLICT DO NOTHING;",
			want:   1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, e := parseSchemaVersion(tc.schema)
			if e != nil {
				t.Fatal(e)
			}
			if got != tc.want {
				t.Fatalf("schema version = %d, want %d", got, tc.want)
			}
		})
	}
}

// The embedded schema parses, and its highest version marker matches the last
// `-- Version N:` block it declares, so the version the startup skip decision
// uses is the schema's own.
func TestEmbeddedSchemaVersionMatchesLastBlock(t *testing.T) {
	version, e := embeddedSchemaVersion()
	if e != nil {
		t.Fatal(e)
	}
	heading := "\n-- Version " + strconv.Itoa(version) + ":"
	if !strings.Contains(schema, heading) {
		t.Fatalf("embedded schema declares version %d but has no %q block", version, heading)
	}
}

// A schema without a version marker is refused instead of assuming a version.
func TestSchemaVersionRefusesSchemaWithoutMarker(t *testing.T) {
	if _, e := parseSchemaVersion("CREATE TABLE sites (id bigint PRIMARY KEY);"); e == nil {
		t.Fatal("schema without a version marker was accepted")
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
	// This branch's testDB gives a fresh empty schema, unlike the prepared
	// template database on the default branch; bring the schema to the
	// current version first, as the test's premise describes.
	setup, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	if e = setup.initialize(ctx); e != nil {
		setup.Close()
		t.Fatal(e)
	}
	setup.Close()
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
	version := embeddedVersion(t)
	if e = a.db.QueryRow(ctx, "SELECT count(*) FROM schema_version WHERE version BETWEEN 1 AND $1", version).Scan(&applied); e != nil || applied != version {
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
