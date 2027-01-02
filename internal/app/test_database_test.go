package app

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// Each database test gets its own database copied from one prepared template
// database. Preparing the schema and seed rows once avoids running the
// migration lock (700010) in every test: the lock is database-wide, so
// parallel tests sharing one database queued behind it and hit the product's
// 15-second statement timeout under load. A copy also isolates the test's
// rows from every other test the way the old per-test schema did.
//
// dbTestSlots bounds how many database-backed tests run concurrently: suite
// parallelizes across the host's cores, but every replica keeps its own
// connection pool and the postgres behind TEST_DATABASE_URL caps concurrent
// connections. Serial tests acquire and release immediately.
var (
	testSchemaSequence atomic.Uint64
	dbTestSlots        = make(chan struct{}, 12)
	testTemplate       struct {
		once  sync.Once
		admin *pgxpool.Pool
		name  string
		err   error
	}
)

func testConfig(databaseURL string) Config {
	return Config{DatabaseURL: databaseURL, BootstrapSecret: strings.Repeat("b", 40), Key: bytes.Repeat([]byte{1}, 32), KeyID: "test", Refresh: 25 * time.Millisecond, FeedInterval: 50 * time.Millisecond,
		// A race-enabled build on a small runner multiplies the bcrypt
		// hashing time past the test clients' timeout (#378); the cheapest
		// sound cost keeps the tests fast without touching production.
		BcryptCost: bcrypt.MinCost}
}

func testDatabaseRawURL(t *testing.T) string {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("set TEST_DATABASE_URL to run real PostgreSQL integration tests")
	}
	return raw
}

func testDatabaseURL(raw, database string) (string, error) {
	parsed, e := url.Parse(raw)
	if e != nil {
		return "", fmt.Errorf("parse test database URL: %w", e)
	}
	parsed.Path = "/" + database
	query := parsed.Query()
	query.Del("search_path")
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func createTestDatabase(ctx context.Context, admin *pgxpool.Pool, name, template string) error {
	statement := "CREATE DATABASE " + pgx.Identifier{name}.Sanitize()
	if template != "" {
		statement += " TEMPLATE " + pgx.Identifier{template}.Sanitize()
	}
	if _, e := admin.Exec(ctx, statement); e != nil {
		return fmt.Errorf("create database %s: %w", name, e)
	}
	return nil
}

func prepareTestTemplate(raw string) (admin *pgxpool.Pool, name string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cfg, e := pgxpool.ParseConfig(raw)
	if e != nil {
		return nil, "", fmt.Errorf("parse test database URL: %w", e)
	}
	cfg.MaxConns = 24
	admin, e = pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return nil, "", fmt.Errorf("connect test database: %w", e)
	}
	name = fmt.Sprintf("aegis_template_%d_%d", os.Getpid(), time.Now().UnixNano())
	if e = createTestDatabase(ctx, admin, name, ""); e != nil {
		admin.Close()
		return nil, "", e
	}
	templateURL, e := testDatabaseURL(raw, name)
	if e != nil {
		admin.Close()
		return nil, "", e
	}
	replica, e := New(ctx, testConfig(templateURL))
	if e != nil {
		admin.Close()
		return nil, "", fmt.Errorf("open test template: %w", e)
	}
	if e = replica.initialize(ctx); e != nil {
		replica.Close()
		admin.Close()
		return nil, "", fmt.Errorf("initialize test template: %w", e)
	}
	replica.Close()
	return admin, name, nil
}

func testDatabaseTemplate(raw string) (*pgxpool.Pool, string, error) {
	testTemplate.once.Do(func() {
		testTemplate.admin, testTemplate.name, testTemplate.err = prepareTestTemplate(raw)
	})
	return testTemplate.admin, testTemplate.name, testTemplate.err
}

func dropTestDatabase(t *testing.T, admin *pgxpool.Pool, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, e := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); e != nil {
		t.Logf("drop test database %s: %v", name, e)
	}
}

// cleanupTestDatabaseServer removes the shared template database and closes
// the admin pool after the test binary finishes.
func cleanupTestDatabaseServer() {
	if testTemplate.admin == nil {
		return
	}
	if testTemplate.name != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if _, e := testTemplate.admin.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{testTemplate.name}.Sanitize()+" WITH (FORCE)"); e != nil {
			slog.Error("drop test template database", "name", testTemplate.name, "error", e)
		}
		cancel()
	}
	testTemplate.admin.Close()
}

func TestMain(m *testing.M) {
	code := m.Run()
	cleanupTestDatabaseServer()
	os.Exit(code)
}

func testDatabaseAccess(t *testing.T) (raw string, admin *pgxpool.Pool, template string) {
	t.Helper()
	raw = testDatabaseRawURL(t)
	dbTestSlots <- struct{}{}
	t.Cleanup(func() { <-dbTestSlots })
	admin, template, e := testDatabaseTemplate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return raw, admin, template
}

func newTestDatabaseCopy(t *testing.T, raw string, admin *pgxpool.Pool, template string) Config {
	t.Helper()
	name := fmt.Sprintf("test_%d_%d", time.Now().UnixNano(), testSchemaSequence.Add(1))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	e := createTestDatabase(ctx, admin, name, template)
	cancel()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { dropTestDatabase(t, admin, name) })
	databaseURL, e := testDatabaseURL(raw, name)
	if e != nil {
		t.Fatal(e)
	}
	return testConfig(databaseURL)
}

// testDB returns a configuration pointing at a fresh copy of the prepared
// template database. Its schema and seeded rows already exist; callers use
// newTestReplica or run initialize themselves when the test exercises
// initialization or migrations.
func testDB(t *testing.T) Config {
	t.Helper()
	raw, admin, template := testDatabaseAccess(t)
	return newTestDatabaseCopy(t, raw, admin, template)
}

// emptyTestDB returns a configuration pointing at a fresh, completely empty
// database for tests that run the real initialization from nothing.
func emptyTestDB(t *testing.T) Config {
	t.Helper()
	raw, admin, _ := testDatabaseAccess(t)
	return newTestDatabaseCopy(t, raw, admin, "")
}

func newTestReplica(t *testing.T, cfg Config) *App {
	t.Helper()
	a, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	// testDB hands out a copy of the initialized template database.
	a.initialized.Store(true)
	// Every test replica that runs a real simulation gets a longer limit than
	// the product's ten seconds, which the full suite under the race detector
	// can outlast while it compiles an engine for one simulation (#1407).
	a.simulationTimeout = 30 * time.Second
	if e = a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	a.dbOK.Store(true)
	t.Cleanup(a.Close)
	return a
}

// TestDatabaseTestsUseSeparateDatabases pins the isolation the prepared
// template provides: two tests get two databases, not two schemas of one
// database, so neither test can queue behind the other's migration lock.
func TestDatabaseTestsUseSeparateDatabases(t *testing.T) {
	t.Parallel()
	first, second := testDB(t), testDB(t)
	firstURL, e := url.Parse(first.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	secondURL, e := url.Parse(second.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	if firstURL.Path == secondURL.Path {
		t.Fatalf("two tests share database %q", firstURL.Path)
	}
}

// testSchemaConfig creates one schema inside the configuration's database and
// returns a copy pointing at it, for tests about schema-scoped behaviour in a
// shared database.
func testSchemaConfig(t *testing.T, cfg Config, schema string) Config {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, e := pgxpool.New(ctx, cfg.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = connection.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); e != nil {
		connection.Close()
		t.Fatal(e)
	}
	connection.Close()
	parsed, e := url.Parse(cfg.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	out := cfg
	out.DatabaseURL = parsed.String()
	return out
}
