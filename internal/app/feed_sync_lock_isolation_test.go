package app

// The feed-sync advisory lock must be isolated per schema: PostgreSQL
// advisory locks are database-global and ignore search_path, so two
// deployments sharing one database through different schemas syncing feeds
// with the same id must not block each other. Red on a schema-blind lock key
// (the second lock returns 409 "already syncing"); green with the per-schema
// discriminator in the key.
import (
	"context"
	"testing"
	"time"
)

func TestFeedSyncAdvisoryLockIsolatedPerSchema(t *testing.T) {
	t.Parallel()
	// Two schemas in the SAME database. Database tests normally get their own
	// database, so this test prepares both schemas inside its copy explicitly.
	cfg := testDB(t)
	cfgA, cfgB := testSchemaConfig(t, cfg, "lock_isolation_a"), testSchemaConfig(t, cfg, "lock_isolation_b")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	a, e := New(ctx, cfgA)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Close)
	if e = a.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	b, e := New(ctx, cfgB)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(b.Close)
	if e = b.initialize(ctx); e != nil {
		t.Fatal(e)
	}
	for _, app := range []*App{a, b} {
		if _, e := app.db.Exec(ctx, "INSERT INTO rule_feeds(name,url,site_id) VALUES('lock-isolation','http://127.0.0.1:1/feed',NULL)"); e != nil {
			t.Fatal(e)
		}
	}
	// Replica A holds its feed 1's sync lock across the assertion below.
	connA, _, e := a.lockFeedForSync(ctx, 1)
	if e != nil {
		t.Fatal(e)
	}
	defer unlockFeedSync(ctx, connA, 1)
	// Replica B, in a different schema of the same database, must still
	// be able to lock its own feed 1 — same feed id, different schema.
	connB, _, e := b.lockFeedForSync(ctx, 1)
	if e != nil {
		t.Fatalf("a concurrent sync in another schema of the same database must not be blocked by the first: %v", e)
	}
	unlockFeedSync(ctx, connB, 1)
}
