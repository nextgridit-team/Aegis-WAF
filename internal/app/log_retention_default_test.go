package app

import (
	"context"
	"testing"
)

func TestTrafficRetentionDefaultAndUpgrade(t *testing.T) {
	t.Run("new installation keeps traffic logs for 24 hours", func(t *testing.T) {
		a := newTestReplica(t, testDB(t))
		ctx := context.Background()
		var retention int
		if e := a.db.QueryRow(ctx, "SELECT retention_hours FROM log_settings WHERE id").Scan(&retention); e != nil || retention != 24 {
			t.Fatalf("fresh traffic retention = %d, err=%v; want 24", retention, e)
		}
	})

	for name, stored := range map[string]int{"old six-hour default kept": 6, "configured value kept": 12} {
		t.Run(name, func(t *testing.T) {
			a := newTestReplica(t, testDB(t))
			ctx := context.Background()
			// Simulate a database upgraded from schema 47: it already holds
			// the old stored value and the old column default.
			if _, e := a.db.Exec(ctx, "UPDATE log_settings SET retention_hours=$1 WHERE id", stored); e != nil {
				t.Fatal(e)
			}
			if _, e := a.db.Exec(ctx, "ALTER TABLE log_settings ALTER COLUMN retention_hours SET DEFAULT 6; DELETE FROM schema_version WHERE version=48"); e != nil {
				t.Fatal(e)
			}
			if e := a.initialize(ctx); e != nil {
				t.Fatalf("upgrade failed: %v", e)
			}
			var retention, version int
			if e := a.db.QueryRow(ctx, "SELECT retention_hours FROM log_settings WHERE id").Scan(&retention); e != nil || retention != stored {
				t.Fatalf("upgrade changed stored traffic retention = %d, err=%v; want %d", retention, e, stored)
			}
			if e := a.db.QueryRow(ctx, "SELECT max(version) FROM schema_version").Scan(&version); e != nil || version != 48 {
				t.Fatalf("schema version = %d, err=%v; want 48", version, e)
			}
			var columnDefault string
			if e := a.db.QueryRow(ctx, "SELECT column_default FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='log_settings' AND column_name='retention_hours'").Scan(&columnDefault); e != nil || columnDefault != "24" {
				t.Fatalf("retention column default = %q, err=%v; want 24", columnDefault, e)
			}
		})
	}
}
