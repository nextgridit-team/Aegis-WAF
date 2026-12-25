package app

import (
	"context"
	"testing"
	"time"
)

type minuteRow struct {
	internetAllowed, internetBlocked, lanAllowed, lanBlocked int64
}

func readMinuteRows(t *testing.T, a *App, site int64) []minuteRow {
	t.Helper()
	rows, e := a.db.Query(context.Background(), `SELECT internet_allowed, internet_blocked, lan_allowed, lan_blocked
		FROM access_minute_totals WHERE site_id=$1 ORDER BY minute`, site)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	read := []minuteRow{}
	for rows.Next() {
		var row minuteRow
		if e = rows.Scan(&row.internetAllowed, &row.internetBlocked, &row.lanAllowed, &row.lanBlocked); e != nil {
			t.Fatal(e)
		}
		read = append(read, row)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return read
}

func TestAggregateTrafficMinutesIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	site := createStatusSite(t, a, "Minutes", true)
	now := time.Now()
	earlier := now.Add(-5 * time.Minute)
	later := now.Add(-3 * time.Minute)
	batch := []accessEvent{
		{site: site, method: "GET", status: 200, at: earlier, peer: "198.51.100.40"},
		{site: site, method: "GET", status: 403, at: earlier, peer: "198.51.100.40", blocked: true},
		{site: site, method: "GET", status: 200, at: earlier, peer: "10.0.0.8"},
		{site: site, method: "GET", status: 403, at: earlier, peer: "192.168.5.8", blocked: true},
		{site: site, method: "GET", status: 200, at: later, peer: "198.51.100.40"},
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	if e := a.AggregateTrafficMinutes(ctx); e != nil {
		t.Fatal(e)
	}
	want := []minuteRow{{1, 1, 1, 1}, {1, 0, 0, 0}}
	got := readMinuteRows(t, a, site)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("minute totals = %+v, want %+v", got, want)
	}
	// A second run, and a second replica racing it, must not count a minute twice.
	other := newTestReplica(t, cfg)
	mine, theirs := make(chan error, 1), make(chan error, 1)
	go func() { mine <- a.AggregateTrafficMinutes(ctx) }()
	go func() { theirs <- other.AggregateTrafficMinutes(ctx) }()
	if e, f := <-mine, <-theirs; e != nil || f != nil {
		t.Fatalf("concurrent aggregation: %v %v", e, f)
	}
	if again := readMinuteRows(t, a, site); len(again) != 2 || again[0] != want[0] || again[1] != want[1] {
		t.Fatalf("concurrent run counted a minute twice: %+v", again)
	}
	// A missed minute is filled in from the durable log.
	if _, e := a.db.Exec(ctx, `DELETE FROM access_minute_totals WHERE site_id=$1 AND internet_allowed=1 AND lan_allowed=1`, site); e != nil {
		t.Fatal(e)
	}
	if e := a.AggregateTrafficMinutes(ctx); e != nil {
		t.Fatal(e)
	}
	if filled := readMinuteRows(t, a, site); len(filled) != 2 || filled[0] != want[0] || filled[1] != want[1] {
		t.Fatalf("missed minute was not filled in: %+v", filled)
	}
	// A later minute is added without touching the earlier rows.
	batch = []accessEvent{
		{site: site, method: "GET", status: 200, at: now.Add(-2 * time.Minute), peer: "198.51.100.41"},
		{site: site, method: "GET", status: 200, at: now.Add(-2 * time.Minute), peer: "10.0.0.9"},
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	if e := a.AggregateTrafficMinutes(ctx); e != nil {
		t.Fatal(e)
	}
	after := readMinuteRows(t, a, site)
	if len(after) != 3 || after[0] != want[0] || after[1] != want[1] || after[2] != (minuteRow{1, 0, 1, 0}) {
		t.Fatalf("later minute: %+v", after)
	}
	// Rows older than the seven-day retention are dropped.
	if _, e := a.db.Exec(ctx, `INSERT INTO access_minute_totals (minute, site_id, internet_blocked) VALUES (date_trunc('minute', now()) - interval '9 days', $1, 5)`, site); e != nil {
		t.Fatal(e)
	}
	if e := a.AggregateTrafficMinutes(ctx); e != nil {
		t.Fatal(e)
	}
	if kept := readMinuteRows(t, a, site); len(kept) != 3 {
		t.Fatalf("expired minute was kept: %+v", kept)
	}
}
