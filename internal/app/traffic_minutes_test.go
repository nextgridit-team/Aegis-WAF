package app

import (
	"context"
	"testing"
	"time"
)

type minuteRow struct {
	internetAllowed, internetBlocked, lanAllowed, lanBlocked int64
}

func readMinuteRows(t *testing.T, a *App, site int64) map[int64]minuteRow {
	t.Helper()
	rows, e := a.db.Query(context.Background(), `SELECT minute, internet_allowed, internet_blocked, lan_allowed, lan_blocked
		FROM access_minute_totals WHERE site_id=$1 ORDER BY minute`, site)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	read := map[int64]minuteRow{}
	for rows.Next() {
		var minute time.Time
		var row minuteRow
		if e = rows.Scan(&minute, &row.internetAllowed, &row.internetBlocked, &row.lanAllowed, &row.lanBlocked); e != nil {
			t.Fatal(e)
		}
		read[minute.Unix()] = row
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return read
}

// latestCompleteMinute returns the newest minute the aggregator may write.
func latestCompleteMinute(t *testing.T, a *App) time.Time {
	t.Helper()
	ctx := context.Background()
	conn, e := a.db.Acquire(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Release()
	through, e := completeMinuteThrough(ctx, conn)
	if e != nil {
		t.Fatal(e)
	}
	return through
}

// missingMinuteCount returns the minutes the aggregator still considers
// missing up to through, which is the log work a run would do.
func missingMinuteCount(t *testing.T, a *App, through time.Time) int {
	t.Helper()
	ctx := context.Background()
	conn, e := a.db.Acquire(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Release()
	gaps, e := missingMinutes(ctx, conn, through)
	if e != nil {
		t.Fatal(e)
	}
	return len(gaps)
}

// aggregateMinutes runs one aggregation and checks that it left no complete
// minute missing up to the newest minute it could see. It returns that minute
// so later checks are not affected by the clock advancing.
func aggregateMinutes(t *testing.T, a *App) time.Time {
	t.Helper()
	through := latestCompleteMinute(t, a)
	if e := a.AggregateTrafficMinutes(context.Background()); e != nil {
		t.Fatal(e)
	}
	if left := missingMinuteCount(t, a, through); left != 0 {
		t.Fatalf("a complete range still has %d minutes to aggregate", left)
	}
	return through
}

// assertMinuteTotals checks every busy minute's counts and that every minute
// from the first activity to the newest stored minute has a row, quiet minutes
// as zeroes.
func assertMinuteTotals(t *testing.T, rows map[int64]minuteRow, busy map[int64]minuteRow, first time.Time) {
	t.Helper()
	newest := int64(0)
	for unix := range rows {
		if unix > newest {
			newest = unix
		}
	}
	if len(rows) == 0 {
		t.Fatal("no minute rows were stored")
	}
	for minute := first; minute.Unix() <= newest; minute = minute.Add(time.Minute) {
		row, ok := rows[minute.Unix()]
		if !ok {
			t.Fatalf("minute %s has no row: %+v", minute, rows)
		}
		want := busy[minute.Unix()]
		if row != want {
			t.Fatalf("minute %s = %+v, want %+v", minute, row, want)
		}
	}
	if int64(len(rows)) != (newest-first.Unix())/60+1 {
		t.Fatalf("minute rows span more than their minutes: %+v", rows)
	}
}

func TestAggregateTrafficMinutesIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	site := createStatusSite(t, a, "Minutes", true)
	now := time.Now()
	earlier := now.Add(-5 * time.Minute).Truncate(time.Minute)
	quiet := earlier.Add(time.Minute)
	later := earlier.Add(2 * time.Minute)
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
	aggregateMinutes(t, a)
	busy := map[int64]minuteRow{
		earlier.Unix(): {1, 1, 1, 1},
		later.Unix():   {1, 0, 0, 0},
	}
	rows := readMinuteRows(t, a, site)
	assertMinuteTotals(t, rows, busy, earlier)
	if row, ok := rows[quiet.Unix()]; !ok || row != (minuteRow{0, 0, 0, 0}) {
		t.Fatalf("a minute without requests must be stored as zeroes: %+v", rows)
	}
	// A second run, and a second replica racing it, must not count a minute twice.
	other := newTestReplica(t, cfg)
	mine, theirs := make(chan error, 1), make(chan error, 1)
	go func() { mine <- a.AggregateTrafficMinutes(ctx) }()
	go func() { theirs <- other.AggregateTrafficMinutes(ctx) }()
	if e, f := <-mine, <-theirs; e != nil || f != nil {
		t.Fatalf("concurrent aggregation: %v %v", e, f)
	}
	assertMinuteTotals(t, readMinuteRows(t, a, site), busy, earlier)
	// A missed busy minute and a missed quiet minute are filled in from the
	// durable log on a later run.
	through := aggregateMinutes(t, a)
	deleted := `DELETE FROM access_minute_totals WHERE site_id=$1 AND minute IN ($2, $3)`
	if _, e := a.db.Exec(ctx, deleted, site, earlier, quiet); e != nil {
		t.Fatal(e)
	}
	if left := missingMinuteCount(t, a, through); left != 2 {
		t.Fatalf("two deleted minutes left %d to aggregate", left)
	}
	aggregateMinutes(t, a)
	assertMinuteTotals(t, readMinuteRows(t, a, site), busy, earlier)
	// A request recorded later in an already stored minute does not reopen it:
	// the minute stays as written and the next run does no log work.
	late := []accessEvent{{site: site, method: "GET", status: 200, at: quiet.Add(30 * time.Second), peer: "198.51.100.41"}}
	if e := a.storeAccessBatch(ctx, late); e != nil {
		t.Fatal(e)
	}
	aggregateMinutes(t, a)
	assertMinuteTotals(t, readMinuteRows(t, a, site), busy, earlier)
	// A newly filled minute takes its own counts and leaves the earlier
	// minutes as they were.
	stored := readMinuteRows(t, a, site)
	newest := earlier
	for unix := range stored {
		if minute := time.Unix(unix, 0); minute.After(newest) {
			newest = minute
		}
	}
	if _, e := a.db.Exec(ctx, `DELETE FROM access_minute_totals WHERE site_id=$1 AND minute=$2`, site, newest); e != nil {
		t.Fatal(e)
	}
	batch = []accessEvent{
		{site: site, method: "GET", status: 200, at: newest.Add(30 * time.Second), peer: "198.51.100.41"},
		{site: site, method: "GET", status: 200, at: newest.Add(31 * time.Second), peer: "10.0.0.9"},
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	aggregateMinutes(t, a)
	filled := busy[newest.Unix()]
	filled.internetAllowed++
	filled.lanAllowed++
	busy[newest.Unix()] = filled
	assertMinuteTotals(t, readMinuteRows(t, a, site), busy, earlier)
	// Rows older than the seven-day retention are dropped.
	old := now.AddDate(0, 0, -9).Truncate(time.Minute)
	if _, e := a.db.Exec(ctx, `INSERT INTO access_minute_totals (minute, site_id, internet_blocked) VALUES ($1, $2, 5)`, old, site); e != nil {
		t.Fatal(e)
	}
	aggregateMinutes(t, a)
	expired := readMinuteRows(t, a, site)
	if _, ok := expired[old.Unix()]; ok {
		t.Fatalf("expired minute was kept: %+v", expired)
	}
	assertMinuteTotals(t, expired, busy, earlier)
}
