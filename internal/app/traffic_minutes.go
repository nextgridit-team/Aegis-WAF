package app

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	minuteRetentionDays  = 7
	minuteBackfillHours  = 6
	minuteAggregateGrace = 10 * time.Second
	trafficMinuteLockKey = 20260520
)

// TrafficMinuteWorker fills access_minute_totals from the durable access log.
func (a *App) TrafficMinuteWorker(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 30*time.Second)
		if e := a.AggregateTrafficMinutes(work); e != nil && ctx.Err() == nil {
			slog.Warn("traffic minute aggregation unavailable")
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// AggregateTrafficMinutes writes complete minutes missing from
// access_minute_totals and drops minutes older than the retention window. One
// replica takes the advisory lock and the primary key keeps a minute from
// being counted twice; a missed minute is filled in from the durable log on a
// later run. A fresh or long-idle table backfills up to minuteBackfillHours.
func (a *App) AggregateTrafficMinutes(ctx context.Context) error {
	conn, e := a.db.Acquire(ctx)
	if e != nil {
		return e
	}
	defer conn.Release()
	release, e := lockTrafficMinutes(ctx, conn)
	if e != nil || release == nil {
		return e
	}
	defer release()
	if e = aggregateMissingMinutes(ctx, conn); e != nil {
		return e
	}
	_, e = conn.Exec(ctx, fmt.Sprintf(`DELETE FROM access_minute_totals
		WHERE minute < date_trunc('minute', now()) - interval '%d days'`, minuteRetentionDays))
	return e
}

// lockTrafficMinutes returns nil without error when another replica holds the
// advisory lock, so only one replica aggregates at a time.
func lockTrafficMinutes(ctx context.Context, conn *pgxpool.Conn) (func(), error) {
	var locked bool
	if e := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", trafficMinuteLockKey).Scan(&locked); e != nil {
		return nil, e
	}
	if !locked {
		return nil, nil
	}
	return func() { unlockTrafficMinutes(ctx, conn) }, nil
}

func unlockTrafficMinutes(ctx context.Context, conn *pgxpool.Conn) {
	unlock, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, e := conn.Exec(unlock, "SELECT pg_advisory_unlock($1)", trafficMinuteLockKey); e != nil {
		slog.Warn("traffic minute advisory unlock failed")
	}
}

func aggregateMissingMinutes(ctx context.Context, conn *pgxpool.Conn) error {
	var through time.Time
	if e := conn.QueryRow(ctx, `SELECT date_trunc('minute', now() - make_interval(secs => $1)) - interval '1 minute'`,
		int(minuteAggregateGrace/time.Second)).Scan(&through); e != nil {
		return e
	}
	first, last, e := missingMinuteRange(ctx, conn, through)
	if e != nil || first.IsZero() {
		return e
	}
	lan := liveLANRowSQL("l.peer", "l.location_source", "l.source_network")
	_, e = conn.Exec(ctx, `INSERT INTO access_minute_totals
		(minute, site_id, internet_allowed, internet_blocked, lan_allowed, lan_blocked)
		SELECT date_trunc('minute', l.at), l.site_id,
		       count(*) FILTER (WHERE NOT l.blocked AND NOT (`+lan+`)),
		       count(*) FILTER (WHERE l.blocked AND NOT (`+lan+`)),
		       count(*) FILTER (WHERE NOT l.blocked AND (`+lan+`)),
		       count(*) FILTER (WHERE l.blocked AND (`+lan+`))
		FROM access_logs l
		WHERE l.at >= $1 AND l.at < $2
		GROUP BY 1, 2
		ON CONFLICT (minute, site_id) DO NOTHING`, first, last.Add(time.Minute))
	return e
}

// missingMinuteRange finds the first and last complete minute in the backfill
// window that has no row yet.
func missingMinuteRange(ctx context.Context, conn *pgxpool.Conn, through time.Time) (time.Time, time.Time, error) {
	start := through.Add(-time.Duration(minuteBackfillHours*60-1) * time.Minute)
	rows, e := conn.Query(ctx, `SELECT minute FROM access_minute_totals WHERE minute >= $1 AND minute <= $2`, start, through)
	if e != nil {
		return time.Time{}, time.Time{}, e
	}
	existing := map[int64]bool{}
	for rows.Next() {
		var minute time.Time
		if e = rows.Scan(&minute); e != nil {
			rows.Close()
			return time.Time{}, time.Time{}, e
		}
		existing[minute.Unix()] = true
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return time.Time{}, time.Time{}, e
	}
	var first, last time.Time
	for minute := start; !minute.After(through); minute = minute.Add(time.Minute) {
		if existing[minute.Unix()] {
			continue
		}
		if first.IsZero() {
			first = minute
		}
		last = minute
	}
	return first, last, nil
}
