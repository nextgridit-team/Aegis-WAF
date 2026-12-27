package app

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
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
	if !a.waitInitialized(ctx) {
		return
	}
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
// later run. A minute without requests gets a zero row too, so a quiet range
// is complete once written. A fresh or long-idle table backfills up to
// minuteBackfillHours.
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

// minuteGap is one complete minute with no row yet for an application.
type minuteGap struct {
	site   int64
	minute time.Time
}

func aggregateMissingMinutes(ctx context.Context, conn *pgxpool.Conn) error {
	through, e := completeMinuteThrough(ctx, conn)
	if e != nil {
		return e
	}
	gaps, e := missingMinutes(ctx, conn, through)
	if e != nil || len(gaps) == 0 {
		return e
	}
	minutes := make([]time.Time, len(gaps))
	sites := make([]int64, len(gaps))
	for i, gap := range gaps {
		minutes[i] = gap.minute
		sites[i] = gap.site
	}
	lan := liveLANRowSQL("l.peer", "l.location_source", "l.source_network")
	_, e = conn.Exec(ctx, `INSERT INTO access_minute_totals
		(minute, site_id, internet_allowed, internet_blocked, lan_allowed, lan_blocked)
		SELECT gap.minute, gap.site_id,
		       coalesce(counted.internet_allowed, 0), coalesce(counted.internet_blocked, 0),
		       coalesce(counted.lan_allowed, 0), coalesce(counted.lan_blocked, 0)
		FROM unnest($3::timestamptz[], $4::bigint[]) AS gap(minute, site_id)
		LEFT JOIN (
			SELECT date_trunc('minute', l.at) AS minute, l.site_id,
			       count(*) FILTER (WHERE NOT l.blocked AND NOT (`+lan+`)) AS internet_allowed,
			       count(*) FILTER (WHERE l.blocked AND NOT (`+lan+`)) AS internet_blocked,
			       count(*) FILTER (WHERE NOT l.blocked AND (`+lan+`)) AS lan_allowed,
			       count(*) FILTER (WHERE l.blocked AND (`+lan+`)) AS lan_blocked
			FROM access_logs l
			WHERE l.at >= $1 AND l.at < $2
			GROUP BY 1, 2
		) counted ON counted.minute = gap.minute AND counted.site_id = gap.site_id
		ON CONFLICT (minute, site_id) DO NOTHING`, gaps[0].minute, gaps[len(gaps)-1].minute.Add(time.Minute), minutes, sites)
	return e
}

// completeMinuteThrough is the newest minute the aggregator may write: a
// minute is complete once the access log has had minuteAggregateGrace to
// settle.
func completeMinuteThrough(ctx context.Context, conn *pgxpool.Conn) (time.Time, error) {
	var through time.Time
	e := conn.QueryRow(ctx, `SELECT date_trunc('minute', now() - make_interval(secs => $1)) - interval '1 minute'`,
		int(minuteAggregateGrace/time.Second)).Scan(&through)
	return through, e
}

// missingMinutes lists the complete minutes in the backfill window that have
// no row yet for an application with history, oldest first. An application's
// minutes are counted from its first activity (its oldest stored minute or its
// oldest log row in the window). A quiet minute gets a zero row like any
// other, so it is never reported as missing again and a later run scans the
// log only for minutes that really are absent.
func missingMinutes(ctx context.Context, conn *pgxpool.Conn, through time.Time) ([]minuteGap, error) {
	start := through.Add(-time.Duration(minuteBackfillHours*60-1) * time.Minute)
	starts, e := minuteStartBySite(ctx, conn, start)
	if e != nil {
		return nil, e
	}
	existing, e := storedMinutes(ctx, conn, start, through)
	if e != nil {
		return nil, e
	}
	gaps := []minuteGap{}
	for site, first := range starts {
		for minute := first; !minute.After(through); minute = minute.Add(time.Minute) {
			if !existing[site][minute.Unix()] {
				gaps = append(gaps, minuteGap{site: site, minute: minute})
			}
		}
	}
	sort.Slice(gaps, func(i, j int) bool {
		if !gaps[i].minute.Equal(gaps[j].minute) {
			return gaps[i].minute.Before(gaps[j].minute)
		}
		return gaps[i].site < gaps[j].site
	})
	return gaps, nil
}

// minuteStartBySite returns the first minute of each application's history at
// or after start: its oldest stored minute or its oldest access log row in the
// window, whichever is earlier. Applications with no activity in the window
// are absent.
func minuteStartBySite(ctx context.Context, conn sqlQuerier, start time.Time) (map[int64]time.Time, error) {
	rows, e := conn.Query(ctx, `SELECT s.id, LEAST(
			(SELECT min(t.minute) FROM access_minute_totals t WHERE t.site_id = s.id AND t.minute >= $1),
			(SELECT date_trunc('minute', min(l.at)) FROM access_logs l WHERE l.site_id = s.id AND l.at >= $1)
		) FROM sites s`, start)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	starts := map[int64]time.Time{}
	for rows.Next() {
		var site int64
		var first *time.Time
		if e = rows.Scan(&site, &first); e != nil {
			return nil, e
		}
		if first != nil {
			starts[site] = *first
		}
	}
	return starts, rows.Err()
}

// storedMinutes lists the minutes that already have a row, by application.
func storedMinutes(ctx context.Context, conn *pgxpool.Conn, start, through time.Time) (map[int64]map[int64]bool, error) {
	rows, e := conn.Query(ctx, `SELECT site_id, minute FROM access_minute_totals WHERE minute >= $1 AND minute <= $2`, start, through)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	stored := map[int64]map[int64]bool{}
	for rows.Next() {
		var site int64
		var minute time.Time
		if e = rows.Scan(&site, &minute); e != nil {
			return nil, e
		}
		if stored[site] == nil {
			stored[site] = map[int64]bool{}
		}
		stored[site][minute.Unix()] = true
	}
	return stored, rows.Err()
}
