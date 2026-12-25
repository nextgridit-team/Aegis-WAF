package app

import (
	"context"
	"sort"
	"time"
)

// Traffic status names the dashboard rows show. The server decides a status
// per application by comparing last-minute blocked internet requests with
// what is usual for that application.
const (
	statusUnderAttack = "under_attack"
	statusAboveUsual  = "above_usual"
	statusBlockedLAN  = "blocked_from_lan"
	statusNormal      = "normal"
	statusDisabled    = "disabled"
)

// The limits live here only and are sent to the dashboard as the status.
const (
	underAttackMin      = 20
	underAttackMultiple = 6
	aboveUsualMin       = 10
	aboveUsualMultiple  = 2
	trendMinutes        = 30
	usualWindowMinutes  = 24*60 - trendMinutes
	usualKnownMinutes   = 60
)

type trafficStatus struct {
	SiteID       int64    `json:"site_id"`
	Status       string   `json:"status"`
	Usual        *float64 `json:"usual"`
	TrendBlocked []int64  `json:"trend_blocked"`
	TrendLAN     []int64  `json:"trend_lan_blocked"`
}

type statusInput struct {
	blockedInternet int64
	blockedLAN      int64
	usual           float64
	disabled        bool
	lanFlagged      bool
}

// trafficStatusFor applies the status table. A disabled application is
// always disabled; otherwise the worse status that applies wins.
func trafficStatusFor(in statusInput) string {
	if in.disabled {
		return statusDisabled
	}
	if in.blockedInternet >= underAttackMin && float64(in.blockedInternet) > in.usual*underAttackMultiple {
		return statusUnderAttack
	}
	if in.blockedInternet >= aboveUsualMin && float64(in.blockedInternet) > in.usual*aboveUsualMultiple {
		return statusAboveUsual
	}
	if in.blockedLAN >= 1 && in.lanFlagged {
		return statusBlockedLAN
	}
	return statusNormal
}

type usualBucket struct {
	blocked int64
	minutes int64
}

// usualMedian returns the median blocked count over the fixed usual window,
// counting minutes without a stored row as zero.
func usualMedian(buckets []usualBucket) float64 {
	windowMinutes := usualWindowMinutes
	values := append([]usualBucket(nil), buckets...)
	sort.Slice(values, func(i, j int) bool { return values[i].blocked < values[j].blocked })
	var positives int64
	for _, bucket := range values {
		positives += bucket.minutes
	}
	zeros := int64(windowMinutes) - positives
	at := func(position int64) int64 {
		if position <= zeros {
			return 0
		}
		position -= zeros
		for _, bucket := range values {
			if position <= bucket.minutes {
				return bucket.blocked
			}
			position -= bucket.minutes
		}
		return 0
	}
	low := int64(windowMinutes) / 2
	high := low
	if windowMinutes%2 == 0 {
		high = low + 1
	}
	return float64(at(low)+at(high)) / 2
}

// liveStatusHistory carries the per-application history the status rows are
// built from: each application's oldest stored minute, its 30-minute blocked
// trend and its usual-value buckets.
type liveStatusHistory struct {
	now    time.Time
	starts map[int64]time.Time
	trend  map[int64]minuteSeries
	usuals map[int64][]usualBucket
}

// liveStatusLoad reads the status rows' history in one pass.
func (a *App) liveStatusLoad(ctx context.Context) (liveStatusHistory, error) {
	now, starts, e := a.minuteHistoryStarts(ctx)
	if e != nil {
		return liveStatusHistory{}, e
	}
	trend, e := a.blockedTrend(ctx, now)
	if e != nil {
		return liveStatusHistory{}, e
	}
	usuals, e := a.usualValues(ctx, now)
	if e != nil {
		return liveStatusHistory{}, e
	}
	return liveStatusHistory{now: now, starts: starts, trend: trend, usuals: usuals}, nil
}

// liveTrafficStatuses builds the per-application status, the last 30 minutes
// of blocked requests and the usual value. The current last minute comes from
// the caller's live totals; the rest is read from access_minute_totals.
// Applications outside the caller's application scope (nil names every
// application) are not reported.
func (a *App) liveTrafficStatuses(ctx context.Context, totals []liveAppTotal, sharedPrivate string, scope []int64) ([]trafficStatus, error) {
	bySite := map[int64]liveAppTotal{}
	for _, total := range totals {
		bySite[total.SiteID] = total
	}
	sites, e := a.liveSites(ctx)
	if e != nil {
		return nil, e
	}
	inScope := scopeSiteSet(scope)
	history, e := a.liveStatusLoad(ctx)
	if e != nil {
		return nil, e
	}
	lanFlagged := sharedPrivate == ""
	statuses := make([]trafficStatus, 0, len(sites))
	for _, site := range sites {
		if inScope != nil && !inScope[site.id] {
			continue
		}
		total := bySite[site.id]
		series := history.trend[site.id]
		if series.blocked == nil {
			series = minuteSeries{blocked: make([]int64, trendMinutes), lan: make([]int64, trendMinutes)}
		}
		series.blocked[trendMinutes-1] = total.Internet.Blocked + total.LAN.Blocked
		series.lan[trendMinutes-1] = total.LAN.Blocked
		usual := usualMedian(history.usuals[site.id])
		status := trafficStatusFor(statusInput{
			blockedInternet: total.Internet.Blocked,
			blockedLAN:      total.LAN.Blocked,
			usual:           usual,
			disabled:        !site.enabled,
			lanFlagged:      lanFlagged,
		})
		entry := trafficStatus{SiteID: site.id, Status: status, TrendBlocked: series.blocked, TrendLAN: series.lan}
		first, hasHistory := history.starts[site.id]
		if hasHistory && history.now.Sub(first) >= usualKnownMinutes*time.Minute {
			value := usual
			entry.Usual = &value
		}
		statuses = append(statuses, entry)
	}
	return statuses, nil
}

// minuteHistoryStarts returns the database time and each application's oldest
// stored minute. "One hour of history" counts per application, so a new
// application reports that its usual value is not known yet even when other
// applications have a long history.
func (a *App) minuteHistoryStarts(ctx context.Context) (time.Time, map[int64]time.Time, error) {
	var now time.Time
	if e := a.db.QueryRow(ctx, `SELECT now()`).Scan(&now); e != nil {
		return time.Time{}, nil, e
	}
	rows, e := a.db.Query(ctx, `SELECT s.id, (SELECT min(t.minute) FROM access_minute_totals t WHERE t.site_id = s.id) FROM sites s`)
	if e != nil {
		return time.Time{}, nil, e
	}
	defer rows.Close()
	starts := map[int64]time.Time{}
	for rows.Next() {
		var site int64
		var first *time.Time
		if e = rows.Scan(&site, &first); e != nil {
			return time.Time{}, nil, e
		}
		if first != nil {
			starts[site] = *first
		}
	}
	return now, starts, rows.Err()
}

type siteFlag struct {
	id      int64
	enabled bool
}

func (a *App) liveSites(ctx context.Context) ([]siteFlag, error) {
	rows, e := a.db.Query(ctx, `SELECT id, enabled FROM sites ORDER BY id`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	sites := []siteFlag{}
	for rows.Next() {
		var site siteFlag
		if e = rows.Scan(&site.id, &site.enabled); e != nil {
			return nil, e
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

type minuteSeries struct {
	blocked []int64
	lan     []int64
}

func (a *App) blockedTrend(ctx context.Context, now time.Time) (map[int64]minuteSeries, error) {
	start := now.Truncate(time.Minute).Add(-(trendMinutes - 1) * time.Minute)
	rows, e := a.db.Query(ctx, `SELECT site_id, minute, internet_blocked + lan_blocked, lan_blocked
		FROM access_minute_totals
		WHERE minute >= $1 AND minute < $2`, start, now.Truncate(time.Minute))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	series := map[int64]minuteSeries{}
	for rows.Next() {
		var site, blocked, lan int64
		var minute time.Time
		if e = rows.Scan(&site, &minute, &blocked, &lan); e != nil {
			return nil, e
		}
		entry := series[site]
		if entry.blocked == nil {
			entry = minuteSeries{blocked: make([]int64, trendMinutes), lan: make([]int64, trendMinutes)}
		}
		index := int(minute.Sub(start) / time.Minute)
		if index >= 0 && index < trendMinutes-1 {
			entry.blocked[index] = blocked
			entry.lan[index] = lan
		}
		series[site] = entry
	}
	return series, rows.Err()
}

func (a *App) usualValues(ctx context.Context, now time.Time) (map[int64][]usualBucket, error) {
	rows, e := a.db.Query(ctx, `SELECT site_id, internet_blocked, count(*)
		FROM access_minute_totals
		WHERE minute >= date_trunc('minute', $1::timestamptz) - interval '24 hours'
		  AND minute < date_trunc('minute', $1::timestamptz) - interval '30 minutes'
		  AND internet_blocked > 0
		GROUP BY site_id, internet_blocked`, now)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	buckets := map[int64][]usualBucket{}
	for rows.Next() {
		var site int64
		var bucket usualBucket
		if e = rows.Scan(&site, &bucket.blocked, &bucket.minutes); e != nil {
			return nil, e
		}
		buckets[site] = append(buckets[site], bucket)
	}
	return buckets, rows.Err()
}
