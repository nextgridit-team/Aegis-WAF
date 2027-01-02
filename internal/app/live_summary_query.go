package app

import (
	"context"
	"time"
)

// The live summary reads every figure from the durable access log in the
// selected window. Each query is a bounded range scan on access_logs.at with
// the same filter predicate; no query reads request bodies or retained
// evidence. Times come from the database clock so every reader of a shared
// answer sees the same window.

// liveSummaryAggregate is one count row of the summary totals query.
type liveSummaryAggregate struct {
	lan                                  bool
	requests, allowed, blocked, observed int64
}

// liveSummarySiteAggregate is one application's count row per source.
type liveSummarySiteAggregate struct {
	siteID                               int64
	lan                                  bool
	requests, allowed, blocked, observed int64
}

// liveSummaryCountryAggregate is one recorded country's count row per source.
type liveSummaryCountryAggregate struct {
	country, topPeer                     string
	lan                                  bool
	requests, allowed, blocked, observed int64
}

// liveSummaryBucket is one half-minute timeline step.
type liveSummaryBucket struct {
	step                       int
	allowed, blocked, observed int64
}

// liveSummaryReasonAggregate is one recorded block reason's counts.
type liveSummaryReasonAggregate struct {
	reason            string
	blocked, observed int64
}

// liveSummaryRuleAggregate is one fired rule id's counts.
type liveSummaryRuleAggregate struct {
	ruleID            int64
	blocked, observed int64
}

// liveSummaryPeerAggregate is one stopped address's counts.
type liveSummaryPeerAggregate struct {
	peer              string
	lan               bool
	blocked, observed int64
}

// liveSummaryPeerResult is the not-blocked count of one address in the window.
type liveSummaryPeerResult struct {
	peer              string
	allowed, observed int64
}

// liveSummaryBlockedPeerThrough is the not-blocked traffic from addresses that
// also had a blocked request in the window and filter: every not-blocked
// request split into allowed and observed, plus the rule-free subset that
// groups.allowed_from_blocked_peers reports.
type liveSummaryBlockedPeerThrough struct {
	ruleFree          int64
	allowed, observed int64
}

// liveSummaryTrendPoint is one application's request and blocked counts in
// one minute.
type liveSummaryTrendPoint struct {
	siteID                      int64
	minutesAgo                  int
	requests, blocked, lanBlock int64
}

// liveSummaryIncidentRow is the last-minute blocked breakdown of one
// (kind reason, source, identity reliability, application, country, address)
// combination.
type liveSummaryIncidentRow struct {
	reason        string
	lan           bool
	unreliable    bool
	siteID        int64
	country, peer string
	count         int64
}

// liveSummaryIncidentSpan is one incident kind's window span and last-minute
// count, split by identity reliability so an unreliable local country refusal
// keeps its own advice.
type liveSummaryIncidentSpan struct {
	reason           string
	lan              bool
	unreliable       bool
	perMinute, total int64
	first, last      time.Time
}

// liveSummaryGroupRow is one grouped block set with its busiest peers, paths
// and applications.
type liveSummaryGroupRow struct {
	ruleSet, reason  string
	blocked, clients int64
	first, last      time.Time
	peersRaw         []byte
	pathsRaw         []byte
	appsRaw          []byte
}

// liveSummaryData holds every raw aggregate of one summary computation.
type liveSummaryData struct {
	at, from, minuteFrom time.Time
	retentionHours       int
	aggregates           []liveSummaryAggregate
	sites                []liveSummarySiteAggregate
	countries            []liveSummaryCountryAggregate
	buckets              []liveSummaryBucket
	reasons              []liveSummaryReasonAggregate
	rules                []liveSummaryRuleAggregate
	peers                []liveSummaryPeerAggregate
	trends               []liveSummaryTrendPoint
	incidents            []liveSummaryIncidentRow
	spans                []liveSummaryIncidentSpan
	groupRows            []liveSummaryGroupRow
	blockedPeerThrough   liveSummaryBlockedPeerThrough
	sharedPrivate        string
	sharedPrivatePeers   []string
	privateRefusals      []liveSummaryPrivateRefusalRow
	names                addressNames
	siteNames            []liveSummarySiteName
	usuals               map[int64][]usualBucket
	historyNow           time.Time
	historyStarts        map[int64]time.Time
}

// liveSummaryWindow reads the database time and the configured traffic
// retention.
func (a *App) liveSummaryWindow(ctx context.Context) (time.Time, int, error) {
	var at time.Time
	var retention int
	e := a.db.QueryRow(ctx, `SELECT now(), coalesce((SELECT retention_hours FROM log_settings WHERE id), 24)`).Scan(&at, &retention)
	return at, retention, e
}

func (a *App) liveSummaryTotals(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]liveSummaryAggregate, error) {
	where, args := filter.where("l", []any{from, at})
	rows, e := a.db.Query(ctx, `SELECT (`+liveLANRowSQL("l.peer", "l.location_source", "l.source_network")+`) AS lan,
		count(*),
		count(*) FILTER (WHERE NOT l.blocked AND NOT `+liveObservedSQL("l")+`),
		count(*) FILTER (WHERE l.blocked),
		count(*) FILTER (WHERE `+liveObservedSQL("l")+`)
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+` GROUP BY 1`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryAggregate{}
	for rows.Next() {
		var row liveSummaryAggregate
		if e = rows.Scan(&row.lan, &row.requests, &row.allowed, &row.blocked, &row.observed); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (a *App) liveSummarySites(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]liveSummarySiteAggregate, error) {
	where, args := filter.where("l", []any{from, at})
	rows, e := a.db.Query(ctx, `SELECT l.site_id, (`+liveLANRowSQL("l.peer", "l.location_source", "l.source_network")+`) AS lan,
		count(*),
		count(*) FILTER (WHERE NOT l.blocked AND NOT `+liveObservedSQL("l")+`),
		count(*) FILTER (WHERE l.blocked),
		count(*) FILTER (WHERE `+liveObservedSQL("l")+`)
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+` GROUP BY 1, 2`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummarySiteAggregate{}
	for rows.Next() {
		var row liveSummarySiteAggregate
		if e = rows.Scan(&row.siteID, &row.lan, &row.requests, &row.allowed, &row.blocked, &row.observed); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (a *App) liveSummaryCountries(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]liveSummaryCountryAggregate, error) {
	where, args := filter.where("l", []any{from, at})
	rows, e := a.db.Query(ctx, `SELECT l.country, (`+liveLANRowSQL("l.peer", "l.location_source", "l.source_network")+`) AS lan,
		mode() WITHIN GROUP (ORDER BY l.peer) AS top_peer,
		count(*),
		count(*) FILTER (WHERE NOT l.blocked AND NOT `+liveObservedSQL("l")+`),
		count(*) FILTER (WHERE l.blocked),
		count(*) FILTER (WHERE `+liveObservedSQL("l")+`)
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+` GROUP BY 1, 2`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryCountryAggregate{}
	for rows.Next() {
		var row liveSummaryCountryAggregate
		if e = rows.Scan(&row.country, &row.lan, &row.topPeer, &row.requests, &row.allowed, &row.blocked, &row.observed); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (a *App) liveSummaryTimeline(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]liveSummaryBucket, error) {
	where, args := filter.where("l", []any{from, at})
	rows, e := a.db.Query(ctx, `SELECT floor(extract(epoch FROM (l.at - $1::timestamptz)) / 30)::int AS step,
		count(*) FILTER (WHERE NOT l.blocked AND NOT `+liveObservedSQL("l")+`),
		count(*) FILTER (WHERE l.blocked),
		count(*) FILTER (WHERE `+liveObservedSQL("l")+`)
		FROM access_logs l WHERE l.at >= $1 AND l.at < $2 AND `+where+` GROUP BY 1`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryBucket{}
	for rows.Next() {
		var row liveSummaryBucket
		if e = rows.Scan(&row.step, &row.allowed, &row.blocked, &row.observed); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (a *App) liveSummaryReasons(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]liveSummaryReasonAggregate, error) {
	where, args := filter.where("l", []any{from, at})
	rows, e := a.db.Query(ctx, `SELECT (`+liveKindReasonSQL("l")+`) AS reason, l.blocked, count(*)
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+`
		AND (l.blocked OR `+liveObservedSQL("l")+`) GROUP BY 1, 2`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	byReason := map[string]*liveSummaryReasonAggregate{}
	for rows.Next() {
		var reason string
		var blocked bool
		var n int64
		if e = rows.Scan(&reason, &blocked, &n); e != nil {
			return nil, e
		}
		row := byReason[reason]
		if row == nil {
			row = &liveSummaryReasonAggregate{reason: reason}
			byReason[reason] = row
		}
		if blocked {
			row.blocked += n
		} else {
			row.observed += n
		}
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	out := make([]liveSummaryReasonAggregate, 0, len(byReason))
	for _, row := range byReason {
		out = append(out, *row)
	}
	return out, nil
}

func (a *App) liveSummaryRules(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]liveSummaryRuleAggregate, error) {
	where, args := filter.where("l", []any{from, at})
	sql := `SELECT rid, count(*) FILTER (WHERE blocked), count(*) FILTER (WHERE NOT blocked) FROM (
		SELECT l.blocked, x::bigint AS rid
		FROM access_logs l CROSS JOIN LATERAL (
			SELECT jsonb_array_elements_text(coalesce(l.managed_signatures->'rule_ids','[]'::jsonb)) AS x
			UNION ALL
			SELECT e->>'rule_id' FROM jsonb_array_elements(coalesce(l.rule_results,'[]'::jsonb)) AS e
			WHERE e->>'result' = 'matched' AND e->>'action' IN ('block','observe')
		) r
		WHERE l.at >= $1 AND l.at <= $2 AND ` + where + ` AND (l.blocked OR ` + liveObservedSQL("l") + `)
	) t GROUP BY rid ORDER BY 2 DESC, 3 DESC, rid`
	rows, e := a.db.Query(ctx, sql, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryRuleAggregate{}
	for rows.Next() {
		var row liveSummaryRuleAggregate
		if e = rows.Scan(&row.ruleID, &row.blocked, &row.observed); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (a *App) liveSummaryPeers(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]liveSummaryPeerAggregate, error) {
	where, args := filter.where("l", []any{from, at})
	rows, e := a.db.Query(ctx, `SELECT l.peer, (`+liveLANRowSQL("l.peer", "l.location_source", "l.source_network")+`) AS lan,
		count(*) FILTER (WHERE l.blocked), count(*) FILTER (WHERE `+liveObservedSQL("l")+`)
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+`
		AND (l.blocked OR `+liveObservedSQL("l")+`) GROUP BY 1, 2 ORDER BY 3 DESC, 1`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryPeerAggregate{}
	for rows.Next() {
		var row liveSummaryPeerAggregate
		if e = rows.Scan(&row.peer, &row.lan, &row.blocked, &row.observed); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// liveSummaryTrend reads the last 30 minutes of requests and blocked requests
// per application and minute, oldest minute first when assembled.
func (a *App) liveSummaryTrend(ctx context.Context, filter liveTrafficFilter, at time.Time) ([]liveSummaryTrendPoint, error) {
	where, args := filter.where("l", []any{at})
	rows, e := a.db.Query(ctx, `SELECT l.site_id, floor(extract(epoch FROM ($1::timestamptz - l.at)) / 60)::int AS minutes_ago,
		count(*) FILTER (WHERE l.blocked),
		count(*) FILTER (WHERE l.blocked AND `+liveLANRowSQL("l.peer", "l.location_source", "l.source_network")+`),
		count(*)
		FROM access_logs l WHERE l.at >= $1::timestamptz - interval '30 minutes' AND l.at <= $1 AND `+where+`
		GROUP BY 1, 2`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryTrendPoint{}
	for rows.Next() {
		var row liveSummaryTrendPoint
		if e = rows.Scan(&row.siteID, &row.minutesAgo, &row.blocked, &row.lanBlock, &row.requests); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (a *App) liveSummaryIncidentRows(ctx context.Context, filter liveTrafficFilter, minuteFrom, at time.Time) ([]liveSummaryIncidentRow, error) {
	where, args := filter.where("l", []any{minuteFrom, at})
	rows, e := a.db.Query(ctx, `SELECT (`+liveKindReasonSQL("l")+`) AS reason,
		(`+liveLANRowSQL("l.peer", "l.location_source", "l.source_network")+`) AS lan,
		coalesce(l.network_access->>'identity_unreliable','false') = 'true',
		l.site_id, l.country, l.peer, count(*)
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+` AND l.blocked
		GROUP BY 1, 2, 3, 4, 5, 6`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryIncidentRow{}
	for rows.Next() {
		var row liveSummaryIncidentRow
		if e = rows.Scan(&row.reason, &row.lan, &row.unreliable, &row.siteID, &row.country, &row.peer, &row.count); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (a *App) liveSummaryIncidentSpans(ctx context.Context, filter liveTrafficFilter, from, minuteFrom, at time.Time) ([]liveSummaryIncidentSpan, error) {
	where, args := filter.where("l", []any{from, at, minuteFrom})
	rows, e := a.db.Query(ctx, `SELECT (`+liveKindReasonSQL("l")+`) AS reason,
		(`+liveLANRowSQL("l.peer", "l.location_source", "l.source_network")+`) AS lan,
		coalesce(l.network_access->>'identity_unreliable','false') = 'true',
		count(*) FILTER (WHERE l.at >= $3), count(*), min(l.at), max(l.at)
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+` AND l.blocked
		GROUP BY 1, 2, 3`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryIncidentSpan{}
	for rows.Next() {
		var row liveSummaryIncidentSpan
		if e = rows.Scan(&row.reason, &row.lan, &row.unreliable, &row.perMinute, &row.total, &row.first, &row.last); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// liveSummaryGotThrough counts the not-blocked requests in the window from
// the given addresses, split into allowed and observed.
func (a *App) liveSummaryGotThrough(ctx context.Context, filter liveTrafficFilter, from, at time.Time, peers []string) (map[string]*liveSummaryPeerResult, error) {
	where, args := filter.where("l", []any{from, at})
	if len(peers) == 0 {
		return map[string]*liveSummaryPeerResult{}, nil
	}
	args = append(args, peers)
	rows, e := a.db.Query(ctx, `SELECT l.peer, (`+liveResultSQL("l")+`) AS result, count(*)
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+`
		AND l.peer = ANY($`+itoa(int64(len(args)))+`) AND NOT l.blocked GROUP BY 1, 2`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]*liveSummaryPeerResult{}
	for rows.Next() {
		var peer, result string
		var n int64
		if e = rows.Scan(&peer, &result, &n); e != nil {
			return nil, e
		}
		row := out[peer]
		if row == nil {
			row = &liveSummaryPeerResult{peer: peer}
			out[peer] = row
		}
		if result == "observed" {
			row.observed += n
		} else {
			row.allowed += n
		}
	}
	return out, rows.Err()
}

// liveSummaryGroups reads the top block groups by matched rule set and kind
// reason, each with its three busiest addresses, paths and applications.
func (a *App) liveSummaryGroups(ctx context.Context, filter liveTrafficFilter, from, at time.Time, limit int) ([]liveSummaryGroupRow, error) {
	where, args := filter.where("l", []any{from, at})
	args = append(args, limit)
	window := `l.at >= $1 AND l.at <= $2 AND ` + where + ` AND l.blocked`
	ruleSet := liveRuleSetSQL("l")
	reason := liveKindReasonSQL("l")
	sql := `WITH blocked AS (
		SELECT ` + ruleSet + ` AS rule_set, ` + reason + ` AS reason, l.peer, l.path_class, l.site_id, l.at
		FROM access_logs l WHERE ` + window + `
	), top AS (
		SELECT rule_set, reason, count(*) AS blocked, count(DISTINCT peer) AS clients,
			min(at) AS first_at, max(at) AS last_at
		FROM blocked GROUP BY 1, 2 ORDER BY blocked DESC, rule_set, reason LIMIT $` + itoa(int64(len(args))) + `
	)
	SELECT t.rule_set, t.reason, t.blocked, t.clients, t.first_at, t.last_at,
		(SELECT coalesce(jsonb_agg(jsonb_build_object('address', p.peer, 'count', p.n) ORDER BY p.n DESC, p.peer), '[]'::jsonb)
			FROM (SELECT b.peer, count(*) AS n FROM blocked b WHERE b.rule_set = t.rule_set AND b.reason = t.reason
				GROUP BY b.peer ORDER BY n DESC, b.peer LIMIT 3) p),
		(SELECT coalesce(jsonb_agg(jsonb_build_object('path_class', q.path_class, 'count', q.n) ORDER BY q.n DESC, q.path_class), '[]'::jsonb)
			FROM (SELECT b.path_class, count(*) AS n FROM blocked b WHERE b.rule_set = t.rule_set AND b.reason = t.reason
				GROUP BY b.path_class ORDER BY n DESC, b.path_class LIMIT 3) q),
		(SELECT coalesce(jsonb_agg(jsonb_build_object('site_id', a.site_id, 'count', a.n) ORDER BY a.n DESC, a.site_id), '[]'::jsonb)
			FROM (SELECT b.site_id, count(*) AS n FROM blocked b WHERE b.rule_set = t.rule_set AND b.reason = t.reason
				GROUP BY b.site_id ORDER BY n DESC, b.site_id LIMIT 3) a)
		FROM top t`
	rows, e := a.db.Query(ctx, sql, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummaryGroupRow{}
	for rows.Next() {
		var row liveSummaryGroupRow
		if e = rows.Scan(&row.ruleSet, &row.reason, &row.blocked, &row.clients, &row.first, &row.last, &row.peersRaw, &row.pathsRaw, &row.appsRaw); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// liveSummaryBlockedPeers lists the distinct addresses with a blocked request
// in the window and filter.
func (a *App) liveSummaryBlockedPeers(ctx context.Context, filter liveTrafficFilter, from, at time.Time) ([]string, error) {
	where, args := filter.where("l", []any{from, at})
	rows, e := a.db.Query(ctx, `SELECT DISTINCT l.peer FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+` AND l.blocked`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	peers := []string{}
	for rows.Next() {
		var peer string
		if e = rows.Scan(&peer); e != nil {
			return nil, e
		}
		peers = append(peers, peer)
	}
	return peers, rows.Err()
}

// liveSummaryBlockedPeerCounts counts the not-blocked requests in the window
// from addresses that also had a blocked request, regardless of whether a
// rule matched them, split into allowed and observed. The rule-free subset
// matches groups.allowed_from_blocked_peers so callers keep one definition.
func (a *App) liveSummaryBlockedPeerCounts(ctx context.Context, filter liveTrafficFilter, from, at time.Time) (liveSummaryBlockedPeerThrough, error) {
	var out liveSummaryBlockedPeerThrough
	peers, e := a.liveSummaryBlockedPeers(ctx, filter, from, at)
	if e != nil || len(peers) == 0 {
		return out, e
	}
	where, args := filter.where("l", []any{from, at})
	args = append(args, peers)
	rows, e := a.db.Query(ctx, `SELECT (`+liveResultSQL("l")+`) AS result, count(*),
		count(*) FILTER (WHERE (`+liveRuleSetSQL("l")+`) = '')
		FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+`
		AND NOT l.blocked AND l.peer = ANY($`+itoa(int64(len(args)))+`) GROUP BY 1`, args...)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var result string
		var n, ruleFree int64
		if e = rows.Scan(&result, &n, &ruleFree); e != nil {
			return out, e
		}
		if result == "observed" {
			out.observed += n
		} else {
			out.allowed += n
		}
		out.ruleFree += ruleFree
	}
	return out, rows.Err()
}

// liveSummaryRecentPeers returns the newest filtered peers of the last minute
// for the shared-private-client hint, mirroring the bounded event tail.
func (a *App) liveSummaryRecentPeers(ctx context.Context, filter liveTrafficFilter, minuteFrom, at time.Time) ([]string, error) {
	where, args := filter.where("l", []any{minuteFrom, at})
	rows, e := a.db.Query(ctx, `SELECT l.peer FROM access_logs l WHERE l.at >= $1 AND l.at <= $2 AND `+where+`
		ORDER BY l.id DESC LIMIT 200`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	peers := []string{}
	for rows.Next() {
		var peer string
		if e = rows.Scan(&peer); e != nil {
			return nil, e
		}
		peers = append(peers, peer)
	}
	return peers, rows.Err()
}

// liveSummarySiteName is one configured application's id, name and state.
type liveSummarySiteName struct {
	id      int64
	name    string
	enabled bool
}

// liveSummarySiteNames lists every configured application, in id order.
func (a *App) liveSummarySiteNames(ctx context.Context) ([]liveSummarySiteName, error) {
	rows, e := a.db.Query(ctx, `SELECT id, name, enabled FROM sites ORDER BY id`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []liveSummarySiteName{}
	for rows.Next() {
		var site liveSummarySiteName
		if e = rows.Scan(&site.id, &site.name, &site.enabled); e != nil {
			return nil, e
		}
		out = append(out, site)
	}
	return out, rows.Err()
}

// liveSummaryLoad reads the usual-value history the status comparison needs.
func (a *App) liveSummaryLoad(ctx context.Context, at time.Time) (map[int64][]usualBucket, map[int64]time.Time, time.Time, error) {
	usuals, e := a.usualValues(ctx, at)
	if e != nil {
		return nil, nil, time.Time{}, e
	}
	historyNow, starts, e := a.minuteHistoryStarts(ctx)
	if e != nil {
		return nil, nil, time.Time{}, e
	}
	return usuals, starts, historyNow, nil
}
