package app

import (
	"context"
	"sort"
	"strings"
)

type liveSourceCounts struct {
	Allowed int64 `json:"allowed"`
	Blocked int64 `json:"blocked"`
}

type liveAppTotal struct {
	SiteID   int64            `json:"site_id"`
	SiteName string           `json:"site_name,omitempty"`
	Allowed  int64            `json:"allowed"`
	Blocked  int64            `json:"blocked"`
	Internet liveSourceCounts `json:"internet"`
	LAN      liveSourceCounts `json:"lan"`
}

// liveUnmatchedSiteID and liveUnmatchedSiteName name the access rows of
// requests that matched no application (unknown hostname, SNI/Host mismatch,
// ACME challenge, configuration unavailable and other pre-application rows).
// The live traffic totals include them once as this separate entry, and the
// event tail labels the same rows with the same name.
const (
	liveUnmatchedSiteID   int64 = 0
	liveUnmatchedSiteName       = "No matching application"
)

// liveLANRowSQL is the fast LAN test used on stored rows: the source_network
// column written at log time, falling back to the classification expression
// for rows recorded before the column existed.
func liveLANRowSQL(peer, source, stored string) string {
	return "(" + stored + " = 'lan' OR (" + stored + " = '' AND (" +
		liveLocalSQLPredicate(peer, source) + ")))"
}

// liveLANExcludeSQL filters out LAN traffic for the view-only Hide LAN
// traffic switch, using the same classification as source_network.
func liveLANExcludeSQL(alias string) string {
	return " AND NOT (" + liveLANRowSQL(alias+".peer", alias+".location_source", alias+".source_network") + ")"
}

// liveLocalSQLPredicate repeats localPeerNetworks in SQL so a grouped
// aggregate can classify clients without loading every row.
func liveLocalSQLPredicate(peer, source string) string {
	host := "split_part(" + peer + ", '%', 1)"
	checks := make([]string, 0, len(localPeerNetworks))
	for _, network := range localPeerNetworks {
		checks = append(checks, host+"::inet <<= '"+network+"'::inet")
	}
	return source + " IN ('local_reference','local_unlocated') OR (pg_input_is_valid(" +
		host + ", 'inet') AND (" + strings.Join(checks, " OR ") + "))"
}

// liveTotalsQuery counts every recorded request of the last minute per
// application and source, so a flood on one application cannot push another
// application's numbers out of the 200-event feed.
func liveTotalsQuery(filter liveTrafficFilter) (string, []any) {
	where, args := filter.where("l", []any{})
	return `SELECT site_id, lan, blocked, count(*) FROM (SELECT l.site_id, l.blocked, ` +
		liveLANRowSQL("l.peer", "l.location_source", "l.source_network") +
		` AS lan FROM access_logs l WHERE l.at >= now() - interval '1 minute' AND ` + where +
		`) recent GROUP BY site_id, lan, blocked ORDER BY site_id, lan, blocked`, args
}

// liveTotalsForScope keeps the totals of the applications inside a caller's
// application scope. A nil scope names every application.
func liveTotalsForScope(totals []liveAppTotal, scope []int64) []liveAppTotal {
	if scope == nil {
		return totals
	}
	inScope := scopeSiteSet(scope)
	kept := make([]liveAppTotal, 0, len(totals))
	for _, total := range totals {
		if inScope[total.SiteID] {
			kept = append(kept, total)
		}
	}
	return kept
}

// liveTrafficTotals returns per-application last-minute totals for every
// application, ignoring any selected application and following the live
// traffic filters.
func (a *App) liveTrafficTotals(ctx context.Context, filter liveTrafficFilter) ([]liveAppTotal, error) {
	query, args := liveTotalsQuery(filter)
	rows, e := a.db.Query(ctx, query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	bySite := map[int64]*liveAppTotal{}
	for rows.Next() {
		var site, count int64
		var lan, blocked bool
		if e = rows.Scan(&site, &lan, &blocked, &count); e != nil {
			return nil, e
		}
		total := bySite[site]
		if total == nil {
			total = &liveAppTotal{SiteID: site}
			if site == liveUnmatchedSiteID {
				total.SiteName = liveUnmatchedSiteName
			}
			bySite[site] = total
		}
		source := &total.Internet
		if lan {
			source = &total.LAN
		}
		if blocked {
			total.Blocked += count
			source.Blocked += count
		} else {
			total.Allowed += count
			source.Allowed += count
		}
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	totals := make([]liveAppTotal, 0, len(bySite))
	for _, total := range bySite {
		totals = append(totals, *total)
	}
	sort.Slice(totals, func(i, j int) bool { return totals[i].SiteID < totals[j].SiteID })
	return totals, nil
}
