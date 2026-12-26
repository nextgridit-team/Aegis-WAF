package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// liveTrafficQuery holds the view state one live-traffic request selects.
type liveTrafficQuery struct {
	excludeLocal bool
	localFilter  string
	site         int64
}

// parseLiveTrafficQuery reads the request's view switches: the Hide LAN
// traffic filter and the optional application selection. Unknown parameters
// are refused by name, as on the access-log listing, so a mistyped filter
// cannot silently widen the view.
func parseLiveTrafficQuery(r *http.Request) (liveTrafficQuery, error) {
	query := liveTrafficQuery{}
	values := r.URL.Query()
	for name := range values {
		switch name {
		case "exclude_local", "site_id":
		default:
			return query, invalid("unknown filter " + name)
		}
	}
	excludeLocal, e := localMapFilter(r, "exclude_local")
	if e != nil {
		return query, e
	}
	query.excludeLocal = excludeLocal
	if excludeLocal {
		query.localFilter = liveLANExcludeSQL("l")
	}
	if raw := values.Get("site_id"); raw != "" {
		site, e := strconv.ParseInt(raw, 10, 64)
		if e != nil || site < 1 {
			return query, invalid("invalid site_id")
		}
		query.site = site
	}
	return query, nil
}

// regionReader returns the cached City database, if one is loaded.
func (a *App) regionReader() *maxminddb.Reader {
	if cached := a.regions.Load(); cached != nil {
		return cached.db
	}
	return nil
}

// liveTrafficEvents returns the annotated last-minute event feed and the
// shared private client hint, following the view's local-traffic filter.
func (a *App) liveTrafficEvents(ctx context.Context, site int64, localFilter string) ([]byte, string, error) {
	var raw []byte
	e := a.db.QueryRow(ctx, `SELECT coalesce(jsonb_agg(x ORDER BY x.id),'[]') FROM (SELECT l.id,l.at,l.site_id,CASE WHEN l.site_id=0 THEN '`+liveUnmatchedSiteName+`' ELSE s.name END site_name,l.method,l.status,l.blocked,l.peer,l.country,l.region_code,l.region_name,l.response_source,l.observed_country,l.location_source,l.location_reference_ip FROM access_logs l LEFT JOIN sites s ON s.id=l.site_id WHERE l.at>=now()-interval '1 minute' AND ($1::bigint=0 OR l.site_id=$1) `+localFilter+` ORDER BY l.id DESC LIMIT 200) x`, site).Scan(&raw)
	if e != nil {
		return nil, "", e
	}
	names, e := loadAddressNames(ctx, a.db)
	if e != nil {
		return nil, "", e
	}
	raw, e = names.annotateList(raw)
	if e != nil {
		return nil, "", e
	}
	raw, e = liveEventPoints(raw, a.regionReader())
	if e != nil {
		return nil, "", e
	}
	var sharedPrivate string
	raw, sharedPrivate, e = liveClientNetworks(raw)
	if e != nil {
		return nil, "", e
	}
	return raw, sharedPrivate, nil
}

func (a *App) liveTraffic(w http.ResponseWriter, r *http.Request, who identity) error {
	query, e := parseLiveTrafficQuery(r)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	events, sharedPrivate, e := a.liveTrafficEvents(ctx, query.site, query.localFilter)
	if e != nil {
		return e
	}
	gateway, e := a.localGatewayLocation(ctx)
	if e != nil {
		return e
	}
	totals, e := a.liveTotals.totals(ctx, query.localFilter, func(ctx context.Context) ([]liveAppTotal, error) {
		return a.liveTrafficTotals(ctx, query.localFilter)
	})
	if e != nil {
		return e
	}
	// The per-application aggregates follow the caller's application scope,
	// like every other read: a scoped principal's report names no
	// application outside that scope, selected or not.
	totals = liveTotalsForScope(totals, who.ApplicationScope)
	statuses, e := a.liveTrafficStatuses(ctx, totals, sharedPrivate, who.ApplicationScope)
	if e != nil {
		return e
	}
	location := map[string]any{"public_ip": gateway["public_ip"], "country": gateway["country"], "region": gateway["region"]}
	if point := livePointFor(a.regionReader(), gateway["country"], gateway["public_ip"]); point != nil {
		location["map_point"] = point
	}
	body := map[string]any{"exclude_local": query.excludeLocal, "gateway_location": location, "events": json.RawMessage(events), "application_totals": totals, "application_status": statuses, "at": time.Now().UTC(), "site_id": query.site, "limit": 200, "window_seconds": 60, "refresh_seconds": 1}
	if sharedPrivate != "" {
		body["shared_private_client"] = sharedPrivate
	}
	respond(w, 200, body)
	return nil
}
