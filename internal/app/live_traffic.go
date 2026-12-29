package app

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// liveTrafficQuery holds the view state one live-traffic request selects: the
// shared filters of the summary and the optional selected application.
type liveTrafficQuery struct {
	filter liveTrafficFilter
}

// liveTrafficParamNames are the query parameters the bounded event tail
// accepts. A mistyped parameter is refused rather than silently widening the
// tail, as on the summary.
var liveTrafficParamNames = map[string]bool{
	"site_id": true, "country": true, "source": true, "exclude_local": true, "client_ip": true,
	"kind": true, "rule_id": true, "result": true, "q": true,
}

// parseLiveTrafficQuery reads the request's filters: the Hide LAN traffic
// switch, the optional application selection and the same country, source,
// address, kind, rule, result and text filters the summary takes. Unknown
// parameters are refused by name, as on the access-log listing, so a mistyped
// filter cannot silently widen the view.
func parseLiveTrafficQuery(r *http.Request) (liveTrafficQuery, error) {
	values, e := strictQueryValues(r)
	if e != nil {
		return liveTrafficQuery{}, e
	}
	for name := range values {
		if !liveTrafficParamNames[name] {
			return liveTrafficQuery{}, invalid("unknown filter " + name)
		}
	}
	filter, e := parseLiveFilter(values)
	if e != nil {
		return liveTrafficQuery{}, e
	}
	return liveTrafficQuery{filter: filter}, nil
}

// regionReader returns the cached City database, if one is loaded.
func (a *App) regionReader() *maxminddb.Reader {
	if cached := a.regions.Load(); cached != nil {
		return cached.db
	}
	return nil
}

// liveTrafficEvents returns the annotated last-minute event feed and the
// shared private client hint, following the live traffic filters.
func (a *App) liveTrafficEvents(ctx context.Context, filter liveTrafficFilter) ([]byte, string, error) {
	where, args := filter.where("l", []any{})
	var raw []byte
	e := a.db.QueryRow(ctx, `SELECT coalesce(jsonb_agg(x ORDER BY x.id),'[]') FROM (SELECT l.id,l.at,l.site_id,CASE WHEN l.site_id=0 THEN '`+liveUnmatchedSiteName+`' ELSE s.name END site_name,l.method,l.status,l.blocked,l.signals,l.rule_results,l.peer,l.country,l.region_code,l.region_name,l.path_class,(`+liveKindReasonSQL("l")+`) AS kind_reason,(`+liveRuleSetSQL("l")+`) AS rule_set,(`+liveResultSQL("l")+`) AS result,l.response_source,coalesce(l.bot->>'decision','') AS bot_decision,l.observed_country,l.location_source,l.location_reference_ip FROM access_logs l LEFT JOIN sites s ON s.id=l.site_id WHERE l.at>=now()-interval '1 minute' AND `+where+` ORDER BY l.id DESC LIMIT 200) x`, args...).Scan(&raw)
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
	raw, e = liveEventClassify(raw)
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
	filter := query.filter.withScope(who.ApplicationScope)
	if filter.siteSet && ((filter.site == 0 && filter.hasScope) || (filter.site != 0 && !filter.scopeCoversSite(filter.site))) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	events, sharedPrivate, e := a.liveTrafficEvents(ctx, filter)
	if e != nil {
		return e
	}
	gateway, e := a.localGatewayLocation(ctx)
	if e != nil {
		return e
	}
	totalsFilter := filter
	totalsFilter.site = 0
	totalsFilter.siteSet = false
	totals, e := a.liveTotals.totals(ctx, totalsFilter.activeKeys(), func(ctx context.Context) ([]liveAppTotal, error) {
		return a.liveTrafficTotals(ctx, totalsFilter)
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
	site := filter.site
	body := map[string]any{"exclude_local": filter.excludeLo, "gateway_location": location, "events": json.RawMessage(events), "application_totals": totals, "application_status": statuses, "at": time.Now().UTC(), "site_id": site, "limit": 200, "window_seconds": 60, "refresh_seconds": 1}
	if sharedPrivate != "" {
		body["shared_private_client"] = sharedPrivate
	}
	respond(w, 200, body)
	return nil
}
