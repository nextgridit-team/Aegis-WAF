package app

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// Part builders of the live summary. Each builds one part of the response
// from the raw aggregates loaded by live_summary_query.go; none of them reads
// request input directly.

// liveSummarySiteNameOf names one application id for a data field.
func liveSummarySiteNameOf(data *liveSummaryData, id int64) string {
	if id == liveUnmatchedSiteID {
		return liveUnmatchedSiteName
	}
	for _, site := range data.siteNames {
		if site.id == id {
			return liveClipText(site.name, 80)
		}
	}
	return "Deleted application"
}

// liveSummaryAddressNames annotates one address with up to two address-object
// names.
func liveSummaryAddressNames(names addressNames, peer string) []string {
	matched := names.match(peer)
	out := make([]string, 0, liveSummaryNames)
	for _, name := range matched {
		if len(out) >= liveSummaryNames {
			break
		}
		out = append(out, liveClipText(name, liveDetailNameLimit))
	}
	return out
}

// liveSummaryCountriesList builds the sorted country source list and the LAN
// and unknown totals from the country aggregate rows.
func (a *App) liveSummaryCountriesList(data *liveSummaryData) ([]liveSummaryCountry, liveSummaryCounts, liveSummaryCounts) {
	byCountry := map[string]*liveSummaryCountry{}
	topPeer := map[string]string{}
	var lan, unknown liveSummaryCounts
	for _, row := range data.countries {
		if row.lan {
			addLiveCounts(&lan, row.requests, row.allowed, row.blocked, row.observed)
			continue
		}
		if row.country == "" {
			addLiveCounts(&unknown, row.requests, row.allowed, row.blocked, row.observed)
			continue
		}
		entry := byCountry[row.country]
		if entry == nil {
			entry = &liveSummaryCountry{Country: row.country, Name: liveCountryName(row.country)}
			byCountry[row.country] = entry
		}
		entry.Allowed += row.allowed
		entry.Blocked += row.blocked
		entry.Observed += row.observed
		if topPeer[row.country] == "" {
			topPeer[row.country] = row.topPeer
		}
	}
	countries := make([]liveSummaryCountry, 0, len(byCountry))
	for _, entry := range byCountry {
		if point := livePointFor(a.regionReader(), entry.Country, topPeer[entry.Country]); point != nil {
			entry.MapPoint = point
		}
		countries = append(countries, *entry)
	}
	sort.SliceStable(countries, func(i, j int) bool { return liveSummaryCountryLess(countries[i], countries[j]) })
	return countries, lan, unknown
}

// liveSummaryCountryLess orders countries by requests, blocked and code.
func liveSummaryCountryLess(left, right liveSummaryCountry) bool {
	li := left.Allowed + left.Blocked + left.Observed
	ri := right.Allowed + right.Blocked + right.Observed
	if li != ri {
		return li > ri
	}
	if left.Blocked != right.Blocked {
		return left.Blocked > right.Blocked
	}
	return left.Country < right.Country
}

// addLiveCounts adds one row's counts into a breakdown.
func addLiveCounts(target *liveSummaryCounts, requests, allowed, blocked, observed int64) {
	target.Requests += requests
	target.Allowed += allowed
	target.Blocked += blocked
	target.Observed += observed
}

// liveSummarySourcesPart builds the sources part and its gateway location.
func (a *App) liveSummarySourcesPart(data *liveSummaryData, gateway map[string]string) liveSummarySources {
	countries, lan, unknown := a.liveSummaryCountriesList(data)
	part := liveSummarySources{LAN: lan, Unknown: unknown, Countries: countries}
	part.Gateway = liveSummaryGateway{PublicIP: gateway["public_ip"], Country: gateway["country"], Region: gateway["region"]}
	if point := livePointFor(a.regionReader(), gateway["country"], gateway["public_ip"]); point != nil {
		part.Gateway.MapPoint = point
	}
	return part
}

// liveSummaryTimelinePart fills the half-minute steps of the selected window.
func liveSummaryTimelinePart(data *liveSummaryData, minutes int) liveSummaryTimeline {
	steps := minutes * 2
	if steps < 1 {
		steps = 1
	}
	part := liveSummaryTimeline{StepSeconds: liveSummaryTimelineStep, From: data.from, To: data.at,
		Allowed: make([]int64, steps), Blocked: make([]int64, steps), Observed: make([]int64, steps)}
	for _, bucket := range data.buckets {
		index := min(max(bucket.step, 0), steps-1)
		part.Allowed[index] += bucket.allowed
		part.Blocked[index] += bucket.blocked
		part.Observed[index] += bucket.observed
	}
	return part
}

// liveSummaryTopPart builds the ranked kind, address, rule and country lists.
func liveSummaryTopPart(data *liveSummaryData) liveSummaryTop {
	kindList := liveSummaryKindList(data.reasons)
	addresses := []liveSummaryAddressCount{}
	for _, row := range data.peers {
		if row.blocked == 0 {
			continue
		}
		addresses = append(addresses, liveSummaryAddressCount{
			Address: liveClipText(row.peer, liveDetailAddressLimit), Names: liveSummaryAddressNames(data.names, row.peer),
			LAN: row.lan, Blocked: row.blocked, Observed: row.observed,
		})
	}
	sort.SliceStable(addresses, func(i, j int) bool {
		if addresses[i].Blocked != addresses[j].Blocked {
			return addresses[i].Blocked > addresses[j].Blocked
		}
		return addresses[i].Address < addresses[j].Address
	})
	rules := make([]liveSummaryRuleCount, 0, len(data.rules))
	for _, row := range data.rules {
		rules = append(rules, liveSummaryRuleCount{RuleID: row.ruleID, Blocked: row.blocked, Observed: row.observed})
	}
	return liveSummaryTop{Kinds: kindList, StoppedAddresses: addresses, Rules: rules}
}

// liveSummaryKindList merges recorded reasons into their block kind codes.
func liveSummaryKindList(rows []liveSummaryReasonAggregate) []liveSummaryKindCount {
	kinds := map[string]*liveSummaryKindCount{}
	for _, row := range rows {
		code := liveBlockKindForReason(row.reason)
		entry := kinds[code]
		if entry == nil {
			entry = &liveSummaryKindCount{Kind: code, Name: liveBlockKindName(code)}
			kinds[code] = entry
		}
		entry.Blocked += row.blocked
		entry.Observed += row.observed
	}
	out := make([]liveSummaryKindCount, 0, len(kinds))
	for _, entry := range kinds {
		out = append(out, *entry)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ti, tj := out[i].Blocked+out[i].Observed, out[j].Blocked+out[j].Observed
		if ti != tj {
			return ti > tj
		}
		if out[i].Blocked != out[j].Blocked {
			return out[i].Blocked > out[j].Blocked
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

// liveSummaryApplicationsPart builds the per-application status, counts and
// 30-minute trend plus the idle application list.
func liveSummaryApplicationsPart(data *liveSummaryData, filter liveTrafficFilter) liveSummaryApps {
	bySite := liveSummaryAppCounts(data)
	liveSummaryAppTrends(bySite, data.trends)
	items := liveSummaryAppFinish(data, bySite)
	idle := liveSummaryAppIdle(data, filter, bySite)
	return liveSummaryApps{Items: items, Idle: idle}
}

// liveSummaryAppCounts sums the per-application rows into one entry each.
func liveSummaryAppCounts(data *liveSummaryData) map[int64]*liveSummaryApplication {
	bySite := map[int64]*liveSummaryApplication{}
	for _, row := range data.sites {
		app := bySite[row.siteID]
		if app == nil {
			app = &liveSummaryApplication{SiteID: row.siteID, Name: liveSummarySiteNameOf(data, row.siteID),
				TrendBlocked: make([]int64, liveSummaryTrendMinutes), TrendLAN: make([]int64, liveSummaryTrendMinutes),
				TrendRequests: make([]int64, liveSummaryTrendMinutes)}
			bySite[row.siteID] = app
		}
		if row.lan {
			addLiveCounts(&app.LAN, row.requests, row.allowed, row.blocked, row.observed)
		} else {
			addLiveCounts(&app.Internet, row.requests, row.allowed, row.blocked, row.observed)
		}
		app.Requests = app.Internet.Requests + app.LAN.Requests
		app.Allowed = app.Internet.Allowed + app.LAN.Allowed
		app.Blocked = app.Internet.Blocked + app.LAN.Blocked
		app.Observed = app.Internet.Observed + app.LAN.Observed
	}
	return bySite
}

// liveSummaryAppTrends fills each application's 30-minute request and
// blocked trends.
func liveSummaryAppTrends(bySite map[int64]*liveSummaryApplication, trends []liveSummaryTrendPoint) {
	for _, point := range trends {
		app := bySite[point.siteID]
		if app == nil {
			continue
		}
		index := liveSummaryTrendMinutes - 1 - point.minutesAgo
		if point.minutesAgo < 0 {
			index = liveSummaryTrendMinutes - 1
		}
		if index >= 0 && index < liveSummaryTrendMinutes {
			app.TrendBlocked[index] = point.blocked
			app.TrendLAN[index] = point.lanBlock
			app.TrendRequests[index] = point.requests
		}
	}
}

// liveSummaryAppFinish computes each application's status and usual value and
// orders the applications by the attention their status needs.
func liveSummaryAppFinish(data *liveSummaryData, bySite map[int64]*liveSummaryApplication) []liveSummaryApplication {
	sites := map[int64]liveSummarySiteName{}
	for _, site := range data.siteNames {
		sites[site.id] = site
	}
	items := make([]liveSummaryApplication, 0, len(bySite))
	for _, app := range bySite {
		usual := usualMedian(data.usuals[app.SiteID])
		disabled := true
		if site, ok := sites[app.SiteID]; ok {
			disabled = !site.enabled
		}
		if app.SiteID == liveUnmatchedSiteID {
			disabled = false
		}
		app.Status = trafficStatusFor(statusInput{
			blockedInternet: app.Internet.Blocked, blockedLAN: app.LAN.Blocked, usual: usual,
			disabled: disabled, lanFlagged: data.sharedPrivate == "",
		})
		if first, ok := data.historyStarts[app.SiteID]; ok && data.historyNow.Sub(first) >= usualKnownMinutes*time.Minute {
			value := usual
			app.Usual = &value
		}
		items = append(items, *app)
	}
	sort.SliceStable(items, func(i, j int) bool { return liveSummaryAppLess(items[i], items[j]) })
	return items
}

// liveSummaryAppLess orders applications by status attention, blocks, the
// unmatched entry last and then name.
func liveSummaryAppLess(left, right liveSummaryApplication) bool {
	ri, rj := liveAppStatusRank(left.Status), liveAppStatusRank(right.Status)
	if ri != rj {
		return ri < rj
	}
	if left.Blocked != right.Blocked {
		return left.Blocked > right.Blocked
	}
	if (left.SiteID == liveUnmatchedSiteID) != (right.SiteID == liveUnmatchedSiteID) {
		return right.SiteID == liveUnmatchedSiteID
	}
	if left.Name != right.Name {
		return left.Name < right.Name
	}
	return left.SiteID < right.SiteID
}

// liveSummaryAppIdle lists the applications in the caller's scope with no
// matching requests in the window.
func liveSummaryAppIdle(data *liveSummaryData, filter liveTrafficFilter, bySite map[int64]*liveSummaryApplication) []liveSummaryNameID {
	idle := []liveSummaryNameID{}
	for _, site := range data.siteNames {
		if !filter.scopeCoversSite(site.id) {
			continue
		}
		if _, busy := bySite[site.id]; busy {
			continue
		}
		idle = append(idle, liveSummaryNameID{SiteID: site.id, Name: liveClipText(site.name, 80)})
	}
	sort.SliceStable(idle, func(i, j int) bool {
		if idle[i].Name != idle[j].Name {
			return idle[i].Name < idle[j].Name
		}
		return idle[i].SiteID < idle[j].SiteID
	})
	return idle
}

// liveAppStatusRank orders applications by the attention their status needs.
func liveAppStatusRank(status string) int {
	switch status {
	case statusUnderAttack:
		return 0
	case statusAboveUsual:
		return 1
	case statusBlockedLAN:
		return 2
	case statusNormal:
		return 3
	default:
		return 4
	}
}

// liveSummaryGroupsPart builds the grouped block list with the false-positive
// split, decoding the top lists read with each group.
func liveSummaryGroupsPart(data *liveSummaryData) liveSummaryGroups {
	items := make([]liveSummaryGroup, 0, len(data.groupRows))
	for _, row := range data.groupRows {
		items = append(items, liveSummaryGroupOf(data, row))
	}
	return liveSummaryGroups{Items: items, AllowedFromBlockedPeers: data.blockedPeerThrough.ruleFree}
}

// liveSummaryGroupOf decodes one grouped block row.
func liveSummaryGroupOf(data *liveSummaryData, row liveSummaryGroupRow) liveSummaryGroup {
	group := liveSummaryGroup{
		RuleIDs: liveRuleIDsOfText(row.ruleSet), RuleSet: row.ruleSet,
		Kind: liveBlockKindForReason(row.reason), KindName: liveBlockKindName(liveBlockKindForReason(row.reason)),
		Blocked: row.blocked, Clients: row.clients, FirstSeen: row.first, LastSeen: row.last,
	}
	group.TopClients = liveSummaryGroupClients(data, row.peersRaw)
	group.TopPaths = liveSummaryGroupPaths(row.pathsRaw)
	group.Applications = liveSummaryGroupApps(data, row.appsRaw)
	group.Shape, group.FalsePositive = liveSummaryShape(row.clients, row.blocked, group.TopClients)
	if group.FalsePositive {
		group.Advice = liveFalsePositiveAdvice()
	} else {
		group.Advice = liveAdviceForKind(group.Kind)
	}
	return group
}

// liveSummaryGroupClients decodes one group's busiest clients.
func liveSummaryGroupClients(data *liveSummaryData, raw []byte) []liveSummaryAddressCount {
	var peers []struct {
		Address string `json:"address"`
		Count   int64  `json:"count"`
	}
	out := []liveSummaryAddressCount{}
	if json.Unmarshal(raw, &peers) != nil {
		return out
	}
	for _, peer := range peers {
		out = append(out, liveSummaryAddressCount{
			Address: liveClipText(peer.Address, liveDetailAddressLimit), Names: liveSummaryAddressNames(data.names, peer.Address),
			LAN: liveLocalAddress(peer.Address), Blocked: peer.Count,
		})
	}
	return out
}

// liveSummaryGroupPaths decodes one group's busiest path classes.
func liveSummaryGroupPaths(raw []byte) []liveSummaryGroupPath {
	var paths []struct {
		PathClass string `json:"path_class"`
		Count     int64  `json:"count"`
	}
	out := []liveSummaryGroupPath{}
	if json.Unmarshal(raw, &paths) != nil {
		return out
	}
	for _, path := range paths {
		out = append(out, liveSummaryGroupPath{PathClass: liveClipText(path.PathClass, liveDetailPathLimit), Blocked: path.Count})
	}
	return out
}

// liveSummaryGroupApps decodes one group's busiest applications.
func liveSummaryGroupApps(data *liveSummaryData, raw []byte) []liveSummaryGroupApp {
	var apps []struct {
		SiteID int64 `json:"site_id"`
		Count  int64 `json:"count"`
	}
	out := []liveSummaryGroupApp{}
	if json.Unmarshal(raw, &apps) != nil {
		return out
	}
	for _, app := range apps {
		out = append(out, liveSummaryGroupApp{SiteID: app.SiteID, Name: liveSummarySiteNameOf(data, app.SiteID), Blocked: app.Count})
	}
	return out
}

// liveSummaryShape splits one block group into the false-positive indicator:
// one shape blocked across several clients with no client holding half the
// blocks is a tuning candidate; blocks concentrated on one client are an
// attack.
func liveSummaryShape(clients, blocked int64, top []liveSummaryAddressCount) (string, bool) {
	if clients <= 1 {
		return "single_client", false
	}
	topCount := int64(0)
	if len(top) > 0 {
		topCount = top[0].Blocked
	}
	if blocked >= 4 && topCount*2 <= blocked {
		return "many_clients", true
	}
	return "multiple_clients", false
}

// liveSummaryIncidentAgg accumulates one incident kind from the raw rows.
type liveSummaryIncidentAgg struct {
	lan              bool
	unreliable       bool
	kind             string
	peers            map[string]int64
	apps             map[int64]int64
	sources          map[string]int64
	perMinute, total int64
	first, last      time.Time
	level            string
}

// liveSummaryIncidentAggregates groups the last-minute blocked rows and the
// window spans by incident kind and source. A local country incident splits
// by identity reliability so an unreliable refusal, where allow entries cannot
// apply, never offers the allow-network action beside a reliable one.
func liveSummaryIncidentAggregates(data *liveSummaryData) map[string]*liveSummaryIncidentAgg {
	byKey := map[string]*liveSummaryIncidentAgg{}
	ensure := func(lan bool, reason string, unreliable bool) *liveSummaryIncidentAgg {
		kind := liveBlockKindForReason(reason)
		split := lan && kind == liveBlockKindCountry
		key := "net|" + kind
		if lan {
			key = "lan|" + kind
		}
		if split && unreliable {
			key += "|unreliable"
		}
		entry := byKey[key]
		if entry == nil {
			entry = &liveSummaryIncidentAgg{lan: lan, unreliable: split && unreliable, kind: kind, peers: map[string]int64{}, apps: map[int64]int64{}, sources: map[string]int64{}}
			byKey[key] = entry
		}
		return entry
	}
	for _, row := range data.incidents {
		entry := ensure(row.lan, row.reason, row.unreliable)
		entry.peers[row.peer] += row.count
		entry.apps[row.siteID] += row.count
		entry.sources[row.country] += row.count
	}
	for _, span := range data.spans {
		entry := ensure(span.lan, span.reason, span.unreliable)
		entry.perMinute += span.perMinute
		entry.total += span.total
		if entry.first.IsZero() || span.first.Before(entry.first) {
			entry.first = span.first
		}
		if span.last.After(entry.last) {
			entry.last = span.last
		}
	}
	return byKey
}

// liveSummaryIncidentUsual sums the usual value of the applications an
// incident touched.
func liveSummaryIncidentUsual(data *liveSummaryData, apps map[int64]int64) float64 {
	usual := 0.0
	for appID := range apps {
		usual += usualMedian(data.usuals[appID])
	}
	return usual
}

// liveSummaryQualifiedIncidents keeps the incidents at their status limits
// and orders attack levels before raised ones.
func liveSummaryQualifiedIncidents(data *liveSummaryData, byKey map[string]*liveSummaryIncidentAgg) []*liveSummaryIncidentAgg {
	lanFlagged := data.sharedPrivate == ""
	kept := []*liveSummaryIncidentAgg{}
	for _, entry := range byKey {
		entry.level = liveIncidentLevel(liveIncidentLevelInput{
			count: entry.perMinute, usual: liveSummaryIncidentUsual(data, entry.apps),
			lan: entry.lan, lanFlagged: lanFlagged,
		})
		if entry.level != "" {
			kept = append(kept, entry)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool { return liveSummaryIncidentLess(kept[i], kept[j]) })
	return kept
}

// liveSummaryIncidentLess orders attack levels first, then per-minute count,
// kind and internet before LAN.
func liveSummaryIncidentLess(left, right *liveSummaryIncidentAgg) bool {
	ai, aj := left.level == liveIncidentLevelAttack, right.level == liveIncidentLevelAttack
	if ai != aj {
		return ai
	}
	if left.perMinute != right.perMinute {
		return left.perMinute > right.perMinute
	}
	if left.kind != right.kind {
		return left.kind < right.kind
	}
	return !left.lan && right.lan
}

// liveSummaryIncidentPeers lists the distinct addresses of the kept
// incidents.
func liveSummaryIncidentPeers(kept []*liveSummaryIncidentAgg) []string {
	peers := []string{}
	seen := map[string]bool{}
	for _, entry := range kept {
		for peer := range entry.peers {
			if !seen[peer] {
				seen[peer] = true
				peers = append(peers, peer)
			}
		}
	}
	return peers
}

// liveSummaryIncidentOf builds one incident item from its aggregate.
func liveSummaryIncidentOf(data *liveSummaryData, entry *liveSummaryIncidentAgg, through map[string]*liveSummaryPeerResult) liveSummaryIncident {
	item := liveSummaryIncident{
		Kind: entry.kind, KindName: liveBlockKindName(entry.kind), Level: entry.level,
		LAN: entry.lan, Count: entry.total, PerMinute: entry.perMinute, FirstSeen: entry.first, LastSeen: entry.last,
		Advice: liveIncidentAdvice(liveIncidentAdviceInput{kind: entry.kind, lan: entry.lan, unreliable: entry.unreliable}),
	}
	item.Applications, item.ApplicationsOmitted = liveSummaryIncidentApps(data, entry.apps)
	sources := liveIncidentSourcesInput{counts: entry.sources, total: entry.total, lan: entry.lan}
	item.Sources, item.SourcesOmitted = liveSummaryIncidentSources(sources)
	mainInput := liveIncidentMainAddressInput{data: data, peers: entry.peers, lan: entry.lan}
	item.MainAddress = liveSummaryIncidentMainAddress(mainInput)
	for peer := range entry.peers {
		if row := through[peer]; row != nil {
			item.GotThrough += row.allowed + row.observed
			item.GotThroughObserved += row.observed
		}
	}
	return item
}

// liveSummaryIncidentsPart builds the incidents: block kinds that reached the
// status limits in the last minute, their sources, main address, first and
// last seen, and whether anything from the same addresses got in.
func (a *App) liveSummaryIncidentsPart(ctx context.Context, data *liveSummaryData, filter liveTrafficFilter) (liveSummaryIncidents, error) {
	kept := liveSummaryQualifiedIncidents(data, liveSummaryIncidentAggregates(data))
	through, e := a.liveSummaryGotThrough(ctx, filter, data.from, data.at, liveSummaryIncidentPeers(kept))
	if e != nil {
		return liveSummaryIncidents{}, e
	}
	items := make([]liveSummaryIncident, 0, len(kept))
	for _, entry := range kept {
		items = append(items, liveSummaryIncidentOf(data, entry, through))
	}
	return liveSummaryIncidents{Items: items}, nil
}

// liveSummaryIncidentApps names the busiest applications of one incident.
func liveSummaryIncidentApps(data *liveSummaryData, counts map[int64]int64) ([]liveSummaryNameID, int64) {
	type pair struct {
		site  int64
		count int64
	}
	pairs := make([]pair, 0, len(counts))
	for site, count := range counts {
		pairs = append(pairs, pair{site, count})
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		if pairs[i].count != pairs[j].count {
			return pairs[i].count > pairs[j].count
		}
		return pairs[i].site < pairs[j].site
	})
	out := []liveSummaryNameID{}
	for _, item := range pairs {
		if len(out) >= liveSummaryIncidentAppLimit {
			break
		}
		out = append(out, liveSummaryNameID{SiteID: item.site, Name: liveSummarySiteNameOf(data, item.site)})
	}
	return out, int64(len(pairs) - len(out))
}

// liveIncidentSourcesInput is one incident's source counts.
type liveIncidentSourcesInput struct {
	counts map[string]int64
	total  int64
	lan    bool
}

// liveSummaryIncidentSources names the main sources of one incident: LAN for a
// local incident, otherwise the busiest countries (or unknown location).
func liveSummaryIncidentSources(in liveIncidentSourcesInput) ([]liveSummarySourceCount, int64) {
	if in.lan {
		return []liveSummarySourceCount{{LAN: true, Count: in.total}}, 0
	}
	out := []liveSummarySourceCount{}
	for _, country := range liveSummarySortedCountries(in.counts) {
		if len(out) >= liveSummaryIncidentSourceLimit {
			break
		}
		if country == "" {
			out = append(out, liveSummarySourceCount{Name: "Unknown location", Count: in.counts[country]})
			continue
		}
		out = append(out, liveSummarySourceCount{Country: country, Name: liveCountryName(country), Count: in.counts[country]})
	}
	return out, int64(len(in.counts) - len(out))
}

// liveSummarySortedCountries orders country counts by count then code.
func liveSummarySortedCountries(counts map[string]int64) []string {
	codes := make([]string, 0, len(counts))
	for code := range counts {
		codes = append(codes, code)
	}
	sort.SliceStable(codes, func(i, j int) bool {
		if counts[codes[i]] != counts[codes[j]] {
			return counts[codes[i]] > counts[codes[j]]
		}
		return codes[i] < codes[j]
	})
	return codes
}

// liveIncidentMainAddressInput is one incident's address counts.
type liveIncidentMainAddressInput struct {
	data  *liveSummaryData
	peers map[string]int64
	lan   bool
}

// liveSummaryIncidentMainAddress names the main address of one incident.
func liveSummaryIncidentMainAddress(in liveIncidentMainAddressInput) *liveSummaryAddressCount {
	if len(in.peers) == 0 {
		return nil
	}
	bestPeer, bestCount := "", int64(-1)
	for peer, count := range in.peers {
		if count > bestCount || (count == bestCount && peer < bestPeer) {
			bestPeer, bestCount = peer, count
		}
	}
	return &liveSummaryAddressCount{Address: liveClipText(bestPeer, liveDetailAddressLimit),
		Names: liveSummaryAddressNames(in.data.names, bestPeer), LAN: in.lan || liveLocalAddress(bestPeer), Blocked: bestCount}
}

// liveQuietFacts are the quiet-window figures the status message names.
type liveQuietFacts struct {
	totals           liveSummaryTotals
	blockedAddresses int
	answered         int64 // allowed and watched-only requests from those addresses
	watchedOnly      int64 // watched-only subset of answered
}

// liveQuietFactsOf collects the quiet message figures from the completed
// parts. It reads the untrimmed stopped-address list because the status is
// built before list trimming.
func liveQuietFactsOf(summary *liveSummary) liveQuietFacts {
	seen := map[string]bool{}
	for _, entry := range summary.Top.StoppedAddresses {
		if entry.Blocked > 0 {
			seen[entry.Address] = true
		}
	}
	through := summary.blockedPeerThrough
	return liveQuietFacts{totals: summary.Totals, blockedAddresses: len(seen),
		answered: through.allowed + through.observed, watchedOnly: through.observed}
}

// liveSummaryStatusPart builds the plain-language conclusion of the answer.
// Conclusions and advice use only codes, configured application names,
// country names and counts, never host, path or client text.
func liveSummaryStatusPart(summary *liveSummary, minutes int) liveSummaryStatus {
	incidents := summary.Incidents.Items
	state, code := liveStatusFor(incidents)
	status := liveSummaryStatus{State: state, Code: code}
	if len(incidents) == 0 {
		status.Headline = "All quiet"
		status.Message = liveQuietMessage(liveQuietFactsOf(summary), minutes)
		status.Advice = liveQuietAdvice()
		return status
	}
	top := incidents[0]
	status.GotThrough = top.GotThrough
	status.Advice = top.Advice
	status.Headline = liveIncidentHeadline(top, state)
	status.Message = liveIncidentMessage(top, len(incidents)-1)
	return status
}

// liveIncidentHeadline names the top incident in one plain sentence.
func liveIncidentHeadline(top liveSummaryIncident, state string) string {
	if top.LAN {
		return "A device on your network is being blocked"
	}
	appSuffix := ""
	if apps := liveConfiguredNames(top.Applications); len(apps) > 0 {
		appSuffix = " on " + liveJoinNames(apps)
	}
	if state == liveStatusStateAttack {
		return top.KindName + appSuffix + ". Aegis is stopping it."
	}
	return "More than normal: " + strings.ToLower(top.KindName) + appSuffix + "."
}

// liveQuietMessage describes a window without an incident using counts only.
// A window where requests were blocked names them as attack attempts and says
// what else their addresses did; "Nothing unusual" appears only when nothing
// was blocked.
func liveQuietMessage(facts liveQuietFacts, minutes int) string {
	window := itoa(int64(minutes)) + " minute"
	if minutes != 1 {
		window += "s"
	}
	if facts.totals.Requests == 0 {
		return "No requests matched in the last " + window + "."
	}
	if facts.totals.Blocked > 0 {
		return liveQuietBlockedMessage(facts)
	}
	requests := "requests"
	if facts.totals.Requests == 1 {
		requests = "request"
	}
	return itoa(facts.totals.Requests) + " " + requests + " in the last " + window + ": 0 blocked, " +
		itoa(facts.totals.Observed) + " watched only. Nothing unusual."
}

// liveQuietBlockedMessage names the blocked attempts and the addresses they
// came from, plus what the rest of those addresses' requests did.
func liveQuietBlockedMessage(facts liveQuietFacts) string {
	sentence := fmtCount(facts.totals.Blocked, "attack attempt", "attack attempts") + " from " +
		fmtCount(int64(facts.blockedAddresses), "address", "addresses") + " " +
		liveWasWere(facts.totals.Blocked) + " blocked"
	source := "from them"
	if facts.blockedAddresses == 1 {
		source = "from the same address"
	}
	if facts.answered == 0 {
		return sentence + "; no other request " + source + " was answered."
	}
	through := sentence + "; " + fmtCount(facts.answered, "other request", "other requests") + " " +
		source + " " + liveWasWere(facts.answered) + " answered"
	if facts.watchedOnly > 0 {
		through += " (" + itoa(facts.watchedOnly) + " watched only)"
	}
	return through + "."
}

// liveWasWere agrees with a count of attempts or requests.
func liveWasWere(n int64) string {
	if n == 1 {
		return "was"
	}
	return "were"
}

// liveIncidentMessage describes one incident with counts and safe names.
func liveIncidentMessage(top liveSummaryIncident, other int) string {
	parts := []string{liveIncidentPhrase(top)}
	if top.GotThrough > 0 {
		sentence := fmtCount(top.GotThrough, "request", "requests") + " from the same addresses got in"
		if top.GotThroughObserved > 0 {
			sentence += " (" + itoa(top.GotThroughObserved) + " watched only)"
		}
		parts = append(parts, sentence+", so check them.")
	} else {
		parts = append(parts, "Nothing from those addresses got in.")
	}
	if other > 0 {
		parts = append(parts, itoa(int64(other))+" other "+livePlural(other, "incident")+" to look at.")
	}
	return strings.Join(parts, " ")
}

// liveIncidentPhrase names the count and the main source of one incident.
func liveIncidentPhrase(top liveSummaryIncident) string {
	if top.LAN {
		return fmtCount(top.PerMinute, "request", "requests") + " from your network in the last minute."
	}
	phrase := fmtCount(top.PerMinute, "attempt", "attempts") + " in the last minute"
	if len(top.Sources) > 0 && top.Sources[0].Country != "" {
		phrase += ", mostly from " + top.Sources[0].Name
	}
	return phrase + "."
}

// liveConfiguredNames lists application names that are configured names, not
// the unmatched placeholder, capped for a sentence.
func liveConfiguredNames(ids []liveSummaryNameID) []string {
	out := []string{}
	for _, id := range ids {
		if id.SiteID == liveUnmatchedSiteID || id.Name == "" || id.Name == liveUnmatchedSiteName || id.Name == "Deleted application" {
			continue
		}
		out = append(out, id.Name)
	}
	return out
}

// liveJoinNames joins up to two names and counts the rest.
func liveJoinNames(names []string) string {
	if len(names) <= 2 {
		if len(names) == 1 {
			return names[0]
		}
		return names[0] + " and " + names[1]
	}
	return names[0] + ", " + names[1] + " and " + itoa(int64(len(names)-2)) + " more"
}

// fmtCount renders "<n> <singular|plural>".
func fmtCount(n int64, singular, plural string) string {
	if n == 1 {
		return itoa(n) + " " + singular
	}
	return itoa(n) + " " + plural
}

// livePlural returns the singular word when n is one and the plural otherwise.
func livePlural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// liveSummaryCoveragePart states the answer's time, the window covered and
// whether the access log lost anything in that window or the answer left
// anything out.
func (a *App) liveSummaryCoveragePart(data *liveSummaryData) liveSummaryCoverage {
	loss := a.loss.window(data.from, data.at)
	retentionLimited := data.from.Before(data.at.Add(-time.Duration(data.retentionHours) * time.Hour))
	return liveSummaryCoverage{
		At: data.at, From: data.from, To: data.at, LostEvents: loss.Total,
		LostByCause:   liveSummaryLoss{QueueFull: loss.QueueFull, DatabaseUnavailable: loss.DatabaseUnavailable, CrashRecovery: loss.CrashRecovery},
		RetainedHours: data.retentionHours, RetentionLimited: retentionLimited,
		Complete: loss.Total == 0 && !retentionLimited,
	}
}
