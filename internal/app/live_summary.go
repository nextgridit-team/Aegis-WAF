package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// The live traffic summary: one bounded read that answers what Aegis is doing
// to an application's traffic now (status, incidents, totals, applications,
// sources, timeline, top, groups, coverage). The management API and the MCP
// tool get_attack_summary read this one response; the Live page switches to it
// in #590 and keeps GET /live-traffic until then.

const (
	liveSummaryTimelineStep        = 30
	liveSummaryTrendMinutes        = 30
	liveSummaryByteBudget          = 8192
	liveSummaryGroupFetch          = 50
	liveSummaryRuleFetch           = 200
	liveSummaryIncidentAppLimit    = 3
	liveSummaryIncidentSourceLimit = 2
	liveSummaryNames               = 2
)

// liveSummaryQuery is one validated summary read.
type liveSummaryQuery struct {
	filter  liveTrafficFilter
	minutes int
	parts   map[string]bool
}

// liveSummaryFilters echoes the filters that shaped the answer.
type liveSummaryFilters struct {
	SiteID   int64  `json:"site_id,omitempty"`
	Country  string `json:"country,omitempty"`
	Source   string `json:"source,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
	Kind     string `json:"kind,omitempty"`
	RuleID   int64  `json:"rule_id,omitempty"`
	Result   string `json:"result,omitempty"`
	Q        string `json:"q,omitempty"`
}

// liveSummaryStatus is the plain-language conclusion of the read.
type liveSummaryStatus struct {
	State      string            `json:"state"`
	Code       string            `json:"code"`
	Headline   string            `json:"headline"`
	Message    string            `json:"message"`
	GotThrough int64             `json:"got_through"`
	Advice     liveSummaryAdvice `json:"advice"`
}

// liveSummaryNameID names one application in a list.
type liveSummaryNameID struct {
	SiteID int64  `json:"site_id"`
	Name   string `json:"name"`
}

// liveSummarySourceCount is one main source of an incident.
type liveSummarySourceCount struct {
	Country string `json:"country,omitempty"`
	Name    string `json:"name,omitempty"`
	LAN     bool   `json:"lan,omitempty"`
	Count   int64  `json:"count"`
}

// liveSummaryAddressCount is one address with its blocked and observed counts.
type liveSummaryAddressCount struct {
	Address  string   `json:"address"`
	Names    []string `json:"names,omitempty"`
	LAN      bool     `json:"lan,omitempty"`
	Blocked  int64    `json:"blocked"`
	Observed int64    `json:"observed,omitempty"`
}

// liveSummaryIncident is one block kind that reached its status limits.
type liveSummaryIncident struct {
	Kind                string                   `json:"kind"`
	KindName            string                   `json:"kind_name"`
	Level               string                   `json:"level"`
	LAN                 bool                     `json:"lan,omitempty"`
	Count               int64                    `json:"count"`
	PerMinute           int64                    `json:"per_minute"`
	Applications        []liveSummaryNameID      `json:"applications"`
	ApplicationsOmitted int64                    `json:"applications_omitted"`
	Sources             []liveSummarySourceCount `json:"sources"`
	SourcesOmitted      int64                    `json:"sources_omitted"`
	MainAddress         *liveSummaryAddressCount `json:"main_address,omitempty"`
	FirstSeen           time.Time                `json:"first_seen"`
	LastSeen            time.Time                `json:"last_seen"`
	GotThrough          int64                    `json:"got_through"`
	GotThroughObserved  int64                    `json:"got_through_observed"`
	Advice              liveSummaryAdvice        `json:"advice"`
}

// liveSummaryIncidents is the capped incident list.
type liveSummaryIncidents struct {
	Items   []liveSummaryIncident `json:"items"`
	Omitted int64                 `json:"omitted"`
}

// liveSummaryCounts is one request count breakdown.
type liveSummaryCounts struct {
	Requests int64 `json:"requests"`
	Allowed  int64 `json:"allowed"`
	Blocked  int64 `json:"blocked"`
	Observed int64 `json:"observed"`
}

// liveSummaryTotals is the whole filtered window per source.
type liveSummaryTotals struct {
	liveSummaryCounts
	Internet liveSummaryCounts `json:"internet"`
	LAN      liveSummaryCounts `json:"lan"`
}

// liveSummaryApplication is one application's status, counts and trend.
type liveSummaryApplication struct {
	SiteID int64    `json:"site_id"`
	Name   string   `json:"name"`
	Status string   `json:"status"`
	Usual  *float64 `json:"usual"`
	liveSummaryCounts
	Internet      liveSummaryCounts `json:"internet"`
	LAN           liveSummaryCounts `json:"lan"`
	TrendBlocked  []int64           `json:"trend_blocked"`
	TrendLAN      []int64           `json:"trend_lan_blocked"`
	TrendRequests []int64           `json:"trend_requests"`
}

// liveSummaryApps is the capped application list plus the idle applications.
type liveSummaryApps struct {
	Items       []liveSummaryApplication `json:"items"`
	Omitted     int64                    `json:"omitted"`
	Idle        []liveSummaryNameID      `json:"idle"`
	IdleOmitted int64                    `json:"idle_omitted"`
}

// liveSummaryGateway is the gateway's own recorded location.
type liveSummaryGateway struct {
	PublicIP string        `json:"public_ip"`
	Country  string        `json:"country"`
	Region   string        `json:"region"`
	MapPoint *liveMapPoint `json:"map_point,omitempty"`
}

// liveSummaryCountry is one country's counts and map point.
type liveSummaryCountry struct {
	Country  string        `json:"country"`
	Name     string        `json:"name"`
	Allowed  int64         `json:"allowed"`
	Blocked  int64         `json:"blocked"`
	Observed int64         `json:"observed"`
	MapPoint *liveMapPoint `json:"map_point,omitempty"`
}

// liveSummarySources is where the filtered traffic came from.
type liveSummarySources struct {
	Gateway   liveSummaryGateway   `json:"gateway"`
	Countries []liveSummaryCountry `json:"countries"`
	Omitted   int64                `json:"omitted"`
	LAN       liveSummaryCounts    `json:"lan"`
	Unknown   liveSummaryCounts    `json:"unknown"`
}

// liveSummaryTimeline is the window in half-minute steps, oldest first.
type liveSummaryTimeline struct {
	StepSeconds int       `json:"step_seconds"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	Allowed     []int64   `json:"allowed"`
	Blocked     []int64   `json:"blocked"`
	Observed    []int64   `json:"observed"`
}

// liveSummaryKindCount is one block kind's counts.
type liveSummaryKindCount struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Blocked  int64  `json:"blocked"`
	Observed int64  `json:"observed"`
}

// liveSummaryRuleCount is one fired rule id's counts.
type liveSummaryRuleCount struct {
	RuleID   int64 `json:"rule_id"`
	Blocked  int64 `json:"blocked"`
	Observed int64 `json:"observed"`
}

// liveSummaryTop ranks kinds, stopped addresses, rules and countries.
type liveSummaryTop struct {
	Kinds            []liveSummaryKindCount    `json:"kinds"`
	KindsOmitted     int64                     `json:"kinds_omitted"`
	StoppedAddresses []liveSummaryAddressCount `json:"stopped_addresses"`
	StoppedOmitted   int64                     `json:"stopped_addresses_omitted"`
	Rules            []liveSummaryRuleCount    `json:"rules"`
	RulesOmitted     int64                     `json:"rules_omitted"`
	Countries        []liveSummaryCountry      `json:"countries"`
	CountriesOmitted int64                     `json:"countries_omitted"`
}

// liveSummaryGroupPath is one path class of a block group.
type liveSummaryGroupPath struct {
	PathClass string `json:"path_class"`
	Blocked   int64  `json:"blocked"`
}

// liveSummaryGroupApp is one application of a block group.
type liveSummaryGroupApp struct {
	SiteID  int64  `json:"site_id"`
	Name    string `json:"name"`
	Blocked int64  `json:"blocked"`
}

// liveSummaryGroup is one set of matched rule ids that blocked requests.
type liveSummaryGroup struct {
	RuleIDs       []string                  `json:"rule_ids"`
	RuleSet       string                    `json:"rule_set"`
	Kind          string                    `json:"kind"`
	KindName      string                    `json:"kind_name"`
	Blocked       int64                     `json:"blocked"`
	Clients       int64                     `json:"clients"`
	TopClients    []liveSummaryAddressCount `json:"top_clients"`
	TopPaths      []liveSummaryGroupPath    `json:"top_paths"`
	Applications  []liveSummaryGroupApp     `json:"applications"`
	FirstSeen     time.Time                 `json:"first_seen"`
	LastSeen      time.Time                 `json:"last_seen"`
	Shape         string                    `json:"shape"`
	FalsePositive bool                      `json:"false_positive"`
	Advice        liveSummaryAdvice         `json:"advice"`
}

// liveSummaryGroups is the capped grouped block list and the unblocked count
// from addresses that were also blocked.
type liveSummaryGroups struct {
	Items                   []liveSummaryGroup `json:"items"`
	Omitted                 int64              `json:"omitted"`
	AllowedFromBlockedPeers int64              `json:"allowed_from_blocked_peers"`
}

// liveSummaryLoss is the access-event loss breakdown.
type liveSummaryLoss struct {
	QueueFull           uint64 `json:"queue_full"`
	DatabaseUnavailable uint64 `json:"database_unavailable"`
	CrashRecovery       uint64 `json:"crash_recovery"`
}

// liveSummaryCoverage says what the answer covers and what it lost or left out.
type liveSummaryCoverage struct {
	At               time.Time       `json:"at"`
	From             time.Time       `json:"from"`
	To               time.Time       `json:"to"`
	Complete         bool            `json:"complete"`
	LostEvents       uint64          `json:"lost_events"`
	LostByCause      liveSummaryLoss `json:"lost_by_cause"`
	RetainedHours    int             `json:"retained_hours"`
	RetentionLimited bool            `json:"retention_limited"`
	Truncated        bool            `json:"truncated"`
}

// liveSummary is the one response body of the API route and the MCP tool.
type liveSummary struct {
	Minutes             int                         `json:"minutes"`
	Filters             liveSummaryFilters          `json:"filters"`
	Status              liveSummaryStatus           `json:"status"`
	Incidents           liveSummaryIncidents        `json:"incidents"`
	Totals              liveSummaryTotals           `json:"totals"`
	Applications        liveSummaryApps             `json:"applications"`
	Sources             liveSummarySources          `json:"sources"`
	Timeline            liveSummaryTimeline         `json:"timeline"`
	Top                 liveSummaryTop              `json:"top"`
	Groups              liveSummaryGroups           `json:"groups"`
	PrivateRefusals     *liveSummaryPrivateRefusals `json:"private_refusals,omitempty"`
	Coverage            liveSummaryCoverage         `json:"coverage"`
	SharedPrivateClient string                      `json:"shared_private_client,omitempty"`

	incidentTotal, appTotal, idleTotal, countryTotal int
	topKindTotal, topStoppedTotal, topRuleTotal      int
	groupTotal                                       int
	blockedPeerThrough                               liveSummaryBlockedPeerThrough
}

// liveSummaryCaps bounds every capped list of one answer.
type liveSummaryCaps struct {
	incidents, applications, idle, countries, top, groups int
	expanded                                              bool
}

// liveSummaryCapsFor picks the default caps, or the wider caps of the parts a
// caller asked for by name.
func liveSummaryCapsFor(parts map[string]bool) liveSummaryCaps {
	caps := liveSummaryCaps{incidents: 3, applications: 6, idle: 8, countries: 8, top: 4, groups: 5, expanded: len(parts) > 0}
	if parts["incidents"] {
		caps.incidents = 20
	}
	if parts["applications"] {
		caps.applications = 100
		caps.idle = 100
	}
	if parts["sources"] {
		caps.countries = 250
	}
	if parts["top"] {
		caps.top = 20
	}
	if parts["groups"] {
		caps.groups = liveSummaryGroupFetch
	}
	return caps
}

// cutLiveSummary cuts a list to at most limit entries and to the total that
// was recorded, and returns the entries kept and how many are left out.
func cutLiveSummary[T any](items []T, total, limit int) ([]T, int64) {
	shown := min(max(limit, 0), len(items), total)
	return items[:shown], int64(total - shown)
}

// liveSummaryTrim applies the caps to the assembled lists and reports whether
// anything was left out.
func liveSummaryTrim(s *liveSummary, caps liveSummaryCaps) bool {
	s.Incidents.Items, s.Incidents.Omitted = cutLiveSummary(s.Incidents.Items, s.incidentTotal, caps.incidents)
	s.Applications.Items, s.Applications.Omitted = cutLiveSummary(s.Applications.Items, s.appTotal, caps.applications)
	s.Applications.Idle, s.Applications.IdleOmitted = cutLiveSummary(s.Applications.Idle, s.idleTotal, caps.idle)
	s.Sources.Countries, s.Sources.Omitted = cutLiveSummary(s.Sources.Countries, s.countryTotal, caps.countries)
	s.Top.Kinds, s.Top.KindsOmitted = cutLiveSummary(s.Top.Kinds, s.topKindTotal, caps.top)
	s.Top.StoppedAddresses, s.Top.StoppedOmitted = cutLiveSummary(s.Top.StoppedAddresses, s.topStoppedTotal, caps.top)
	s.Top.Rules, s.Top.RulesOmitted = cutLiveSummary(s.Top.Rules, s.topRuleTotal, caps.top)
	s.Top.Countries, s.Top.CountriesOmitted = cutLiveSummary(s.Top.Countries, s.countryTotal, caps.top)
	s.Groups.Items, s.Groups.Omitted = cutLiveSummary(s.Groups.Items, s.groupTotal, caps.groups)
	return s.Incidents.Omitted+s.Applications.Omitted+s.Applications.IdleOmitted+s.Sources.Omitted+
		s.Top.KindsOmitted+s.Top.StoppedOmitted+s.Top.RulesOmitted+s.Top.CountriesOmitted+s.Groups.Omitted > 0
}

// liveSummary serves GET /api/live-traffic/summary. Concurrent callers with
// the same filter and authority share one computation per second.
func (a *App) liveSummary(w http.ResponseWriter, r *http.Request, who identity) error {
	query, e := parseLiveSummaryQuery(r)
	if e != nil {
		return e
	}
	filter := query.filter.withScope(who.ApplicationScope)
	if filter.siteSet && ((filter.site == 0 && filter.hasScope) || (filter.site != 0 && !filter.scopeCoversSite(filter.site))) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	body, e := a.liveSummaryShare.get(ctx, liveSummaryShareKey(query, filter), func(ctx context.Context) ([]byte, error) {
		return a.liveSummaryBody(ctx, query, filter)
	})
	if e != nil {
		return e
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, e = w.Write(body)
	return e
}

// liveSummaryShareKey names one shared computation: the window, parts and
// effective filters including the caller's application scope.
func liveSummaryShareKey(query liveSummaryQuery, filter liveTrafficFilter) string {
	parts := make([]string, 0, len(query.parts))
	for part := range query.parts {
		parts = append(parts, part)
	}
	sort.Strings(parts)
	return fmt.Sprintf("m=%d;parts=%s;%s", query.minutes, strings.Join(parts, ","), filter.activeKeys())
}

// liveSummaryBody computes, assembles and marshals one answer. A default
// answer (no named parts) is trimmed until it fits the agent byte budget.
func (a *App) liveSummaryBody(ctx context.Context, query liveSummaryQuery, filter liveTrafficFilter) ([]byte, error) {
	data, e := a.loadLiveSummaryData(ctx, filter, query.minutes)
	if e != nil {
		return nil, e
	}
	caps := liveSummaryCapsFor(query.parts)
	summary, e := a.assembleLiveSummary(ctx, data, query, filter, caps)
	if e != nil {
		return nil, e
	}
	return liveSummaryFitBudget(summary, caps)
}

// liveSummaryFitBudget marshals one assembled summary and, for a default
// answer, lowers the caps until the body fits the agent byte budget.
func liveSummaryFitBudget(summary *liveSummary, caps liveSummaryCaps) ([]byte, error) {
	body, e := json.Marshal(summary)
	if e != nil || caps.expanded {
		return body, e
	}
	for len(body) > liveSummaryByteBudget && summaryCanTrim(caps) {
		caps = trimLiveSummaryCaps(caps)
		if liveSummaryTrim(summary, caps) {
			summary.Coverage.Truncated = true
		}
		body, e = json.Marshal(summary)
		if e != nil {
			return nil, e
		}
	}
	return body, nil
}

// summaryCanTrim reports whether any default cap is still above its floor.
func summaryCanTrim(caps liveSummaryCaps) bool {
	floors := liveSummaryCaps{incidents: 1, applications: 1, idle: 1, countries: 2, top: 1, groups: 1}
	return caps.incidents > floors.incidents || caps.applications > floors.applications || caps.idle > floors.idle ||
		caps.countries > floors.countries || caps.top > floors.top || caps.groups > floors.groups
}

// trimLiveSummaryCaps lowers the largest remaining caps by one step.
func trimLiveSummaryCaps(caps liveSummaryCaps) liveSummaryCaps {
	floors := liveSummaryCaps{incidents: 1, applications: 1, idle: 1, countries: 2, top: 1, groups: 1}
	if caps.incidents > floors.incidents {
		caps.incidents--
	}
	if caps.applications > floors.applications {
		caps.applications--
	}
	if caps.idle > floors.idle {
		caps.idle--
	}
	if caps.countries > floors.countries {
		caps.countries--
	}
	if caps.top > floors.top {
		caps.top--
	}
	if caps.groups > floors.groups {
		caps.groups--
	}
	return caps
}

// liveSummaryRawSteps carries the inputs of the raw reads of one computation.
type liveSummaryRawSteps struct {
	a      *App
	ctx    context.Context
	filter liveTrafficFilter
	data   *liveSummaryData
	at     time.Time
}

// steps lists the raw reads of one computation in order.
func (r liveSummaryRawSteps) steps() []func() error {
	return []func() error{r.totals, r.sites, r.countries, r.buckets, r.reasons, r.rules, r.peers,
		r.trends, r.incidentRows, r.spans, r.groups, r.blockedPeerThrough, r.recentPeers, r.names, r.siteNames, r.privateRefusalRows}
}

func (r liveSummaryRawSteps) totals() error {
	rows, e := r.a.liveSummaryTotals(r.ctx, r.filter, r.data.from, r.at)
	r.data.aggregates = rows
	return e
}

func (r liveSummaryRawSteps) sites() error {
	rows, e := r.a.liveSummarySites(r.ctx, r.filter, r.data.from, r.at)
	r.data.sites = rows
	return e
}

func (r liveSummaryRawSteps) countries() error {
	rows, e := r.a.liveSummaryCountries(r.ctx, r.filter, r.data.from, r.at)
	r.data.countries = rows
	return e
}

func (r liveSummaryRawSteps) buckets() error {
	rows, e := r.a.liveSummaryTimeline(r.ctx, r.filter, r.data.from, r.at)
	r.data.buckets = rows
	return e
}

func (r liveSummaryRawSteps) reasons() error {
	rows, e := r.a.liveSummaryReasons(r.ctx, r.filter, r.data.from, r.at)
	r.data.reasons = rows
	return e
}

func (r liveSummaryRawSteps) rules() error {
	rows, e := r.a.liveSummaryRules(r.ctx, r.filter, r.data.from, r.at)
	r.data.rules = rows
	return e
}

func (r liveSummaryRawSteps) peers() error {
	rows, e := r.a.liveSummaryPeers(r.ctx, r.filter, r.data.from, r.at)
	r.data.peers = rows
	return e
}

func (r liveSummaryRawSteps) trends() error {
	rows, e := r.a.liveSummaryTrend(r.ctx, r.filter, r.at)
	r.data.trends = rows
	return e
}

func (r liveSummaryRawSteps) incidentRows() error {
	rows, e := r.a.liveSummaryIncidentRows(r.ctx, r.filter, r.data.minuteFrom, r.at)
	r.data.incidents = rows
	return e
}

func (r liveSummaryRawSteps) spans() error {
	rows, e := r.a.liveSummaryIncidentSpans(r.ctx, r.filter, r.data.from, r.data.minuteFrom, r.at)
	r.data.spans = rows
	return e
}

func (r liveSummaryRawSteps) groups() error {
	rows, e := r.a.liveSummaryGroups(r.ctx, r.filter, r.data.from, r.at, liveSummaryGroupFetch)
	r.data.groupRows = rows
	return e
}

func (r liveSummaryRawSteps) blockedPeerThrough() error {
	through, e := r.a.liveSummaryBlockedPeerCounts(r.ctx, r.filter, r.data.from, r.at)
	r.data.blockedPeerThrough = through
	return e
}

func (r liveSummaryRawSteps) recentPeers() error {
	peers, e := r.a.liveSummaryRecentPeers(r.ctx, r.filter, r.data.minuteFrom, r.at)
	r.data.sharedPrivatePeers = peers
	return e
}

func (r liveSummaryRawSteps) names() error {
	names, e := loadAddressNames(r.ctx, r.a.db)
	r.data.names = names
	return e
}

func (r liveSummaryRawSteps) siteNames() error {
	names, e := r.a.liveSummarySiteNames(r.ctx)
	r.data.siteNames = names
	return e
}

func (r liveSummaryRawSteps) privateRefusalRows() error {
	rows, e := r.a.liveSummaryPrivateRefusalRows(r.ctx, r.filter, r.data.from, r.at)
	r.data.privateRefusals = rows
	return e
}

// loadLiveSummaryData reads every raw aggregate of one computation.
func (a *App) loadLiveSummaryData(ctx context.Context, filter liveTrafficFilter, minutes int) (*liveSummaryData, error) {
	at, retention, e := a.liveSummaryWindow(ctx)
	if e != nil {
		return nil, e
	}
	data := &liveSummaryData{at: at, from: at.Add(-time.Duration(minutes) * time.Minute), minuteFrom: at.Add(-time.Minute), retentionHours: retention}
	raw := liveSummaryRawSteps{a: a, ctx: ctx, filter: filter, data: data, at: at}
	for _, step := range raw.steps() {
		if e = step(); e != nil {
			return nil, e
		}
	}
	data.sharedPrivate = sharedLocalPeer(data.sharedPrivatePeers)
	data.usuals, data.historyStarts, data.historyNow, e = a.liveSummaryLoad(ctx, at)
	if e != nil {
		return nil, e
	}
	return data, nil
}

// assembleLiveSummary builds the response from the raw aggregates.
func (a *App) assembleLiveSummary(ctx context.Context, data *liveSummaryData, query liveSummaryQuery, filter liveTrafficFilter, caps liveSummaryCaps) (*liveSummary, error) {
	gateway, e := a.localGatewayLocation(ctx)
	if e != nil {
		return nil, e
	}
	summary := &liveSummary{
		Minutes: query.minutes,
		Filters: liveSummaryFilters{SiteID: filter.site, Country: filter.country, Source: filter.source, ClientIP: clientIPText(filter.client),
			Kind: filter.kind, RuleID: filter.ruleID, Result: filter.result, Q: filter.q},
		Totals: liveSummaryTotalsFrom(data.aggregates),
	}
	summary.SharedPrivateClient = data.sharedPrivate
	summary.Sources = a.liveSummarySourcesPart(data, gateway)
	summary.Timeline = liveSummaryTimelinePart(data, query.minutes)
	summary.Top = liveSummaryTopPart(data)
	summary.Top.Countries = summary.Sources.Countries
	summary.Groups = liveSummaryGroupsPart(data)
	summary.blockedPeerThrough = data.blockedPeerThrough
	summary.Applications = liveSummaryApplicationsPart(data, filter)
	summary.Incidents, e = a.liveSummaryIncidentsPart(ctx, data, filter)
	if e != nil {
		return nil, e
	}
	summary.Status = liveSummaryStatusPart(summary, query.minutes)
	if summary.PrivateRefusals, e = a.liveSummaryPrivateRefusalsPart(ctx, data); e != nil {
		return nil, e
	}
	summary.Coverage = a.liveSummaryCoveragePart(data)
	summary.incidentTotal = len(summary.Incidents.Items)
	summary.appTotal = len(summary.Applications.Items)
	summary.idleTotal = len(summary.Applications.Idle)
	summary.countryTotal = len(summary.Sources.Countries)
	summary.topKindTotal = len(summary.Top.Kinds)
	summary.topStoppedTotal = len(summary.Top.StoppedAddresses)
	summary.topRuleTotal = len(summary.Top.Rules)
	summary.groupTotal = len(summary.Groups.Items)
	if liveSummaryTrim(summary, caps) {
		summary.Coverage.Truncated = true
	}
	return summary, nil
}

// clientIPText renders a valid client filter, empty otherwise.
func clientIPText(prefix netip.Prefix) string {
	if prefix.IsValid() {
		return prefix.String()
	}
	return ""
}

// liveSummaryTotalsFrom sums the per-source aggregate rows.
func liveSummaryTotalsFrom(rows []liveSummaryAggregate) liveSummaryTotals {
	var totals liveSummaryTotals
	for _, row := range rows {
		counts := liveSummaryCounts{Requests: row.requests, Allowed: row.allowed, Blocked: row.blocked, Observed: row.observed}
		target := &totals.LAN
		if !row.lan {
			target = &totals.Internet
		}
		target.Requests += counts.Requests
		target.Allowed += counts.Allowed
		target.Blocked += counts.Blocked
		target.Observed += counts.Observed
	}
	totals.Requests = totals.Internet.Requests + totals.LAN.Requests
	totals.Allowed = totals.Internet.Allowed + totals.LAN.Allowed
	totals.Blocked = totals.Internet.Blocked + totals.LAN.Blocked
	totals.Observed = totals.Internet.Observed + totals.LAN.Observed
	return totals
}
