package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Suggestion evaluation bounds. The evaluator runs every minute over the last
// 15 minutes of recorded traffic, so every count below is "within the window".
// The thresholds are set so a normal day of internet scanning stays quiet: a
// few isolated blocks from an address do not list it, and a spray needs many
// addresses as well as volume.
const (
	suggestionWindowMinutes   = 15
	suggestionPeerBlocked     = 20  // blocked requests from one address that list it
	suggestionPeerRowsPerSite = 200 // busiest at-threshold rows one application's evidence keeps
	suggestionListedPeers     = 5   // addresses one suggestion lists at most
	suggestionSprayPeers      = 20  // distinct blocked addresses that mean a spray
	suggestionSprayBlocked    = 100
	suggestionSprayHeavyPeers = 6 // listed addresses that mean a spray
	suggestionFloodCapacity   = 5 // flood_capacity_exceeded rows that mean a spray
	suggestionConnectionLimit = 10
	suggestionDirectVisits    = 20
	suggestionCloseAfter      = 20 * time.Minute
	suggestionSuggestedEnd    = 4 * time.Hour
	suggestionKeepDismissed   = 1000
	suggestionKeepDoneDays    = 30
)

// suggestionPeerFacts is one source address's blocked traffic in the window.
type suggestionPeerFacts struct {
	Address   string
	Blocked   int64
	FirstSeen time.Time
	LastSeen  time.Time
}

// suggestionRequestExample is one recorded request's display fields. They come
// from request traffic and are untrusted text, which is why every example is
// wrapped in the evidence with untrusted set; no instruction text is built
// from them.
type suggestionRequestExample struct {
	Untrusted bool      `json:"untrusted"`
	Host      string    `json:"host,omitempty"`
	Method    string    `json:"method,omitempty"`
	PathClass string    `json:"path_class,omitempty"`
	At        time.Time `json:"at"`
}

// suggestionPolicyFacts is the application's broadest assigned policy: the
// one a prepared limit change edits. FloodEnforced and ConnectionEnforced
// summarise what every policy assigned to the application enforces together,
// because a stacked scope composes them.
type suggestionPolicyFacts struct {
	ID                    int64
	Name                  string
	Revision              int64
	Mode                  string
	FloodEnabled          bool
	FloodEnforced         bool
	ConnectionEnforced    bool
	RequestsPerSecond     int
	Burst                 int
	SiteRequestsPerSecond int
	SiteBurst             int
	ConnectionLimits      *connectionLimitSettings
	Spec                  json.RawMessage
	Applications          json.RawMessage
}

// suggestionSiteFacts is one application's evidence in the window, with the
// addresses already restricted to eligible ones.
type suggestionSiteFacts struct {
	SiteID           int64
	SiteName         string
	BehindCloudflare bool
	// CloudflareConnected reports that the Cloudflare edge connection is
	// configured and this application is selected into it (#1045): the
	// address suggestion must never ask for a connection the owner
	// already has.
	CloudflareConnected          bool
	Blocked                      int64
	BlockedPeers                 int64
	ConnectionLimitExceeded      int64
	FloodCapacityExceeded        int64
	DirectVisits                 int64
	WindowFirst                  time.Time
	WindowLast                   time.Time
	TopBlockKind                 string
	HeavyPeers                   int64 // eligible addresses at or above the listing threshold, before the listing cap
	Peers                        []suggestionPeerFacts
	Policy                       *suggestionPolicyFacts
	ProtectionMode               string
	ProtectionRequestsPerSecond  int
	ProtectionBurst              int
	ProtectionSiteRequestsPerSec int
	ProtectionSiteBurst          int
	ProtectionSettings           json.RawMessage
	BlockedExample               *suggestionRequestExample
	DirectExample                *suggestionRequestExample
}

// suggestionEvaluation is one evaluation's input: the database time, the
// application ports to name in copy-ready details, and every application with
// traffic in the window.
type suggestionEvaluation struct {
	At    time.Time
	Ports []int
	Sites []suggestionSiteFacts
}

// suggestionCandidate is one suggestion the evaluator wants to keep open.
type suggestionCandidate struct {
	SiteID    int64
	Type      string
	Severity  string
	Cause     string
	Title     string
	Summary   string
	Action    string
	Details   any
	Evidence  suggestionEvidence
	FirstSeen time.Time
	LastSeen  time.Time
}

// Copy-ready details stored in details for the address suggestions.
type suggestionAddressDetail struct {
	Address         string    `json:"address"`
	BlockedRequests int64     `json:"blocked_requests"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	Activity        string    `json:"activity"`
}

type suggestionAddressDetails struct {
	Addresses        []string                  `json:"addresses"`
	AddressDetail    []suggestionAddressDetail `json:"address_detail"`
	Ports            []int                     `json:"ports"`
	SuggestedEndTime time.Time                 `json:"suggested_end_time"`
	Activity         string                    `json:"activity"`
}

// suggestionPutInFrontDetails is the copy-ready detail of a put-in-front
// suggestion: which volume triggered it, not an address list.
type suggestionPutInFrontDetails struct {
	BlockedRequests         int64  `json:"blocked_requests"`
	Addresses               int64  `json:"addresses"`
	ConnectionLimitRequests int64  `json:"connection_limit_requests,omitempty"`
	Ports                   []int  `json:"ports,omitempty"`
	WindowMinutes           int    `json:"window_minutes"`
	Activity                string `json:"activity"`
}

// suggestionChange is one exact management change ready to simulate and save.
type suggestionChange struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Input  json.RawMessage `json:"input"`
}

// suggestionTightenDetails carries the prepared change for one limit change.
type suggestionTightenDetails struct {
	Kind           string           `json:"kind"`
	PolicyID       int64            `json:"policy_id,omitempty"`
	PolicyName     string           `json:"policy_name,omitempty"`
	PolicyRevision int64            `json:"policy_revision,omitempty"`
	Change         suggestionChange `json:"change"`
	SimulateTool   string           `json:"simulate_tool"`
	Observed       map[string]any   `json:"observed"`
	Activity       string           `json:"activity"`
}

// suggestionBypassDetails names Cloudflare's published ranges to allow.
type suggestionBypassDetails struct {
	AllowCIDRs     []string `json:"allow_cidrs"`
	DirectRequests int64    `json:"direct_requests"`
	WindowMinutes  int      `json:"window_minutes"`
	Activity       string   `json:"activity"`
}

// suggestionEvidence holds the supporting numbers and untrusted request
// examples of one suggestion.
type suggestionEvidence struct {
	TopBlockKind            string                     `json:"top_block_kind,omitempty"`
	WindowMinutes           int                        `json:"window_minutes"`
	BlockedRequests         int64                      `json:"blocked_requests,omitempty"`
	Addresses               int64                      `json:"addresses,omitempty"`
	ConnectionLimitRequests int64                      `json:"connection_limit_requests,omitempty"`
	FloodCapacityRequests   int64                      `json:"flood_capacity_requests,omitempty"`
	DirectRequests          int64                      `json:"direct_requests,omitempty"`
	TrafficDataIsUntrusted  bool                       `json:"traffic_data_is_untrusted"`
	RequestExamples         []suggestionRequestExample `json:"request_examples,omitempty"`
}

// suggestionCandidates builds every suggestion one evaluation supports. It is
// pure: the caller supplies the facts already restricted to eligible
// addresses, so the same facts always produce the same suggestions.
func suggestionCandidates(ev suggestionEvaluation) []suggestionCandidate {
	out := []suggestionCandidate{}
	for _, site := range ev.Sites {
		out = append(out, siteSuggestionCandidates(site, ev.At, ev.Ports)...)
	}
	return out
}

// siteSuggestionCandidates applies the threshold rules for one application.
// A spray takes the flood family (tighten a limit if one would solve it, put
// something in front otherwise) instead of an address list, because the
// addresses are too many to list.
func siteSuggestionCandidates(site suggestionSiteFacts, at time.Time, ports []int) []suggestionCandidate {
	out := []suggestionCandidate{}
	if suggestionSpray(site) {
		out = append(out, suggestionFloodCandidate(site, ports, at))
	} else {
		if len(site.Peers) > 0 {
			out = append(out, suggestionAddressCandidate(site, at, ports))
		}
		if site.ConnectionLimitExceeded >= suggestionConnectionLimit {
			out = append(out, suggestionConnectionCandidate(site, at))
		}
	}
	if site.BehindCloudflare && site.DirectVisits >= suggestionDirectVisits {
		out = append(out, suggestionBypassCandidate(site, at))
	}
	return out
}

// suggestionSpray reports whether the traffic is a flood from too many
// addresses to list: many distinct blocked addresses, a volume spread over
// several listed addresses, or a full flood-limiter bucket map.
func suggestionSpray(site suggestionSiteFacts) bool {
	if site.FloodCapacityExceeded >= suggestionFloodCapacity || site.BlockedPeers >= suggestionSprayPeers {
		return true
	}
	return site.Blocked >= suggestionSprayBlocked && site.HeavyPeers >= suggestionSprayHeavyPeers
}

// policyFloodEnforced reports whether the assigned policies enforce HTTP flood
// blocking. FloodEnforced summarises every policy assigned to the application;
// the mode and flag check covers a single policy on its own.
func policyFloodEnforced(p *suggestionPolicyFacts) bool {
	return p.FloodEnforced || (p.Mode == "block" && p.FloodEnabled)
}

// policyConnectionEnforced reports whether the assigned policies enforce their
// connection limits (the policy mode decides whether an enabled limit refuses
// or only records overage).
func policyConnectionEnforced(p *suggestionPolicyFacts) bool {
	return p.ConnectionEnforced || (p.Mode == "block" && p.ConnectionLimits != nil && p.ConnectionLimits.Enabled)
}

// suggestionEvidenceFor builds the evidence block from the numbers and the
// one untrusted request example.
func suggestionEvidenceFor(site suggestionSiteFacts, example *suggestionRequestExample) suggestionEvidence {
	ev := suggestionEvidence{
		TopBlockKind:            site.TopBlockKind,
		WindowMinutes:           suggestionWindowMinutes,
		BlockedRequests:         site.Blocked,
		Addresses:               site.BlockedPeers,
		ConnectionLimitRequests: site.ConnectionLimitExceeded,
		FloodCapacityRequests:   site.FloodCapacityExceeded,
		DirectRequests:          site.DirectVisits,
		TrafficDataIsUntrusted:  true,
	}
	if example != nil {
		untrusted := *example
		untrusted.Untrusted = true
		ev.RequestExamples = []suggestionRequestExample{untrusted}
	}
	return ev
}

// suggestionActivityLink links to the Activity page filtered to this
// application's blocked requests, optionally from one address.
func suggestionActivityLink(site int64, client string) string {
	values := url.Values{}
	values.Set("site_id", strconv.FormatInt(site, 10))
	values.Set("blocked", "true")
	if client != "" {
		values.Set("client_ip", client)
	}
	return "#activity?" + values.Encode()
}

// suggestionAddressCandidate builds the firewall or Cloudflare suggestion for
// a few addresses that keep being refused.
func suggestionAddressCandidate(site suggestionSiteFacts, at time.Time, ports []int) suggestionCandidate {
	end := at.Add(suggestionSuggestedEnd)
	addresses := make([]string, 0, len(site.Peers))
	detail := make([]suggestionAddressDetail, 0, len(site.Peers))
	var total int64
	var first, last time.Time
	for _, peer := range site.Peers {
		if first.IsZero() || peer.FirstSeen.Before(first) {
			first = peer.FirstSeen
		}
		if peer.LastSeen.After(last) {
			last = peer.LastSeen
		}
		total += peer.Blocked
		addresses = append(addresses, peer.Address)
		detail = append(detail, suggestionAddressDetail{Address: peer.Address, BlockedRequests: peer.Blocked, FirstSeen: peer.FirstSeen, LastSeen: peer.LastSeen, Activity: suggestionActivityLink(site.SiteID, peer.Address)})
	}
	count := suggestionAddressCount(int64(len(addresses)))
	joined := strings.Join(addresses, ", ")
	details := suggestionAddressDetails{Addresses: addresses, AddressDetail: detail, Ports: ports, SuggestedEndTime: end, Activity: suggestionActivityLink(site.SiteID, "")}
	text := suggestionAddressTexts(site, suggestionAddressTextCount{count: count, joined: joined, total: total, first: first, end: end})
	return suggestionCandidate{
		SiteID: site.SiteID, Type: text.kind, Severity: suggestionSeverityWarning,
		Cause: "addresses:" + strings.Join(addresses, ","),
		Title: text.title, Summary: text.summary, Action: text.action,
		Details:   details,
		Evidence:  suggestionEvidenceFor(site, site.BlockedExample),
		FirstSeen: first, LastSeen: last,
	}
}

// suggestionAddressTextCount is the copy and counts the address suggestion
// text names.
type suggestionAddressTextCount struct {
	count, joined string
	total         int64
	first, end    time.Time
}

// suggestionAddressCopy is the server-authored text of one address suggestion.
type suggestionAddressCopy struct {
	kind, title, summary, action string
}

// suggestionAddressTexts returns the type and server-authored text of the
// address suggestion: block at the owner's firewall, or at Cloudflare when
// the application already sits behind Cloudflare. An application already
// selected into the configured Cloudflare edge connection is told to block
// the addresses there and is never asked to turn on the connection it
// already has (#1045).
func suggestionAddressTexts(site suggestionSiteFacts, c suggestionAddressTextCount) suggestionAddressCopy {
	if site.BehindCloudflare {
		if site.CloudflareConnected {
			return suggestionAddressCopy{
				kind:    suggestionTypeCloudflareConnection,
				title:   "Block these addresses at Cloudflare",
				summary: fmt.Sprintf("Aegis refuses requests from %s for %s, which is behind Cloudflare and already selected into your Cloudflare connection: %d blocked requests since %s.", c.count, site.SiteName, c.total, suggestionTime(c.first)),
				action:  fmt.Sprintf("Add %s to a Cloudflare block rule for this application until %s. Aegis keeps refusing them meanwhile.", c.joined, suggestionTime(c.end)),
			}
		}
		return suggestionAddressCopy{
			kind:    suggestionTypeCloudflareConnection,
			title:   "Turn on the Cloudflare connection",
			summary: fmt.Sprintf("Aegis refuses requests from %s for %s, which is behind Cloudflare: %d blocked requests since %s.", c.count, site.SiteName, c.total, suggestionTime(c.first)),
			action:  fmt.Sprintf("Add %s to a Cloudflare block rule for this application, or turn on the Cloudflare connection so Aegis sends its blocks to Cloudflare, until %s. Aegis keeps refusing them meanwhile.", c.joined, suggestionTime(c.end)),
		}
	}
	return suggestionAddressCopy{
		kind:    suggestionTypeBlockAtFirewall,
		title:   "Block these addresses at your firewall",
		summary: fmt.Sprintf("Aegis refuses requests from %s for %s: %d blocked requests since %s.", c.count, site.SiteName, c.total, suggestionTime(c.first)),
		action:  fmt.Sprintf("Add %s to the blocklist on your firewall or router until %s. Aegis keeps refusing them meanwhile.", c.joined, suggestionTime(c.end)),
	}
}

// suggestionFloodCandidate picks between tightening a limit in Aegis and
// putting something in front of it: a setting here that would solve the
// flood comes first.
func suggestionFloodCandidate(site suggestionSiteFacts, ports []int, at time.Time) suggestionCandidate {
	if site.Policy != nil {
		if policyFloodEnforced(site.Policy) {
			return suggestionPutInFront(site, "http_flood", ports, at)
		}
		return suggestionFloodTighten(site, at)
	}
	if site.ProtectionMode == "block" {
		return suggestionPutInFront(site, "http_flood", ports, at)
	}
	return suggestionProtectionFloodTighten(site, at)
}

// suggestionConnectionCandidate picks between enforcing the policy's
// connection limits and putting something in front when they already are.
func suggestionConnectionCandidate(site suggestionSiteFacts, at time.Time) suggestionCandidate {
	if site.Policy != nil && !policyConnectionEnforced(site.Policy) {
		return suggestionConnectionTighten(site, at)
	}
	return suggestionPutInFront(site, "connection_limits", nil, at)
}

// suggestionPutInFront names the traffic that is too much for Aegis to keep
// refusing one address at a time.
func suggestionPutInFront(site suggestionSiteFacts, cause string, ports []int, at time.Time) suggestionCandidate {
	first, last := suggestionWindowBounds(site, at)
	details := suggestionPutInFrontDetails{
		BlockedRequests: site.Blocked, Addresses: site.BlockedPeers,
		ConnectionLimitRequests: site.ConnectionLimitExceeded,
		Ports:                   ports, WindowMinutes: suggestionWindowMinutes, Activity: suggestionActivityLink(site.SiteID, ""),
	}
	summary, action := suggestionPutInFrontTexts(site, cause, first)
	return suggestionCandidate{
		SiteID: site.SiteID, Type: suggestionTypePutInFront, Severity: suggestionSeverityCritical,
		Cause: cause, Title: "Put something in front of Aegis", Summary: summary, Action: action,
		Details: details, Evidence: suggestionEvidenceFor(site, site.BlockedExample),
		FirstSeen: first, LastSeen: last,
	}
}

// suggestionPutInFrontTexts returns the summary and action for a flood or a
// reached connection limit that Aegis already enforces.
func suggestionPutInFrontTexts(site suggestionSiteFacts, cause string, first time.Time) (summary, action string) {
	if cause == "connection_limits" {
		return fmt.Sprintf("Aegis refused %d requests for %s at its connection limit since %s; the limit is already enforced.", site.ConnectionLimitExceeded, site.SiteName, suggestionTime(first)),
			fmt.Sprintf("Put a reverse proxy or content delivery service in front of %s, or ask your hosting provider or internet provider for filtering. Aegis keeps refusing the traffic meanwhile.", site.SiteName)
	}
	return fmt.Sprintf("Aegis refused %d requests from %s for %s since %s; there are too many addresses to list.", site.Blocked, suggestionAddressCount(site.BlockedPeers), site.SiteName, suggestionTime(first)),
		fmt.Sprintf("Put a reverse proxy or content delivery service in front of %s, or ask your hosting provider or internet provider for filtering. HTTP flood blocking is already enforced for this application, and Aegis keeps refusing the traffic meanwhile.", site.SiteName)
}

// suggestionFloodTighten prepares a policy change that turns on HTTP flood
// blocking with the policy's own rates (or the defaults when they are unset).
func suggestionFloodTighten(site suggestionSiteFacts, at time.Time) suggestionCandidate {
	p := site.Policy
	rps, burst, siteRPS, siteBurst := p.RequestsPerSecond, p.Burst, p.SiteRequestsPerSecond, p.SiteBurst
	if rps < 1 {
		rps = defaultProtection().RequestsPerSecond
	}
	if burst < rps {
		burst = defaultProtection().Burst
		if burst < rps {
			burst = rps
		}
	}
	if siteRPS < 1 {
		siteRPS = defaultProtection().SiteRequestsPerSecond
	}
	if siteBurst < siteRPS {
		siteBurst = defaultProtection().SiteBurst
		if siteBurst < siteRPS {
			siteBurst = siteRPS
		}
	}
	patch := map[string]any{"flood_enabled": true, "mode": "block", "requests_per_second": rps, "burst": burst, "site_requests_per_second": siteRPS, "site_burst": siteBurst}
	return suggestionTightenCandidate(site, at, "http_flood", patch, fmt.Sprintf("it turns HTTP flood blocking on in block mode with %d requests per second and a burst of %d per client.", rps, burst))
}

// suggestionConnectionTighten prepares a policy change that enables and
// enforces the policy's connection limits.
func suggestionConnectionTighten(site suggestionSiteFacts, at time.Time) suggestionCandidate {
	p := site.Policy
	limits := map[string]any{"enabled": true, "max_concurrent": 100, "max_per_client": 10, "max_duration_seconds": 900, "idle_timeout_seconds": 60}
	if p.ConnectionLimits != nil {
		if p.ConnectionLimits.MaxConcurrent > 0 {
			limits["max_concurrent"] = p.ConnectionLimits.MaxConcurrent
		}
		if p.ConnectionLimits.MaxPerClient > 0 {
			limits["max_per_client"] = p.ConnectionLimits.MaxPerClient
		}
		if p.ConnectionLimits.MaxDurationSeconds > 0 {
			limits["max_duration_seconds"] = p.ConnectionLimits.MaxDurationSeconds
		}
		if p.ConnectionLimits.IdleTimeoutSeconds > 0 {
			limits["idle_timeout_seconds"] = p.ConnectionLimits.IdleTimeoutSeconds
		}
	}
	patch := map[string]any{"connection_limits": limits}
	if p.Mode != "block" {
		patch["mode"] = "block"
	}
	return suggestionTightenCandidate(site, at, "connection_limits", patch, fmt.Sprintf("it enforces the policy's connection limits in block mode with %d concurrent requests (%d per client), a duration limit of %d seconds and an idle limit of %d seconds.", limits["max_concurrent"], limits["max_per_client"], limits["max_duration_seconds"], limits["idle_timeout_seconds"]))
}

// suggestionProtectionFloodTighten prepares a change to the application's
// protection settings for an application with no assigned policy.
func suggestionProtectionFloodTighten(site suggestionSiteFacts, at time.Time) suggestionCandidate {
	settings := defaultProtection()
	if len(site.ProtectionSettings) > 0 {
		if e := json.Unmarshal(site.ProtectionSettings, &settings); e != nil {
			return suggestionPutInFront(site, "http_flood", nil, at)
		}
	}
	if site.ProtectionRequestsPerSecond > 0 {
		settings.RequestsPerSecond = site.ProtectionRequestsPerSecond
	}
	if site.ProtectionBurst >= settings.RequestsPerSecond {
		settings.Burst = site.ProtectionBurst
	}
	if site.ProtectionSiteRequestsPerSec > 0 {
		settings.SiteRequestsPerSecond = site.ProtectionSiteRequestsPerSec
	}
	if site.ProtectionSiteBurst >= settings.SiteRequestsPerSecond {
		settings.SiteBurst = site.ProtectionSiteBurst
	}
	settings.Mode = "block"
	raw, e := json.Marshal(settings)
	if e != nil {
		return suggestionPutInFront(site, "http_flood", nil, at)
	}
	first, last := suggestionWindowBounds(site, at)
	details := suggestionTightenDetails{
		Kind:         "http_flood",
		Change:       suggestionChange{Method: "PUT", Path: fmt.Sprintf("/api/protection-settings/%d", site.SiteID), Input: raw},
		SimulateTool: "simulate_rule_impact",
		Observed:     suggestionObserved(site),
		Activity:     suggestionActivityLink(site.SiteID, ""),
	}
	return suggestionCandidate{
		SiteID: site.SiteID, Type: suggestionTypeTightenLimit, Severity: suggestionSeverityWarning,
		Cause: "http_flood", Title: "Tighten a limit in Aegis",
		Summary: fmt.Sprintf("Aegis refused %d requests from %s for %s since %s while HTTP flood protection is %s.", site.Blocked, suggestionAddressCount(site.BlockedPeers), site.SiteName, suggestionTime(first), suggestionModeText(site.ProtectionMode)),
		Action:  fmt.Sprintf("Simulate the prepared change to %s's protection settings first, then save it: it turns HTTP flood protection on in block mode with %d requests per second and a burst of %d per client.", site.SiteName, settings.RequestsPerSecond, settings.Burst),
		Details: details, Evidence: suggestionEvidenceFor(site, site.BlockedExample),
		FirstSeen: first, LastSeen: last,
	}
}

// suggestionTightenCandidate prepares one policy change (the stored spec with
// the patched fields) and the sentence that says what it does.
func suggestionTightenCandidate(site suggestionSiteFacts, at time.Time, cause string, patch map[string]any, effect string) suggestionCandidate {
	p := site.Policy
	spec, e := patchSuggestionSpec(p.Spec, patch)
	if e != nil {
		return suggestionPutInFront(site, cause, nil, at)
	}
	applications := p.Applications
	if len(applications) == 0 {
		applications = json.RawMessage("[]")
	}
	input, e := json.Marshal(map[string]any{"revision": p.Revision, "spec": spec, "applications": applications})
	if e != nil {
		return suggestionPutInFront(site, cause, nil, at)
	}
	first, last := suggestionWindowBounds(site, at)
	details := suggestionTightenDetails{
		Kind: cause, PolicyID: p.ID, PolicyName: p.Name, PolicyRevision: p.Revision,
		Change:       suggestionChange{Method: "PUT", Path: fmt.Sprintf("/api/policies/%d", p.ID), Input: input},
		SimulateTool: "simulate_rule_impact",
		Observed:     suggestionObserved(site),
		Activity:     suggestionActivityLink(site.SiteID, ""),
	}
	summary, action := suggestionTightenTexts(site, cause, first, effect)
	return suggestionCandidate{
		SiteID: site.SiteID, Type: suggestionTypeTightenLimit, Severity: suggestionSeverityWarning,
		Cause: cause, Title: "Tighten a limit in Aegis", Summary: summary, Action: action,
		Details: details, Evidence: suggestionEvidenceFor(site, site.BlockedExample),
		FirstSeen: first, LastSeen: last,
	}
}

// suggestionTightenTexts returns the summary and action of a prepared policy
// limit change.
func suggestionTightenTexts(site suggestionSiteFacts, cause string, first time.Time, effect string) (summary, action string) {
	p := site.Policy
	if cause == "connection_limits" {
		return fmt.Sprintf("Aegis refused %d requests for %s at its connection limit since %s while policy %q does not enforce its connection limits.", site.ConnectionLimitExceeded, site.SiteName, suggestionTime(first), p.Name),
			fmt.Sprintf("Simulate the prepared change to policy %q first, then save it: %s", p.Name, effect)
	}
	return fmt.Sprintf("Aegis refused %d requests from %s for %s since %s while policy %q has HTTP flood protection %s.", site.Blocked, suggestionAddressCount(site.BlockedPeers), site.SiteName, suggestionTime(first), p.Name, suggestionPolicyFloodState(p)),
		fmt.Sprintf("Simulate the prepared change to policy %q first, then save it: %s", p.Name, effect)
}

// suggestionPolicyFloodState names why a policy does not enforce flood
// blocking, for the sentence the operator reads.
func suggestionPolicyFloodState(p *suggestionPolicyFacts) string {
	if !p.FloodEnabled {
		return "off"
	}
	return "in " + p.Mode + " mode"
}

// suggestionModeText names a protection mode in a sentence.
func suggestionModeText(mode string) string {
	if mode == "" || mode == "off" {
		return "off"
	}
	return "in " + mode + " mode"
}

// suggestionObserved is the observed-traffic block carried beside a prepared
// change.
func suggestionObserved(site suggestionSiteFacts) map[string]any {
	return map[string]any{
		"window_minutes":            suggestionWindowMinutes,
		"blocked_requests":          site.Blocked,
		"addresses":                 site.BlockedPeers,
		"connection_limit_requests": site.ConnectionLimitExceeded,
		"flood_capacity_requests":   site.FloodCapacityExceeded,
	}
}

// suggestionBypassCandidate builds the suggestion that an application behind
// Cloudflare is being visited directly.
func suggestionBypassCandidate(site suggestionSiteFacts, at time.Time) suggestionCandidate {
	ranges := make([]string, 0, len(cloudflareProxyPrefixes))
	for _, prefix := range cloudflareProxyPrefixes {
		ranges = append(ranges, prefix.String())
	}
	sort.Strings(ranges)
	first, last := at, at
	if site.DirectExample != nil {
		first, last = site.DirectExample.At, site.DirectExample.At
	}
	details := suggestionBypassDetails{AllowCIDRs: ranges, DirectRequests: site.DirectVisits, WindowMinutes: suggestionWindowMinutes, Activity: suggestionActivityLink(site.SiteID, "")}
	return suggestionCandidate{
		SiteID: site.SiteID, Type: suggestionTypeCloudflareDirect, Severity: suggestionSeverityWarning,
		Cause: "direct_visits", Title: "Someone goes around Cloudflare",
		Summary: fmt.Sprintf("%s is behind Cloudflare, but %d requests reached Aegis directly from outside Cloudflare's addresses since %s.", site.SiteName, site.DirectVisits, suggestionTime(first)),
		Action:  fmt.Sprintf("Allow only Cloudflare's published addresses (allow_cidrs) to reach the server at your firewall, and close the other inbound paths to %s.", site.SiteName),
		Details: details, Evidence: suggestionEvidenceFor(site, site.DirectExample),
		FirstSeen: first, LastSeen: last,
	}
}

// suggestionWindowBounds returns the evidence window's first and last instant
// for one application: the earliest and latest evidence instant the aggregate
// query saw, falling back to the evaluation window when the facts carry none.
func suggestionWindowBounds(site suggestionSiteFacts, at time.Time) (first, last time.Time) {
	first, last = site.WindowFirst, site.WindowLast
	if first.IsZero() {
		first = at.Add(-suggestionWindowMinutes * time.Minute)
	}
	if last.IsZero() {
		last = at
	}
	return first, last
}

// patchSuggestionSpec applies the patched top-level fields to a stored policy
// spec, keeping every other field exactly as stored.
func patchSuggestionSpec(spec json.RawMessage, patch map[string]any) (json.RawMessage, error) {
	var object map[string]json.RawMessage
	if e := json.Unmarshal(spec, &object); e != nil {
		return nil, e
	}
	if object == nil {
		object = map[string]json.RawMessage{}
	}
	for key, value := range patch {
		raw, e := json.Marshal(value)
		if e != nil {
			return nil, e
		}
		object[key] = raw
	}
	return json.Marshal(object)
}
