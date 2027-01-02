package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// ProtectionSettings holds the per-site protection limits, which are local to each
// replica. No database round trip occurs on the request path.
type ProtectionSettings struct {
	BotChallenge          botChallengeSettings `json:"bot_challenge"`
	TrustedAddresses      addressSelection     `json:"trusted_addresses"`
	FloodExemptAddresses  addressSelection     `json:"flood_exempt_addresses"`
	BotExemptAddresses    addressSelection     `json:"bot_exempt_addresses"`
	Mode                  string               `json:"mode"`
	RequestsPerSecond     int                  `json:"requests_per_second"`
	Burst                 int                  `json:"burst"`
	SiteRequestsPerSecond int                  `json:"site_requests_per_second"`
	SiteBurst             int                  `json:"site_burst"`
	BotMode               string               `json:"bot_mode"`
	BlockEmptyUA          bool                 `json:"block_empty_user_agent"`
	// ClientFingerprinting opts this application into TLS client
	// fingerprinting (phase 1: identity only, no reputation). It is a
	// site-level privacy decision: policies inherit it and cannot enable or
	// disable it.
	ClientFingerprinting bool `json:"client_fingerprinting"`
	// ClientRisk is the stage 2 client risk score (docs/client-risk-scoring.md):
	// observe-only, contributing signals from what per-request decisions already
	// record. Absence means off.
	ClientRisk *clientRiskSettings `json:"client_risk,omitempty"`
	// FieldLearning is the stage-1 declaration learning mode (#326):
	// observe records field shapes for allowed requests; absence means off.
	FieldLearning *fieldLearningSettings `json:"field_learning,omitempty"`
	// BotIntelligence is the stage 2 bot intelligence option (#366): per
	// signal group operator controls for session behaviour, endpoint
	// sequences and the own-observation bot reputation; absence means off.
	BotIntelligence  *botIntelligenceSettings `json:"bot_intelligence,omitempty"`
	TrustedProxies   []string                 `json:"trusted_proxies"`
	ClientIPHeader   string                   `json:"client_ip_header"`
	FloodExemptCIDRs []string                 `json:"flood_exempt_cidrs"`
	BotExemptCIDRs   []string                 `json:"bot_exempt_cidrs"`
}
type protectionPolicy struct {
	connectionLimits *connectionLimitSettings
	connectionMode   string
	websocket        *compiledWebsocket
	network          *networkAccessPolicy
	budgetScope      int64
	botFingerprint   string
	endpoints        []compiledEndpointRate
	traps            []compiledTrap
	decoy            compiledDecoy
	// underAttack marks the per-request effective copy while the application's
	// Under attack switch is active. It never survives on a saved or compiled
	// policy.
	underAttack   bool
	robots        *compiledRobots
	hiddenLink    *compiledHiddenLink
	honeypotField *compiledHoneypotField
	ProtectionSettings
	trusted                []netip.Prefix
	floodExempt, botExempt []netip.Prefix
}

func defaultProtection() ProtectionSettings {
	return ProtectionSettings{Mode: "off", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, BotMode: "off", TrustedProxies: []string{}, ClientIPHeader: "x-forwarded-for", FloodExemptCIDRs: []string{}, BotExemptCIDRs: []string{}}
}

// protectionModeProblems names every invalid protection mode in one refusal.
func protectionModeProblems(s ProtectionSettings) []refusalProblem {
	problems := []refusalProblem{}
	if s.Mode != "off" && s.Mode != "observe" && s.Mode != "block" {
		problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: "mode", Received: s.Mode, Allowed: []string{"off", "observe", "block"}, Hint: "set mode to off, observe or block"})
	}
	if s.BotMode != "off" && s.BotMode != "observe" && s.BotMode != "block" {
		problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: "bot_mode", Received: s.BotMode, Allowed: []string{"off", "observe", "block"}, Hint: "set bot_mode to off, observe or block"})
	}
	return problems
}

// protectionBudgetProblems names every out-of-range rate or burst in one
// refusal.
func protectionBudgetProblems(s ProtectionSettings) []refusalProblem {
	problems := []refusalProblem{}
	if s.RequestsPerSecond < 1 || s.RequestsPerSecond > 100000 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "requests_per_second", Received: s.RequestsPerSecond, Limit: rangeLimit(1, 100000), Hint: "use 1–100000"})
	}
	if s.Burst < s.RequestsPerSecond || s.Burst > 1000000 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "burst", Received: s.Burst, Limit: rangeLimit(s.RequestsPerSecond, 1000000), Hint: "set burst at least requests_per_second and at most 1000000"})
	}
	if s.SiteRequestsPerSecond < 1 || s.SiteRequestsPerSecond > 1000000 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "site_requests_per_second", Received: s.SiteRequestsPerSecond, Limit: rangeLimit(1, 1000000), Hint: "use 1–1000000"})
	}
	if s.SiteBurst < s.SiteRequestsPerSecond || s.SiteBurst > 2000000 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "site_burst", Received: s.SiteBurst, Limit: rangeLimit(s.SiteRequestsPerSecond, 2000000), Hint: "set site_burst at least site_requests_per_second and at most 2000000"})
	}
	return problems
}

func compileProtection(s ProtectionSettings) (*protectionPolicy, error) {
	if problems := protectionModeProblems(s); len(problems) > 0 {
		return nil, refused("mode must be off, observe or block", problems...)
	}
	if problems := protectionBudgetProblems(s); len(problems) > 0 {
		return nil, refused("provide positive limits and bursts at least as large as the requests per second limit", problems...)
	}
	s.ClientIPHeader = strings.ToLower(strings.TrimSpace(s.ClientIPHeader))
	if s.ClientIPHeader == "" {
		s.ClientIPHeader = "x-forwarded-for"
	}
	switch s.ClientIPHeader {
	case "x-forwarded-for", "x-real-ip", "cf-connecting-ip":
	default:
		return nil, refused("client_ip_header must be x-forwarded-for, x-real-ip or cf-connecting-ip", refusalProblem{Code: codeInvalidValue, Field: "client_ip_header", Received: s.ClientIPHeader, Allowed: []string{"x-forwarded-for", "x-real-ip", "cf-connecting-ip"}, Hint: "choose one supported client address header, or clear trusted proxies"})
	}
	var err error
	s.BotChallenge, err = normalizeBotChallenge(s.BotChallenge)
	if err != nil {
		return nil, err
	}
	if s.ClientRisk, err = normalizeClientRisk(s.ClientRisk); err != nil {
		return nil, err
	}
	if s.FieldLearning, err = normalizeFieldLearning(s.FieldLearning); err != nil {
		return nil, err
	}
	if s.BotIntelligence, err = normalizeBotIntelligence(s.BotIntelligence); err != nil {
		return nil, err
	}
	p := &protectionPolicy{ProtectionSettings: s}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	p.botFingerprint = hash(string(raw))
	for _, list := range []struct {
		raw        []string
		target     *[]netip.Prefix
		normalized *[]string
		limit      int
		label      string
		field      string
	}{
		{s.TrustedProxies, &p.trusted, &p.TrustedProxies, 32, "trusted proxies", "trusted_proxies"},
		{s.FloodExemptCIDRs, &p.floodExempt, &p.FloodExemptCIDRs, 128, "HTTP flood exemptions", "flood_exempt_cidrs"},
		{s.BotExemptCIDRs, &p.botExempt, &p.BotExemptCIDRs, 128, "bot exemptions", "bot_exempt_cidrs"},
	} {
		if len(list.raw) > list.limit {
			return nil, refused(list.label+" exceeds its entry limit", refusalProblem{Code: codeTooMany, Field: list.field, Received: len(list.raw), Limit: maxLimit(list.limit, "entries"), Hint: "list at most " + strconv.Itoa(list.limit) + " entries"})
		}
		*list.normalized = []string{}
		seen := map[netip.Prefix]bool{}
		for _, raw := range list.raw {
			prefix, e := netip.ParsePrefix(strings.TrimSpace(raw))
			if e != nil {
				ip, err := netip.ParseAddr(strings.TrimSpace(raw))
				if err != nil || ip.Zone() != "" {
					return nil, refused(list.label+" requires valid IP addresses or CIDRs", refusalProblem{Code: codeInvalidValue, Field: list.field, Received: raw, Hint: "use valid IP addresses or CIDRs without zones"})
				}
				ip = ip.Unmap()
				prefix = netip.PrefixFrom(ip, ip.BitLen())
			}
			if prefix.Addr().Is4In6() {
				if prefix.Bits() < 96 {
					return nil, refused("mapped IPv4 CIDRs require at least a /96 prefix", refusalProblem{Code: codeOutOfRange, Field: list.field, Received: raw, Limit: rangeLimit(96, 128), Hint: "use an unmapped IPv4 CIDR or at least a /96"})
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			if prefix.Bits() == 0 {
				return nil, refused(list.label+" cannot include all addresses; use Off to disable a component", refusalProblem{Code: codeInvalidValue, Field: list.field, Received: raw, Hint: "remove the all-address /0 entry and use Off to disable the component"})
			}
			prefix = prefix.Masked()
			if seen[prefix] {
				continue
			}
			seen[prefix] = true
			*list.target = append(*list.target, prefix)
			*list.normalized = append(*list.normalized, prefix.String())
		}
	}

	return p, nil
}
func matchesCIDRs(prefixes []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, prefix := range prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
func (p *protectionPolicy) trusts(ip netip.Addr) bool { return p != nil && matchesCIDRs(p.trusted, ip) }
func (p *protectionPolicy) exemptions(ip netip.Addr) []string {
	out := []string{}
	if p != nil {
		if p.Mode != "off" && matchesCIDRs(p.floodExempt, ip) {
			out = append(out, "http_flood")
		}
		if p.BotMode != "off" && matchesCIDRs(p.botExempt, ip) {
			out = append(out, "anti_bot")
		}
	}
	return out
}

// forwardedProtoTrusted reports whether X-Forwarded-Proto counts on this
// request. The header is written by the last HTTP-speaking hop toward the
// client, so it is honoured only when that hop is a trusted proxy: the
// transport peer when the connection carried no PROXY protocol header, or a
// PROXY protocol claim whose own address is a trusted proxy (the chained shape,
// where resolution continues into the client-address header). A claim that
// supplied the client address, or named none, came through a TCP load balancer
// that forwards HTTP bytes untouched and cannot write headers, so the client
// wrote any X-Forwarded-Proto on that connection and it is not read.
func (p *protectionPolicy) forwardedProtoTrusted(r *http.Request) bool {
	if !p.trusts(transportPeer(r)) {
		return false
	}
	claim := proxyProtocolClaimOf(r)
	if !claim.parsed {
		return true
	}
	return claim.addr.IsValid() && p.trusts(claim.addr)
}

func (p *protectionPolicy) forwardedProto(r *http.Request) string {
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	if p.forwardedProtoTrusted(r) && len(r.Header.Values("X-Forwarded-Proto")) == 1 {
		v := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
		if v == "http" || v == "https" {
			proto = v
		}
	}
	return proto
}
func (p *protectionPolicy) clientIP(r *http.Request) netip.Addr {
	ip, _ := p.resolveClientIP(r)
	return ip
}

// transportPeer is the direct connection peer of a request, never a header.
func transportPeer(r *http.Request) netip.Addr {
	host := remotePeerHost(r.RemoteAddr)
	peer, e := netip.ParseAddr(host)
	if e != nil {
		return netip.Addr{}
	}
	return peer.Unmap()
}

// resolveClientIP returns the client address and whether it came from a
// configured trusted source. The transport peer is the client unless it is in
// the trusted-proxy set; then the next hop toward the client comes from a
// PROXY protocol header on the connection (when the listener supplied one) and
// from the one configured client-address header, one hop at a time, stopping
// at the first untrusted address. A PROXY protocol header that named no client
// address (v1 UNKNOWN, v2 LOCAL, v2 AF_UNSPEC) also ends at the transport
// peer: the load balancer forwards HTTP bytes untouched, so a forwarding
// header on that connection was written by the client and is never read. A
// missing, malformed or oversized chain, like an addressless PROXY protocol
// header, resolves to the transport peer with reliable=false, which keeps the
// request ineligible for CIDR exemptions.
func (p *protectionPolicy) resolveClientIP(r *http.Request) (netip.Addr, bool) {
	peer := transportPeer(r)
	if !p.trusts(peer) {
		return peer, peer.IsValid()
	}
	ip := peer
	if claim := proxyProtocolClaimOf(r); claim.parsed {
		if !claim.addr.IsValid() {
			return peer, false
		}
		ip = claim.addr
	}
	if !p.trusts(ip) {
		return ip, true
	}
	if p.clientHeader() == "x-forwarded-for" {
		return p.walkForwardedFor(r, peer, ip)
	}
	return p.singleClientHeader(r, peer)
}

func (p *protectionPolicy) clientHeader() string {
	if p.ClientIPHeader != "" {
		return p.ClientIPHeader
	}
	return "x-forwarded-for"
}

// walkForwardedFor walks the configured X-Forwarded-For chain right to left
// from the trusted hop toward the client and stops at the first untrusted
// address, so a forged prefix can never become the identity.
func (p *protectionPolicy) walkForwardedFor(r *http.Request, peer, ip netip.Addr) (netip.Addr, bool) {
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		// A trusted PROXY protocol hop still supplied a usable client address.
		if ip != peer {
			return ip, true
		}
		return peer, false
	}
	parts := strings.Split(strings.Join(values, ","), ",")
	if len(parts) > 32 {
		return peer, false
	}
	for n := len(parts) - 1; n >= 0 && p.trusts(ip); n-- {
		next, e := netip.ParseAddr(strings.TrimSpace(parts[n]))
		if e != nil || next.Zone() != "" {
			return peer, false
		}
		ip = next.Unmap()
	}
	return ip, true
}

// singleClientHeader reads a header that carries exactly one address
// (x-real-ip, cf-connecting-ip): one value, one valid address, from the
// trusted peer only.
func (p *protectionPolicy) singleClientHeader(r *http.Request, peer netip.Addr) (netip.Addr, bool) {
	values := r.Header.Values(p.clientHeader())
	if len(values) != 1 {
		return peer, false
	}
	ip, e := netip.ParseAddr(strings.TrimSpace(values[0]))
	if e != nil || ip.Zone() != "" {
		return peer, false
	}
	return ip.Unmap(), true
}

type rateKey struct {
	site int64
	ip   string
}
type rateBucket struct {
	tokens      float64
	at          time.Time
	rate, burst int
}
type floodLimiter struct {
	mu      sync.Mutex
	buckets map[rateKey]rateBucket
	cleaned time.Time
}

func (l *floodLimiter) allow(key rateKey, rate, burst int, now time.Time) (allowed bool, saturated bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[rateKey]rateBucket{}
	}
	if now.Sub(l.cleaned) > time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.at) > max(5*time.Minute, time.Duration(float64(b.burst)/float64(b.rate)*float64(time.Second))) {
				delete(l.buckets, k)
			}
		}
		l.cleaned = now
	}
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= 100000 {
			// Admit-and-report: during an IP-spray event the map is pinned at
			// the cap, and rejecting every first-time client as if it had
			// exhausted its budget is worse than letting one unmetered
			// request pass. The caller surfaces flood_capacity_exceeded so the
			// event stays visible instead of masquerading as mass rate
			// limiting.
			return true, true
		}
		b = rateBucket{tokens: float64(burst), at: now, rate: rate, burst: burst}
	}
	if b.rate != rate || b.burst != burst {
		b = rateBucket{tokens: float64(burst), at: now, rate: rate, burst: burst}
	}
	elapsed := now.Sub(b.at).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	b.tokens = min(float64(burst), b.tokens+elapsed*float64(rate))
	b.at = now
	allowed = b.tokens >= 1
	if allowed {
		b.tokens--
	}
	l.buckets[key] = b
	return allowed, false
}
func (a *App) protectResolved(p *protectionPolicy, site int64, r *http.Request, ip netip.Addr, now time.Time, reliable bool) ([]string, bool, int) {
	signals := []string{}
	blocked := false
	status := http.StatusForbidden
	if p == nil {
		return signals, false, status
	}
	if (p.Mode != "off" || p.underAttack) && (!reliable || !matchesCIDRs(p.floodExempt, ip)) {
		budgetPrefix := ""
		if p.budgetScope != 0 {
			budgetPrefix = "policy:" + strconv.FormatInt(p.budgetScope, 10) + ":"
		}
		// Limits are charged narrowest first, in groups: the client's own
		// budgets (address and a per-client endpoint override) form one
		// group and are charged together, then the fingerprint budget,
		// then a site-wide endpoint override, then the application-wide
		// budget. A group that refuses the request stops every broader
		// group from being charged, so a refusal never draws on budgets
		// wider than the one that refused it.
		// The client's own budgets are keyed on the per-client limit
		// identity (clientLimitKey), not the exact address: an IPv6
		// sender can use any address in its /64, so per-address state
		// would count one sender as many clients.
		clientKey := clientLimitKey(ip)
		limits := []rateLimit{{rateKey{site, budgetPrefix + clientKey}, p.RequestsPerSecond, p.Burst, rateGroupClient}}
		// A matching endpoint override adds one more budget underneath the
		// client and site budgets: first matching pattern wins, keyed by
		// client for per-client scope or by site for site-wide scope. The
		// override can only tighten enforcement, never widen it.
		rule, endpointMatched := p.matchEndpoint(r.URL.Path)
		endpointIndex := -1
		if endpointMatched && !rule.SiteWide {
			limits = append(limits, rateLimit{rateKey{site, budgetPrefix + clientKey + "|ep" + strconv.Itoa(rule.Index)}, rule.Rate, rule.Burst, rateGroupClient})
			endpointIndex = len(limits) - 1
		}
		// A site that opted into client fingerprinting adds one more shared
		// budget keyed by the install-key HMAC of the connection's JA4 TLS
		// fingerprint (injected into the request context by Public): the same
		// client stack consumes one bucket regardless of source IP, catching
		// IP-rotating floods. It uses the same rate and burst as the
		// per-client budget, so it can never tighten beyond what the operator
		// already chose per client. Absent fingerprints (plain HTTP, or a
		// handshake that could not be parsed) degrade to the IP-keyed budgets
		// alone.
		fingerprint := ""
		if value, ok := r.Context().Value(clientFingerprintKey{}).(string); ok {
			fingerprint = value
		}
		fingerprintIndex := -1
		if fingerprint != "" {
			limits = append(limits, rateLimit{rateKey{site, budgetPrefix + "fp:" + fingerprint}, p.RequestsPerSecond, p.Burst, rateGroupFingerprint})
			fingerprintIndex = len(limits) - 1
		}
		if endpointMatched && rule.SiteWide {
			limits = append(limits, rateLimit{rateKey{site, budgetPrefix + "*|ep" + strconv.Itoa(rule.Index)}, rule.Rate, rule.Burst, rateGroupSiteEndpoint})
			endpointIndex = len(limits) - 1
		}
		limits = append(limits, rateLimit{rateKey{site, budgetPrefix + "*"}, p.SiteRequestsPerSecond, p.SiteBurst, rateGroupApplication})
		var decisions [4]bool
		saturated, err := takeRateState(r.Context(), rateStateCall{client: clientWorkKey(site, clientKey), local: &a.flood, limits: limits, out: decisions[:]}, now)
		client, total, endpoint, identified := true, true, true, true
		if err != nil {
			signals = append(signals, "rate_state_unavailable")
			if p.Mode == "block" || p.underAttack {
				return signals, true, http.StatusServiceUnavailable
			}
		} else {
			client, total = decisions[0], decisions[len(limits)-1]
			if endpointIndex >= 0 {
				endpoint = decisions[endpointIndex]
			}
			if fingerprintIndex >= 0 {
				identified = decisions[fingerprintIndex] //nolint:gosec // G602: limits has at most four entries (client, one endpoint override, fingerprint, application), so the index is in range
			}
		}
		if saturated {
			// The local limiter's bucket map is full: new clients are admitted
			// unmetered instead of being denied like rate violators, and the
			// event is signalled so an IP-spray stays visible.
			signals = append(signals, "flood_capacity_exceeded")
		}
		if !client {
			signals = append(signals, "client_rate")
		}
		if !total {
			signals = append(signals, "application_rate")
		}
		if !endpoint {
			signals = append(signals, "endpoint_rate")
		}
		if !identified {
			signals = append(signals, "fingerprint_rate")
		}
		if (!client || !total || !endpoint || !identified) && (p.Mode == "block" || p.underAttack) {
			blocked = true
			status = http.StatusTooManyRequests
			if p.underAttack {
				signals = append(signals, underAttackSignalRate)
			}
		}
	}
	if p.BotMode != "off" && !p.BotChallenge.Enabled && (!reliable || !matchesCIDRs(p.botExempt, ip)) {
		if bot := legacyBotSignal(p, r); bot != "" {
			signals = append(signals, bot)
			if p.BotMode == "block" {
				blocked = true
			}
		}
	}
	return signals, blocked, status
}

// legacyBotSignal names the user-agent bot signal the protection layer
// records when the challenge flow is off. The live path and the request
// explanation both read this one list.
func legacyBotSignal(p *protectionPolicy, r *http.Request) string {
	ua := strings.ToLower(r.UserAgent())
	for _, v := range []string{"sqlmap", "nikto", "nuclei", "masscan", "zgrab", "headlesschrome", "phantomjs"} {
		if strings.Contains(ua, v) {
			return "automation_user_agent"
		}
	}
	if ua == "" && p.BlockEmptyUA {
		return "empty_user_agent"
	}
	return ""
}
func (a *App) loadProtection(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return e
	}
	s.protection = map[int64]*protectionPolicy{}
	rows, e := tx.Query(ctx, "SELECT site_id,settings FROM protection_settings")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw []byte
		if e = rows.Scan(&id, &raw); e != nil {
			return e
		}
		var p ProtectionSettings
		if e = json.Unmarshal(raw, &p); e != nil {
			return e
		}
		p, e = catalog.protection(p)
		if e != nil {
			return e
		}
		compiled, e := compileProtection(p)
		if e != nil {
			return e
		}
		s.protection[id] = compiled
	}
	return rows.Err()
}
func (a *App) saveProtection(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var p ProtectionSettings
	if e = decode(w, r, &p); e != nil {
		return e
	}
	compiled, e := compileProtection(p)
	if e != nil {
		return e
	}
	p = compiled.ProtectionSettings
	raw, marshalErr := json.Marshal(p)
	if marshalErr != nil {
		return marshalErr
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var exists bool
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", id).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			return refusedAt(404, "application not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list applications to find a current application id"})
		}
		if _, e := tx.Exec(ctx, "INSERT INTO protection_settings(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", id, raw); e != nil {
			return e
		}
		if e := validateAddressConsumers(ctx, tx); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "protection.saved", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, p)
	return nil
}

func init() { registerSnapshotSection(50, "protection", (*App).loadProtection) }
