package app

import (
	"errors"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"sync"
	"time"
)

// compiledDeceptionActions is the validated deception configuration a policy binding
// carries into the request path: its settings plus the divert proxy wired
// from the snapshot's routes.
type compiledDeceptionActions struct {
	Settings     deceptionActionSettings
	DivertTarget *url.URL
	Proxy        *httputil.ReverseProxy
}

// normalizeDeceptionActions compiles the settings for a binding: it applies the
// concurrency-cap defaults and keeps a nil block nil. The per-action
// requirements were validated at policy save; a rule whose action lost its
// settings (a rule edited after the policy was saved) degrades at compile in
// compileScopeBinding, never here.
func normalizeDeceptionActions(s *deceptionActionSettings) *deceptionActionSettings {
	if s == nil {
		return nil
	}
	out := *s
	if out.TarpitMaxConcurrent == 0 {
		out.TarpitMaxConcurrent = defaultTarpitMaxConcurrent
	}
	if out.TarpitMaxPerClient == 0 {
		out.TarpitMaxPerClient = defaultTarpitMaxPerClient
	}
	if out.DivertUpstream == "" && out.DivertSeconds == 0 && out.TarpitSeconds == 0 && out.DecoyBytes == 0 {
		return nil
	}
	return &out
}

// wireDeceptionActions builds each deception-enabled binding's divert proxy from
// the snapshot's routes, so a divert reuses the site's forwarding machinery:
// header settings, bot cookie and application credential stripping, upstream
// TLS configuration and the failure classification of the shared transport.
// Bindings without a divert upstream keep a nil proxy and divert rules
// degrade to a plain block at request time.
func wireDeceptionActions(s *snapshot) {
	sites := map[int64]*route{}
	for _, rt := range s.routes {
		if _, seen := sites[rt.site.ID]; !seen {
			sites[rt.site.ID] = rt
		}
	}
	for site := range s.policyBindings {
		rt := sites[site]
		for n := range s.policyBindings[site] {
			binding := &s.policyBindings[site][n]
			if binding.DeceptionActions == nil || binding.DeceptionActions.DivertTarget == nil {
				continue
			}
			if rt == nil {
				binding.DeceptionActions.DivertTarget = nil
				continue
			}
			headers := HeaderSettings{}
			if rt.site.Headers != nil {
				headers = *rt.site.Headers
			}
			binding.DeceptionActions.Proxy = newSiteProxy(binding.DeceptionActions.DivertTarget, rt.site, headers, nil)
		}
	}
}

const (
	// defaultTarpitMaxConcurrent bounds how many requests one replica holds
	// in a tarpit at once when the policy does not set a tighter cap.
	defaultTarpitMaxConcurrent = 64
	// defaultTarpitMaxPerClient bounds one client's simultaneous tarpits.
	defaultTarpitMaxPerClient = 4
	// tarpitDripInterval paces the bytes a tarpit writes while it holds the
	// request open; with tarpitDripBytes this caps the bytes and write calls
	// a single tarpit can generate over its bounded lifetime.
	tarpitDripInterval = 500 * time.Millisecond
	tarpitDripBytes    = 16
	// maxDivertedClients bounds the sticky divert table: past the cap the
	// sweep drops expired entries and a still-full table serves the divert
	// without remembering it, so the map can never grow without bound.
	maxDivertedClients = 8192
	// decoyPathLimit bounds how much of the probed path a decoy body echoes.
	decoyPathLimit = 512
)

// cachedDeceptionActionSettings copies a binding's deception settings for the
// snapshot cache; the proxy is rebuilt, never serialized.
func cachedDeceptionActionSettings(d *compiledDeceptionActions) *deceptionActionSettings {
	if d == nil {
		return nil
	}
	settings := d.Settings
	return &settings
}

// divertKey identifies one client's sticky diversion: the site and policy
// the divert fired under, and the client's per-client limit identity.
type divertKey struct {
	site, policy int64
	client       netip.Addr
}

// divertIdentity adapts a divert key to the per-client limit identity: the
// client address counts per its /64, so the window follows the client's next
// address there. The divert signal and logs keep the exact address.
func divertIdentity(key divertKey) divertKey {
	key.client = clientLimitAddr(key.client)
	return key
}

// deceptionRuntime carries the deception state the gateway keeps between
// requests: the sticky divert windows and the tarpit concurrency counters.
// It is App-owned (survives snapshot reloads, dies with the process) and its
// zero value is ready to use.
type deceptionRuntime struct {
	mu      sync.Mutex
	diverts map[divertKey]time.Time
	tarpits int
	clients map[netip.Addr]int
}

// diverted reports whether the client's diversion under this site and policy
// is still active, dropping expired entries as it goes.
func (d *deceptionRuntime) diverted(key divertKey, now time.Time) bool {
	key = divertIdentity(key)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.diverts == nil {
		return false
	}
	expiry, active := d.diverts[key]
	if !active {
		return false
	}
	if now.After(expiry) {
		delete(d.diverts, key)
		return false
	}
	return true
}

// markDiverted remembers a client's diversion for the configured window. Past
// the table cap it sweeps expired entries and, if the table is still full,
// skips remembering (the divert still answers this request), keeping the
// table bounded no matter how many clients trip a divert rule.
func (d *deceptionRuntime) markDiverted(key divertKey, window time.Duration, now time.Time) {
	key = divertIdentity(key)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.diverts == nil {
		d.diverts = map[divertKey]time.Time{}
	}
	if len(d.diverts) >= maxDivertedClients {
		for k, expiry := range d.diverts {
			if now.After(expiry) {
				delete(d.diverts, k)
			}
		}
		if len(d.diverts) >= maxDivertedClients {
			return
		}
	}
	d.diverts[key] = now.Add(window)
}

// tarpitBegin admits a request into the tarpit under the acting policy's
// caps: the global concurrent count (shared across the replica, each policy
// bounded by its own cap) and the per-client count. Past either cap it
// returns a nil release and the caller degrades to a plain block, so a
// tarpit can never become a self-inflicted denial of service.
func (d *deceptionRuntime) tarpitBegin(client netip.Addr, maxConcurrent, maxPerClient int) func() {
	// The per-client cap counts the per-client limit identity, so an IPv6
	// sender cannot multiply its share by changing address within its /64.
	client = clientLimitAddr(client)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tarpits >= maxConcurrent {
		return nil
	}
	if d.clients == nil {
		d.clients = map[netip.Addr]int{}
	}
	if d.clients[client] >= maxPerClient {
		return nil
	}
	d.tarpits++
	d.clients[client]++
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.tarpits > 0 {
			d.tarpits--
		}
		if d.clients[client] > 1 {
			d.clients[client]--
		} else {
			delete(d.clients, client)
		}
	}
}

// deceptionActionFor picks the deception response a request's matched rules
// call for: divert outranks tarpit, which outranks decoy, and a matched
// divert returns immediately. Non-deception and unmatched results are
// ignored, so a plain block still wins over nothing.
func deceptionActionFor(results []RuleResult) string {
	pending := ""
	for _, r := range results {
		if r.Result != "matched" {
			continue
		}
		switch r.Action {
		case deceptionDivert:
			return deceptionDivert
		case deceptionTarpit:
			if pending != deceptionTarpit {
				pending = deceptionTarpit
			}
		case deceptionDecoy:
			if pending == "" {
				pending = deceptionDecoy
			}
		}
	}
	return pending
}

// divertTargetFor validates and parses a divert upstream for binding compile.
func divertTargetFor(upstream string) (*url.URL, error) {
	if upstream == "" {
		return nil, nil
	}
	target, e := url.Parse(upstream)
	if e != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") || target.User != nil {
		return nil, errors.New("invalid deception divert upstream")
	}
	return target, nil
}

// deceptionReady reports whether the settings can execute a deception action:
// a divert needs its upstream and window, a tarpit its duration, a decoy its
// byte budget.
func deceptionReady(actions *compiledDeceptionActions, action string) bool {
	if actions == nil {
		return false
	}
	switch action {
	case deceptionDivert:
		return actions.DivertTarget != nil && actions.Settings.DivertSeconds >= 1
	case deceptionTarpit:
		return actions.Settings.TarpitSeconds >= 1
	case deceptionDecoy:
		return actions.Settings.DecoyBytes >= 1
	}
	return false
}

// deceptionReadyFor reports whether the binding's deception settings can
// execute a deception action.
func (b *compiledPolicyBinding) deceptionReadyFor(action string) bool {
	return deceptionReady(b.DeceptionActions, action)
}

func init() {
	registerSnapshotSection(120, "deception actions", snapshotWiringSection(wireDeceptionActions))
}
