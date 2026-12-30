package app

import (
	"net"
	"net/http"
	"net/netip"
	"time"
)

// earlyRequest carries the fields of one request answered before it matched
// an application. A request answered before HTTP parsing (the framing guard)
// sets r to nil and supplies the already verified host, method, peer and
// client address directly.
type earlyRequest struct {
	r         *http.Request
	at        time.Time
	started   time.Time
	status    int
	source    string
	signal    string
	requestID string
	listener  string
	host      string
	method    string
	peer      string
	clientIP  netip.Addr
	site      int64
	siteName  string
}

// earlyAccessEvent builds the access row for a request answered before it
// matched an application. Every pre-application row uses this one helper
// (#507, #577, #589) so it carries the same host attribution and location
// inputs as a routed row. The location lookup itself stays off the request
// path: the event only carries the active configuration's readers and the log
// worker enriches it before writing. With no active configuration the row is
// still built and keeps an empty location.
func (a *App) earlyAccessEvent(req earlyRequest) accessEvent {
	host, method, peer, clientIP := req.host, req.method, req.peer, req.clientIP
	if req.r != nil {
		host = hostField(req.r.Host)
		method = req.r.Method
		peer, clientIP = a.earlyClientAddress(req.r, host)
	}
	at := req.at
	if at.IsZero() {
		at = time.Now()
	}
	var duration int64
	if !req.started.IsZero() {
		duration = time.Since(req.started).Milliseconds()
	}
	event := accessEvent{at: at, host: host, site: req.site, siteName: req.siteName, listener: req.listener, method: method, status: req.status, duration: duration, peer: peer, clientIP: clientIP, responseSource: req.source, blocked: req.signal != "", requestID: req.requestID}
	if req.r != nil {
		if req.r.URL != nil {
			event.pathClass = a.pathClasses.classify(req.site, req.r.URL.Path)
		}
		if a.cfg.SecurityEventUserAgent {
			event.includeUserAgent = true
			event.userAgent = sanitizeSecurityEventUserAgent(req.r.UserAgent())
		}
	}
	if req.signal != "" {
		event.signals = []string{req.signal}
	}
	if s := a.active.Load(); s != nil {
		event.geo = s.geo
		event.localGeo = s.localGeo
		event.regions = a.regions.Load()
	}
	a.assignAccessSequence(&event)
	return event
}

// earlyHostPolicy returns the protection policy of the application the host
// names, or nil when no active configuration is loaded or no configured
// application matches. It is the policy a routed request on that host uses.
func (a *App) earlyHostPolicy(host string) *protectionPolicy {
	if host == "" {
		return nil
	}
	s := a.active.Load()
	if s == nil {
		return nil
	}
	rt := s.routes[host]
	if rt == nil {
		return nil
	}
	return s.protection[rt.site.ID]
}

// earlyClientAddress returns the client address recorded on an early row and
// the parsed address used for display-location lookup. When the request's Host
// names a configured application, the address is resolved through that
// application's trusted-proxy policy exactly as a routed request resolves it;
// with no matching application (unknown hostname, configuration unavailable)
// the transport peer stands, and forwarding headers are never read without a
// trusted-proxy entry. A peer that is not an IP address is recorded as written.
func (a *App) earlyClientAddress(r *http.Request, host string) (string, netip.Addr) {
	peer, ip := earlyTransportPeer(r)
	if !ip.IsValid() {
		return peer, netip.Addr{}
	}
	if policy := a.earlyHostPolicy(host); policy != nil {
		if resolved, _ := policy.resolveClientIP(r); resolved.IsValid() {
			return resolved.String(), resolved
		}
	}
	return peer, ip
}

// earlyTransportPeer returns the transport peer recorded on an early row and
// its parsed address, or the raw peer text when it is not an IP address.
func earlyTransportPeer(r *http.Request) (string, netip.Addr) {
	peer, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		return "", netip.Addr{}
	}
	ip, e := netip.ParseAddr(peer)
	if e != nil {
		return peer, netip.Addr{}
	}
	return peer, ip.Unmap()
}
