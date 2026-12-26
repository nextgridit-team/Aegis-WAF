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
		peer, clientIP = earlyClientAddress(req.r)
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

// earlyClientAddress returns the transport peer recorded on an early row and
// the parsed address used for display-location lookup. Forwarding headers are
// never read here; resolving a routed early row's client address through its
// trusted-proxy policy is #507.
func earlyClientAddress(r *http.Request) (string, netip.Addr) {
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
