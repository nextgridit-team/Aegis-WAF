package app

import (
	"net"
	"net/http"
	"net/netip"
	"time"
)

// earlyRequest carries the fields of one request answered before it matched
// an application.
type earlyRequest struct {
	r         *http.Request
	started   time.Time
	status    int
	source    string
	signal    string
	requestID string
}

// earlyAccessEvent builds the access row for a request answered before it
// matched an application. Every pre-application row uses this one helper
// (#507, #577, #589) so it carries the same host attribution and location
// inputs as a routed row. The location lookup itself stays off the request
// path: the event only carries the active configuration's readers and the log
// worker enriches it before writing. With no active configuration the row is
// still built and keeps an empty location.
func (a *App) earlyAccessEvent(req earlyRequest) accessEvent {
	peer, clientIP := earlyClientAddress(req.r)
	event := accessEvent{at: time.Now(), host: hostField(req.r.Host), method: req.r.Method, status: req.status, duration: time.Since(req.started).Milliseconds(), peer: peer, clientIP: clientIP, responseSource: req.source, blocked: req.signal != "", requestID: req.requestID}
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
