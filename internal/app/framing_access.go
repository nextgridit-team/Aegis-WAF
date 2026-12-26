package app

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const (
	// framingRefusalSignal is the fixed reason carried by every access row
	// written for a request the framing guard refused.
	framingRefusalSignal = "ambiguous_request_framing"
	framingRefusalSource = "gateway_error"
	framingListenerHTTP  = "http"
	framingListenerHTTPS = "https"

	framingHostRawMax    = 512
	framingHostStoredMax = 253
	framingMethodMax     = 16
)

// withFramingAccessLog wires the framing guard's refusal callback to the
// access log for one public listener. The listener label is stored on each
// row; the management listener passes no label and writes no access rows.
func withFramingAccessLog(a *App, listener string) FramingOption {
	return withFramingRejectionObserver(func(conn *framingConn, refusal framingRefusal) {
		a.logFramingRefusal(conn, listener, refusal)
	})
}

// logFramingRefusal builds and enqueues the pre-application access row for one
// refused request. Host attribution and the client address are decided from
// the parsed Host and the connection's PROXY protocol claim only; no raw
// header value, request byte or body is stored. The enqueue is non-blocking,
// so a flood is bounded by the existing access queue and drops are counted.
func (a *App) logFramingRefusal(conn *framingConn, listener string, refusal framingRefusal) {
	host, site, siteName, policy := a.framingHostRoute(conn, refusal.host)
	peer, clientIP := framingClientAddress(conn, policy)
	event := a.earlyAccessEvent(earlyRequest{
		at: refusal.at, started: refusal.started, host: host, method: refusal.method,
		listener: listener, peer: peer, clientIP: clientIP, site: site, siteName: siteName,
		status: http.StatusBadRequest, source: framingRefusalSource, signal: framingRefusalSignal,
		requestID: token(),
	})
	a.prom.observeEvent(event)
	select {
	case a.access <- event:
	default:
		a.loss.recordQueueFull(1)
		a.stdoutDropped.Add(1)
	}
}

// framingHostRoute resolves an application for a refused request. The host's
// route policy is always returned when the host names a configured
// application, so address resolution can use that application's trusted-proxy
// policy. The row names the application (site id and name) only when, on TLS,
// the handshake SNI also agrees with the host; an unknown, missing or
// mismatched host stays unattributed (site 0).
func (a *App) framingHostRoute(conn *framingConn, host string) (string, int64, string, *protectionPolicy) {
	if host == "" {
		return "", 0, "", nil
	}
	s := a.active.Load()
	if s == nil {
		return host, 0, "", nil
	}
	rt := s.routes[host]
	if rt == nil {
		return host, 0, "", nil
	}
	policy := s.protection[rt.site.ID]
	if conn.secured != nil && requestHost(conn.secured.ConnectionState().ServerName) != host {
		return host, 0, "", policy
	}
	return host, rt.site.ID, rt.site.Name, policy
}

// framingClientAddress resolves the recorded client address for one refused
// request. The transport peer is the client unless the host names a configured
// application whose trusted-proxy policy trusts that peer and the connection
// carried a trusted PROXY protocol claim with an address. Without a configured
// host there is no policy to consult, so the transport peer stays the address.
func framingClientAddress(conn *framingConn, policy *protectionPolicy) (string, netip.Addr) {
	peer, ip := framingPeer(conn.raw.RemoteAddr())
	if !ip.IsValid() {
		return peer, netip.Addr{}
	}
	if policy != nil && policy.trusts(ip) {
		if claim := connProxyProtocolClaim(conn.raw); claim.parsed && claim.addr.IsValid() {
			ip = claim.addr.Unmap()
			return ip.String(), ip
		}
	}
	return peer, ip
}

func framingPeer(addr net.Addr) (string, netip.Addr) {
	if addr == nil {
		return "", netip.Addr{}
	}
	peer, _, e := net.SplitHostPort(addr.String())
	if e != nil {
		return "", netip.Addr{}
	}
	ip, e := netip.ParseAddr(peer)
	if e != nil {
		return peer, netip.Addr{}
	}
	return peer, ip.Unmap()
}

// framingHostValue returns the verified, shortened host for a refused
// request, or empty when the header block carried no single Host line or the
// value is not a plain host. It is safe to store.
func framingHostValue(headers parsedHeaders) string {
	if headers.hostCount != 1 {
		return ""
	}
	return validFramingHost(headers.hostValue)
}

func validFramingHost(raw string) string {
	if raw == "" || !framingHostBytesAllowed(raw) {
		return ""
	}
	if len(raw) > framingHostRawMax {
		raw = raw[:framingHostRawMax]
	}
	host := hostField(raw)
	if !framingStoredHost(host) {
		return ""
	}
	return host
}

func framingHostBytesAllowed(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if !framingHostByte(raw[i]) {
			return false
		}
	}
	return true
}

func framingStoredHost(host string) bool {
	if host == "" || len(host) > framingHostStoredMax || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for i := 0; i < len(host); i++ {
		if !framingStoredHostByte(host[i]) {
			return false
		}
	}
	return true
}

func framingHostByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '.', c == '-', c == '_', c == ':', c == '[', c == ']':
		return true
	default:
		return false
	}
}

func framingStoredHostByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
}

// safeFramingMethod keeps a short, plain HTTP method token for the row and
// returns empty for anything else, so a malformed request line cannot smuggle
// raw text into the log.
func safeFramingMethod(raw string) string {
	if len(raw) == 0 || len(raw) > framingMethodMax {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return ""
		}
	}
	return raw
}
