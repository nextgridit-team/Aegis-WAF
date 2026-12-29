package app

import (
	"net/http"
	"net/netip"
	"sync"
)

// A request that has not delivered its body yet must not hold the shared
// inspection reservations for the whole read timeout. The wait quota bounds
// how many reservations one connection and one client address may hold while
// waiting for request-body bytes. The bounds are fractions of the pool size so
// small test pools keep the same ratio as the replica's 64 slots.
const (
	managedWaitConnShare   = 4 // one connection waits with at most a quarter of the pool
	managedWaitClientShare = 2 // one client address waits with at most half of the pool
)

// managedWaitQuota counts the inspection reservations currently held while
// waiting for a request body, per connection and per client address. Its zero
// value is ready to use.
type managedWaitQuota struct {
	mu      sync.Mutex
	conns   map[string]int
	clients map[string]int
}

// managedWaitClaim identifies the quota a body-wait token is taken against:
// the transport connection, the resolved client address and the inspection
// pool size. sharedConn marks a connection from a trusted proxy carrying
// many clients, which is bounded by client address only.
type managedWaitClaim struct {
	conn       string
	client     string
	pool       int
	sharedConn bool
}

// managedWaitLimits returns the per-connection and per-client body-wait bounds
// for an inspection pool of the given size. Both stay at least one so a
// one-slot pool still admits a request.
func managedWaitLimits(pool int) (connLimit, clientLimit int) {
	if pool < 1 {
		pool = 1
	}
	connLimit = max(1, pool/managedWaitConnShare)
	clientLimit = max(connLimit, pool/managedWaitClientShare)
	return connLimit, clientLimit
}

// acquire takes a body-wait token for one connection and client address. It
// reports whether the applicable bounds allowed the token and returns a
// once-guarded release that returns it; a refused call returns a nil release.
// A shared proxy connection is not counted per connection, so the clients
// behind one trusted proxy bound each other by address instead.
func (q *managedWaitQuota) acquire(claim managedWaitClaim) (func(), bool) {
	connLimit, clientLimit := managedWaitLimits(claim.pool)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.conns == nil {
		q.conns = make(map[string]int)
		q.clients = make(map[string]int)
	}
	if q.clients[claim.client] >= clientLimit {
		return nil, false
	}
	if !claim.sharedConn && q.conns[claim.conn] >= connLimit {
		return nil, false
	}
	q.clients[claim.client]++
	if !claim.sharedConn {
		q.conns[claim.conn]++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			q.mu.Lock()
			defer q.mu.Unlock()
			releaseWaitCount(q.clients, claim.client)
			if !claim.sharedConn {
				releaseWaitCount(q.conns, claim.conn)
			}
		})
	}, true
}

// releaseWaitCount decrements one counted key and forgets it at zero so the
// tables never grow with attacker-chosen connection or address cardinality.
func releaseWaitCount(counts map[string]int, key string) {
	if counts[key] <= 1 {
		delete(counts, key)
		return
	}
	counts[key]--
}

// managedBodyWaitNeeded reports whether a read of the request body can block
// waiting for bytes. The body reader's real state decides, never the declared
// length: a body that exists can withhold its bytes whatever Content-Length
// says, while a request without a body reads nothing and needs no share. A
// stream that has already ended still carries a body reader; its share is
// returned on the immediate end of the read.
func managedBodyWaitNeeded(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody
}

// managedConnectionKey identifies the transport connection a request arrived
// on: HTTP/2 streams multiplexed on one connection and requests reusing one
// HTTP/1.1 keep-alive connection share the same remote address.
func managedConnectionKey(r *http.Request) string {
	if r.RemoteAddr == "" {
		return "unknown"
	}
	return r.RemoteAddr
}

// managedClientKey identifies the client address the policy resolved, counted
// per the per-client limit identity. An unresolved identity falls back to the
// connection so it is still bounded.
func managedClientKey(ip netip.Addr, r *http.Request) string {
	if ip.IsValid() {
		return clientLimitKey(ip)
	}
	return managedConnectionKey(r)
}

// managedResolvedClient is the client address the policy resolved for a
// request and whether that address came from a trusted source.
type managedResolvedClient struct {
	ip       netip.Addr
	reliable bool
}

// sharedProxyConnection reports whether the request arrived over a trusted
// proxy hop that supplied this reliable client address: resolution only
// leaves the transport peer for a trusted source, so a different resolved
// address means the connection is shared by the proxy's clients. Bound those
// clients by address rather than by the one connection they share.
func (c managedResolvedClient) sharedProxyConnection(r *http.Request) bool {
	if !c.reliable || !c.ip.IsValid() {
		return false
	}
	peer := transportPeer(r)
	return peer.IsValid() && peer != c.ip.Unmap()
}

// acquireManagedBodyWait takes the body-wait token an inspection needs while
// it reads the request body. Requests that need no body read get a no-op
// release and always pass.
func (a *App) acquireManagedBodyWait(r *http.Request, client managedResolvedClient) (func(), bool) {
	if !managedBodyWaitNeeded(r) {
		return func() {}, true
	}
	claim := managedWaitClaim{
		conn:       managedConnectionKey(r),
		client:     managedClientKey(client.ip, r),
		pool:       cap(a.managedSlots),
		sharedConn: client.sharedProxyConnection(r),
	}
	release, allowed := a.managedWaits.acquire(claim)
	if !allowed {
		return func() {}, false
	}
	return release, true
}

// releaseBodyWait returns the body-wait token as soon as the inspected prefix
// has been read, or when the request leaves without reading it. The release
// is once-guarded, so later exits are harmless.
func (d *managedInspection) releaseBodyWait() {
	if d.waitRelease != nil {
		d.waitRelease()
	}
}
