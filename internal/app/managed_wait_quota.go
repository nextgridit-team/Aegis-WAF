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
// reports whether both bounds allowed the token and returns a once-guarded
// release that returns it; a refused call returns a nil release.
func (q *managedWaitQuota) acquire(connKey, clientKey string, pool int) (func(), bool) {
	connLimit, clientLimit := managedWaitLimits(pool)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.conns == nil {
		q.conns = make(map[string]int)
		q.clients = make(map[string]int)
	}
	if q.conns[connKey] >= connLimit || q.clients[clientKey] >= clientLimit {
		return nil, false
	}
	q.conns[connKey]++
	q.clients[clientKey]++
	var once sync.Once
	return func() {
		once.Do(func() {
			q.mu.Lock()
			defer q.mu.Unlock()
			releaseWaitCount(q.conns, connKey)
			releaseWaitCount(q.clients, clientKey)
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

// managedBodyWaitNeeded reports whether the request can block waiting for
// request-body bytes. A request without a body never enters the wait quota.
func managedBodyWaitNeeded(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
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

// managedClientKey identifies the client address the policy resolved. An
// unresolved identity falls back to the connection so it is still bounded.
func managedClientKey(ip netip.Addr, r *http.Request) string {
	if ip.IsValid() {
		return ip.Unmap().String()
	}
	return managedConnectionKey(r)
}

// acquireManagedBodyWait takes the body-wait token an inspection needs before
// it reads the request body. Requests that need no body read get a no-op
// release and always pass.
func (a *App) acquireManagedBodyWait(r *http.Request, ip netip.Addr) (func(), bool) {
	if !managedBodyWaitNeeded(r) {
		return func() {}, true
	}
	release, allowed := a.managedWaits.acquire(managedConnectionKey(r), managedClientKey(ip, r), cap(a.managedSlots))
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
