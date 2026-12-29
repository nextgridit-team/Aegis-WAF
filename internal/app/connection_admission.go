package app

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// Public-listener connection admission.
//
// Every public connection (HTTP and HTTPS) passes this limiter immediately
// after accept(), below the PROXY protocol, TLS fingerprint capture, TLS
// termination, request framing and HTTP parsing. A refusal therefore closes
// the socket before any handshake, inspection or logging work happens. Both
// public listeners share one total count; the management listener is never
// wrapped, so it keeps its own connections and file-descriptor reserve while
// the public side is full.
//
// Limits are configurable with MAX_OPEN_CONNECTIONS and
// MAX_CONNECTIONS_PER_ADDRESS. Their defaults are sized from a measured idle
// connection cost (about 79 KiB plaintext and 94 KiB TLS in the heap
// measurement documented in docs/resource-limits.md, budgeted at 128 KiB) and
// from the container memory limit and process open-file limit, leaving room
// for the database pool, upstream connections, management and compiled
// engines. The per-address default is a fraction of the total; addresses
// configured as trusted proxies are exempt from it because one proxy address
// carries many visitors.

const (
	envMaxOpenConnections          = "MAX_OPEN_CONNECTIONS"
	envMaxConnectionsPerAddress    = "MAX_CONNECTIONS_PER_ADDRESS"
	connectionAdmissionBytesPer    = 128 << 10
	connectionAdmissionMemoryShare = 4
	connectionFallbackTotal        = 4096
	connectionMinimumTotal         = 64
	connectionMaximumTotal         = 1000000
	connectionPerAddressDivisor    = 8
	connectionPerAddressMinimum    = 64
	connectionPerAddressMaximum    = 1024
)

const (
	connectionRefusalTotal      = "total"
	connectionRefusalPerAddress = "per_address"
	connectionRefusalMemory     = "memory"
)

// connectionStatus is the connections section of GET /api/status and the
// source of the connection Prometheus gauges.
type connectionStatus struct {
	Open             int               `json:"open"`
	Limit            int               `json:"limit"`
	PerAddressLimit  int               `json:"per_address_limit"`
	Refused          uint64            `json:"refused"`
	RefusedByReason  map[string]uint64 `json:"refused_by_reason"`
	MemoryPressure   bool              `json:"memory_pressure"`
	MemoryUsedBytes  *uint64           `json:"memory_used_bytes,omitempty"`
	MemoryLimitBytes *uint64           `json:"memory_limit_bytes,omitempty"`
}

type trustedProxySet struct {
	snapshot *snapshot
	prefixes []netip.Prefix
}

type connectionAdmission struct {
	app           *App
	maxTotal      int
	maxPerAddress int
	open          int
	perAddress    map[netip.Addr]int
	memory        memoryPressureSampler
	refusedTotal  atomic.Uint64
	refusedAddr   atomic.Uint64
	refusedMemory atomic.Uint64
	mu            sync.Mutex
}

func connectionLimitDefaults(memoryLimit, nofile *uint64) (total, perAddress int) {
	total = connectionFallbackTotal
	if memoryLimit != nil && *memoryLimit > 0 {
		byMemory := *memoryLimit / connectionAdmissionMemoryShare / connectionAdmissionBytesPer
		if byMemory < connectionMinimumTotal {
			byMemory = connectionMinimumTotal
		}
		if byMemory > connectionMaximumTotal {
			byMemory = connectionMaximumTotal
		}
		total = int(byMemory)
	}
	if nofile != nil && *nofile > 0 {
		byFD := *nofile - *nofile/4
		if byFD == 0 {
			byFD = 1
		}
		if byFD < uint64(total) {
			total = int(byFD)
		}
	}
	if total < 1 {
		total = 1
	}
	return total, derivePerAddressLimit(total)
}

func derivePerAddressLimit(total int) int {
	per := total / connectionPerAddressDivisor
	if per < connectionPerAddressMinimum {
		per = connectionPerAddressMinimum
	}
	if per > connectionPerAddressMaximum {
		per = connectionPerAddressMaximum
	}
	if per > total {
		per = total
	}
	if per < 1 {
		per = 1
	}
	return per
}

func openFileLimit() (uint64, bool) {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return 0, false
	}
	if limit.Cur == 0 || limit.Cur == ^uint64(0) {
		return 0, false
	}
	return limit.Cur, true
}

func defaultConnectionLimitsFromHost() (int, int) {
	_, memoryLimit, memoryKnown := readContainerMemory()
	nofile, fdKnown := openFileLimit()
	var memoryPtr, nofilePtr *uint64
	if memoryKnown {
		memoryPtr = &memoryLimit
	}
	if fdKnown {
		nofilePtr = &nofile
	}
	return connectionLimitDefaults(memoryPtr, nofilePtr)
}

func parseConnectionLimitEnv() (int, int, error) {
	defaultTotal, _ := defaultConnectionLimitsFromHost()
	total := defaultTotal
	if raw := strings.TrimSpace(os.Getenv(envMaxOpenConnections)); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > connectionMaximumTotal {
			return 0, 0, fmt.Errorf("%s must be between 1 and %d", envMaxOpenConnections, connectionMaximumTotal)
		}
		total = parsed
	}
	per := derivePerAddressLimit(total)
	if raw := strings.TrimSpace(os.Getenv(envMaxConnectionsPerAddress)); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > connectionMaximumTotal {
			return 0, 0, fmt.Errorf("%s must be between 1 and %d", envMaxConnectionsPerAddress, connectionMaximumTotal)
		}
		if parsed > total {
			return 0, 0, fmt.Errorf("%s must not exceed %s", envMaxConnectionsPerAddress, envMaxOpenConnections)
		}
		per = parsed
	}
	return total, per, nil
}

func (a *App) connectionAdmissionLimiter() *connectionAdmission {
	a.admissionOnce.Do(func() {
		total, per := a.cfg.MaxOpenConnections, a.cfg.MaxConnectionsPerAddress
		if total <= 0 {
			total, _ = defaultConnectionLimitsFromHost()
		}
		if per <= 0 {
			per = derivePerAddressLimit(total)
		}
		if per > total {
			per = total
		}
		if per < 1 {
			per = 1
		}
		a.admission = &connectionAdmission{app: a, maxTotal: total, maxPerAddress: per, perAddress: map[netip.Addr]int{}}
		a.admission.memory.read = a.memoryPressureRead
	})
	return a.admission
}

// connectionStatus reports the current public connection admission state.
func (a *App) connectionStatus() connectionStatus {
	limiter := a.connectionAdmissionLimiter()
	if limiter == nil {
		return connectionStatus{RefusedByReason: map[string]uint64{}}
	}
	limiter.mu.Lock()
	open := limiter.open
	limiter.mu.Unlock()
	used, limit, known, active := limiter.memory.sample()
	out := connectionStatus{
		Open:            open,
		Limit:           limiter.maxTotal,
		PerAddressLimit: limiter.maxPerAddress,
		Refused:         limiter.refusedTotal.Load() + limiter.refusedAddr.Load() + limiter.refusedMemory.Load(),
		RefusedByReason: map[string]uint64{
			connectionRefusalTotal:      limiter.refusedTotal.Load(),
			connectionRefusalPerAddress: limiter.refusedAddr.Load(),
			connectionRefusalMemory:     limiter.refusedMemory.Load(),
		},
		MemoryPressure: active,
	}
	if known {
		out.MemoryUsedBytes = &used
		out.MemoryLimitBytes = &limit
	}
	return out
}

func (l *connectionAdmission) openCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open
}

func (l *connectionAdmission) refusalCount(reason string) uint64 {
	switch reason {
	case connectionRefusalPerAddress:
		return l.refusedAddr.Load()
	case connectionRefusalMemory:
		return l.refusedMemory.Load()
	default:
		return l.refusedTotal.Load()
	}
}

func (l *connectionAdmission) memoryActive() bool {
	_, _, _, active := l.memory.sample()
	return active
}

func (l *connectionAdmission) admit(peer netip.Addr) bool {
	if _, _, _, active := l.memory.sample(); active {
		l.refusedMemory.Add(1)
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.maxTotal > 0 && l.open >= l.maxTotal {
		l.refusedTotal.Add(1)
		return false
	}
	// The per-address cap counts the per-client limit identity, so an IPv6
	// sender cannot multiply its allowance by changing address within its
	// /64. The trusted-proxy exemption keeps the exact peer, because it
	// matches the operator's CIDR list, not the limit identity.
	key := clientLimitAddr(peer)
	if l.maxPerAddress > 0 && peer.IsValid() && l.perAddress[key] >= l.maxPerAddress && !l.app.connectionPeerTrusted(peer) {
		l.refusedAddr.Add(1)
		return false
	}
	l.open++
	if peer.IsValid() {
		l.perAddress[key]++
	}
	return true
}

func (l *connectionAdmission) release(peer netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open > 0 {
		l.open--
	}
	if !peer.IsValid() {
		return
	}
	key := clientLimitAddr(peer)
	count := l.perAddress[key]
	if count <= 1 {
		delete(l.perAddress, key)
		return
	}
	l.perAddress[key] = count - 1
}

func (a *App) connectionPeerTrusted(ip netip.Addr) bool {
	s := a.active.Load()
	if s == nil {
		return false
	}
	cached := a.trustedProxyCache.Load()
	if cached == nil || cached.snapshot != s {
		cached = &trustedProxySet{snapshot: s, prefixes: collectTrustedPrefixes(s)}
		a.trustedProxyCache.Store(cached)
	}
	return matchesCIDRs(cached.prefixes, ip)
}

func collectTrustedPrefixes(s *snapshot) []netip.Prefix {
	out := []netip.Prefix{}
	seen := map[netip.Prefix]bool{}
	for _, policy := range s.protection {
		if policy == nil {
			continue
		}
		for _, prefix := range policy.trusted {
			if !seen[prefix] {
				seen[prefix] = true
				out = append(out, prefix)
			}
		}
	}
	return out
}

func connectionPeerAddress(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	raw := addr.String()
	if parsed, err := netip.ParseAddrPort(raw); err == nil {
		return parsed.Addr().Unmap(), true
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

type connectionAdmissionListener struct {
	net.Listener
	limiter *connectionAdmission
}

func newConnectionAdmissionListener(l net.Listener, limiter *connectionAdmission) net.Listener {
	if limiter == nil {
		return l
	}
	return &connectionAdmissionListener{Listener: l, limiter: limiter}
}

func (l *connectionAdmissionListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, _ := connectionPeerAddress(conn.RemoteAddr())
		if !l.limiter.admit(peer) {
			// Refusal is counted and surfaced through metrics, status and alerts;
			// it is deliberately not logged per connection. Closing is the whole
			// response, before TLS or any request byte is read.
			_ = conn.Close()
			continue
		}
		return &admittedConnection{Conn: conn, limiter: l.limiter, peer: peer}, nil
	}
}

type admittedConnection struct {
	net.Conn
	limiter *connectionAdmission
	peer    netip.Addr
	once    sync.Once
}

func (c *admittedConnection) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.limiter.release(c.peer) })
	return err
}

// attachConnectionCounts adds the replica's connection refusal counters to
// the replica heartbeat data so the connection_limit_reached alert can read
// in-window increases without an access-log row per refused connection.
func (a *App) attachConnectionCounts(counts map[int64]liveCounts) {
	status := a.connectionStatus()
	entry := counts[0]
	entry.ConnectionRefusals = refusalCountToInt64(status.Refused)
	entry.ConnectionRefusalsTotal = refusalCountToInt64(status.RefusedByReason[connectionRefusalTotal])
	entry.ConnectionRefusalsAddress = refusalCountToInt64(status.RefusedByReason[connectionRefusalPerAddress])
	entry.ConnectionRefusalsMemory = refusalCountToInt64(status.RefusedByReason[connectionRefusalMemory])
	counts[0] = entry
}

func refusalCountToInt64(value uint64) int64 {
	if value > uint64(1<<63-1) {
		return 1<<63 - 1
	}
	return int64(value)
}
