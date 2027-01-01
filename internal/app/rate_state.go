package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

type rateStateLogger struct{}

func (rateStateLogger) Printf(ctx context.Context, _ string, _ ...interface{}) {
	slog.DebugContext(ctx, "shared rate-state client diagnostic")
}
func init() { redis.SetLogger(rateStateLogger{}) }

// rateLimit is one token bucket the request path charges. Group orders the
// limits by breadth for charging: all limits of one group are charged
// together, and the first group whose decision refuses the request stops
// every later (broader) group from being charged; those limits come back
// as allowed without being charged. Groups must be contiguous in the
// slice and ordered narrowest first.
type rateLimit struct {
	Key         rateKey
	Rate, Burst int
	Group       int
}

// Charging groups, narrowest first: the client's own budgets (address and
// a per-client endpoint override) share one group and are always charged
// together; the fingerprint, site-wide endpoint and application-wide
// budgets follow, each stopped by a refusing narrower group.
const (
	rateGroupClient = iota
	rateGroupFingerprint
	rateGroupSiteEndpoint
	rateGroupApplication
)

type rateState interface {
	Take(context.Context, string, []rateLimit, time.Time) ([]bool, bool, error)
}

type rateStateKey struct{}

// clientWorkKey is the canonical identity every shared-backend operation
// keys its work-slot accounting on: the site and the resolved client
// address, independent of which budget or record the operation itself
// charges. All paths that take a slot (rate decisions and risk updates)
// share one key per client, so the per-client bound counts every slot the
// client holds at once, across paths.
func clientWorkKey(site int64, ip string) string {
	return strconv.FormatInt(site, 10) + "|" + ip
}

// rateStateCall carries one request's rate-state evaluation: the client
// identity the shared backend's work-slot bound keys on, the local limiter
// charged in memory mode, the limits in group order (see rateLimit) and
// the caller-owned decision bits.
type rateStateCall struct {
	client string
	local  *floodLimiter
	limits []rateLimit
	out    []bool
}

// takeRateState evaluates the call's limits against the configured backend
// in group order and writes one decision bit per limit into the caller-owned
// out buffer (len(out) must be at least len(limits)). The local fast path
// loops over the limiter directly so limits and result bits stay on the
// caller's stack: a result slice crossing the rateState interface forces a
// heap allocation on every protected request, so only the shared backend
// produces one and it is copied back into out here.
func takeRateState(ctx context.Context, call rateStateCall, now time.Time) (bool, error) {
	local, limits, out := call.local, call.limits, call.out
	if len(out) < len(limits) {
		return false, errors.New("rate-state destination too small")
	}
	if shared, ok := ctx.Value(rateStateKey{}).(*sharedRateState); ok && shared != nil && shared.stored.Settings.Backend == "redis" {
		decisions, _, err := shared.Take(ctx, call.client, limits, now)
		if err != nil {
			return false, err
		}
		copy(out, decisions)
		return false, nil
	}
	return chargeRateLimits(local, limits, out, now), nil
}

// chargeRateLimits charges the local limiter in group order: every limit
// of a group is charged, and the first group that refuses the request
// stops every later group from being charged — those limits report
// allowed without being charged. It stays in its own function so both
// backends and older branches share one definition of the order.
func chargeRateLimits(local *floodLimiter, limits []rateLimit, out []bool, now time.Time) (saturated bool) {
	refused := false
	stopped := false
	for n, l := range limits {
		if n > 0 && limits[n-1].Group != l.Group {
			if refused {
				stopped = true
			}
			refused = false
		}
		if stopped {
			out[n] = true
			continue
		}
		allowed, full := local.allow(l.Key, l.Rate, l.Burst, now)
		out[n] = allowed
		saturated = saturated || full
		refused = refused || !allowed
	}
	return saturated
}

// Both backends implement the same bounded state contract; the shared state is
// injected through the request context.
var _ rateState = (*sharedRateState)(nil)

type rateStateSettings struct {
	Backend   string `json:"backend"`
	Address   string `json:"address"`
	Username  string `json:"username"`
	TLS       bool   `json:"tls"`
	TimeoutMS int    `json:"timeout_ms"`
}
type storedRateState struct {
	Settings         rateStateSettings
	Cipher           []byte
	KeyID, Namespace string
	Revision         int64
}

func normalizeRateState(s rateStateSettings) (rateStateSettings, error) {
	if s.Backend == "" {
		s.Backend = "memory"
	}
	if s.TimeoutMS == 0 {
		s.TimeoutMS = 100
	}
	if s.Backend != "memory" && s.Backend != "redis" {
		return s, refused("backend must be memory or redis (Redis/Dragonfly compatible)", refusalProblem{Code: codeInvalidValue, Field: "backend", Received: s.Backend, Allowed: []string{"memory", "redis"}, Hint: "set backend to memory or redis"})
	}
	if s.TimeoutMS < 20 || s.TimeoutMS > 250 {
		return s, refused("rate-state timeout must be 20–250 ms", refusalProblem{Code: codeOutOfRange, Field: "timeout_ms", Received: s.TimeoutMS, Limit: rangeLimit(20, 250), Hint: "set timeout_ms between 20 and 250"})
	}
	if len(s.Username) > 128 || strings.ContainsAny(s.Username, "\r\n\x00") {
		return s, refused("invalid rate-state username", refusalProblem{Code: codeInvalidValue, Field: "username", Limit: maxLimit(128, "bytes"), Hint: "use a username of at most 128 bytes without control characters"})
	}
	if len(s.Address) > 300 || strings.ContainsAny(s.Address, "\r\n\x00") {
		return s, refused("invalid rate-state address", refusalProblem{Code: codeInvalidValue, Field: "address", Limit: maxLimit(300, "bytes"), Hint: "use an address of at most 300 bytes without control characters"})
	}
	if s.Backend == "redis" {
		host, port, e := net.SplitHostPort(s.Address)
		number, pe := strconv.Atoi(port)
		if e != nil || host == "" || pe != nil || number < 1 || number > 65535 || len(s.Address) > 300 || strings.ContainsAny(host, " /\\@\r\n\x00") {
			return s, refused("provide a Redis/Dragonfly host:port address without credentials or URL scheme", refusalProblem{Code: codeInvalidValue, Field: "address", Received: s.Address, Hint: "use host:port without credentials or a URL scheme"})
		}
	}
	return s, nil
}
func readRateState(ctx context.Context, q rowQuerier) (storedRateState, error) {
	var stored storedRateState
	var raw []byte
	e := q.QueryRow(ctx, "SELECT settings,password_cipher,key_id,namespace,revision FROM rate_state WHERE id").Scan(&raw, &stored.Cipher, &stored.KeyID, &stored.Namespace, &stored.Revision)
	if e != nil {
		return stored, e
	}
	if e = json.Unmarshal(raw, &stored.Settings); e != nil {
		return stored, e
	}
	stored.Settings, e = normalizeRateState(stored.Settings)
	return stored, e
}
func (a *App) compileRateState(stored storedRateState) (*sharedRateState, error) {
	settings, e := normalizeRateState(stored.Settings)
	if e != nil {
		return nil, e
	}
	stored.Settings = settings
	if len(stored.Namespace) > 128 || strings.ContainsAny(stored.Namespace, "{}\r\n") || stored.Namespace == "" {
		return nil, errors.New("invalid rate-state namespace")
	}
	raw, e := json.Marshal(stored)
	if e != nil {
		return nil, fmt.Errorf("encode rate-state settings: %w", e)
	}
	if old := a.active.Load(); old != nil && old.rateState != nil && old.rateState.fingerprint == hash(string(raw)) {
		return old.rateState, nil
	}
	password := ""
	if len(stored.Cipher) > 0 {
		sealingKey, e := a.cfg.keyFor(stored.KeyID)
		if e != nil {
			return nil, errors.New("unknown rate-state encryption key")
		}
		plain, e := open(sealingKey, stored.KeyID+":rate-state-password", stored.Cipher)
		if e != nil {
			return nil, e
		}
		password = string(plain)
	}
	return &sharedRateState{stored: stored, password: password, fingerprint: hash(string(raw)), work: make(chan struct{}, 64), held: make(map[string]int)}, nil
}
func (a *App) loadRateState(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	stored, e := readRateState(ctx, tx)
	if e != nil {
		return e
	}
	next.rateState, e = a.compileRateState(stored)
	return e
}

type sharedRateState struct {
	stored                storedRateState
	password, fingerprint string
	mu                    sync.Mutex
	client                *redis.Client
	users                 int
	retired               bool
	work                  chan struct{}
	heldMu                sync.Mutex
	held                  map[string]int
	retryAfter            atomic.Int64
	failures              atomic.Uint64
}

func (s *sharedRateState) newClient() *redis.Client {
	settings := s.stored.Settings
	timeout := time.Duration(settings.TimeoutMS) * time.Millisecond
	options := &redis.Options{Addr: settings.Address, Username: settings.Username, Password: s.password, Protocol: 2, DisableIdentity: true, MaxRetries: -1, DialerRetries: 1, MaxConcurrentDials: 8, DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout, PoolTimeout: timeout, ContextTimeoutEnabled: true, PoolSize: 32, MaxActiveConns: 32, MinIdleConns: 0, ConnMaxIdleTime: time.Minute}
	if settings.TLS {
		host, _, e := net.SplitHostPort(settings.Address)
		if e != nil {
			// normalizeRateState rejects unsplittable Redis addresses; keep
			// the empty server name from the failed split if a stored row
			// bypasses normalization, and record why.
			slog.Warn("rate-state TLS server name unavailable", "error", e)
		}
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	return redis.NewClient(options)
}
func (s *sharedRateState) acquire() (*redis.Client, func()) {
	s.mu.Lock()
	if s.client == nil {
		s.client = s.newClient()
	}
	client := s.client
	s.users++
	s.mu.Unlock()
	return client, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.users--
		if s.retired && s.users == 0 && s.client != nil {
			// A close failure cannot be retried usefully — the client is
			// discarded either way — but it can signal a leaked
			// connection, so it is surfaced instead of dropped.
			if e := s.client.Close(); e != nil {
				slog.Warn("closing a retired shared rate-state client failed", "error", e)
			}
			s.client = nil
		}
	}
}
func (s *sharedRateState) retire() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retired = true
	if s.users == 0 && s.client != nil {
		// Same as the release path: nothing actionable, but worth seeing.
		if e := s.client.Close(); e != nil {
			slog.Warn("closing a retired shared rate-state client failed", "error", e)
		}
		s.client = nil
	}
}

// sharedWorkPerClient bounds how many of the work slots one client identity
// may hold at once. The slots exist to keep the replica's round trips to the
// shared backend bounded; a quarter of the pool per client keeps most of it
// available to everyone else's requests while still leaving a single client
// a substantial share for its own in-flight decisions.
const sharedWorkPerClient = 16

// acquireWork reserves one of the bounded work slots for client's operation,
// reporting whether a slot was granted; the returned release frees the slot
// and the client's hold. The global pool is checked first, so a client at its
// own bound never pins a slot while being refused. The held map is bounded by
// the slot count: an entry exists only while that client holds slots.
func (s *sharedRateState) acquireWork(client string) (func(), bool) {
	select {
	case s.work <- struct{}{}:
	default:
		return nil, false
	}
	s.heldMu.Lock()
	if s.held == nil {
		s.held = make(map[string]int)
	}
	if s.held[client] >= sharedWorkPerClient {
		s.heldMu.Unlock()
		<-s.work
		return nil, false
	}
	s.held[client]++
	s.heldMu.Unlock()
	return func() {
		s.heldMu.Lock()
		s.held[client]--
		if s.held[client] <= 0 {
			delete(s.held, client)
		}
		s.heldMu.Unlock()
		<-s.work
	}, true
}

func (s *sharedRateState) Take(parent context.Context, client string, limits []rateLimit, _ time.Time) ([]bool, bool, error) {
	if len(limits) < 1 || len(limits) > 8 {
		return nil, false, errors.New("invalid rate-state operation")
	}
	if time.Now().UnixMilli() < s.retryAfter.Load() {
		return nil, false, errors.New("shared rate-state unavailable")
	}
	release, granted := s.acquireWork(client)
	if !granted {
		return nil, false, errors.New("shared rate-state busy")
	}
	defer release()
	ctx, cancel := context.WithTimeout(parent, time.Duration(s.stored.Settings.TimeoutMS)*time.Millisecond)
	defer cancel()
	backend, release := s.acquire()
	defer release()
	prefix := "aegis:{" + s.stored.Namespace + "}:rates:"
	keys := []string{prefix + "registry"}
	args := make([]any, 0, len(limits)*3)
	for _, limit := range limits {
		keys = append(keys, prefix+hash(fmt.Sprintf("%d:%s", limit.Key.site, limit.Key.ip)))
		args = append(args, limit.Rate, limit.Burst, limit.Group)
	}
	values, e := sharedBucketScript.Run(ctx, backend, keys, args...).Int64Slice()
	if e != nil || len(values) != len(limits) {
		s.failures.Add(1)
		s.retryAfter.Store(time.Now().Add(250 * time.Millisecond).UnixMilli())
		return nil, false, errors.New("shared rate-state unavailable")
	}
	out := make([]bool, len(limits))
	for i, value := range values {
		out[i] = value == 1
	}
	return out, false, nil
}

// Server time and one atomic script prevent replica clock skew or races from
// multiplying budgets. The namespace-wide registry bounds live bucket count.
// No retry is permitted after an ambiguous write; a store restart resets
// budgets. Each limit carries its charging group: limits after the first
// group that refuses are neither charged nor refreshed, and come back as
// allowed. Key names and the stored bucket format are unchanged.
var sharedBucketScript = redis.NewScript(`
local t=redis.call('TIME')
local now=tonumber(t[1])*1000+tonumber(t[2])/1000
local registry=KEYS[1]
local expired=redis.call('ZRANGEBYSCORE',registry,'-inf',now,'LIMIT',0,128)
if #expired>0 then redis.call('ZREM',registry,unpack(expired)) end
local decision={}
local tokensAfter={}
local atAfter={}
for i=2,#KEYS do
 local rate=tonumber(ARGV[(i-2)*3+1])
 local burst=tonumber(ARGV[(i-2)*3+2])
 local previous=redis.call('HMGET',KEYS[i],'tokens','at','rate','burst')
 local tokens=burst
 local at=now
 if previous[1] and tonumber(previous[3])==rate and tonumber(previous[4])==burst then
  at=math.max(now,tonumber(previous[2]))
  tokens=math.min(burst,tonumber(previous[1])+math.max(0,now-tonumber(previous[2]))*rate/1000)
 end
 decision[i]=1
 if tokens>=1 then tokens=tokens-1 else decision[i]=0 end
 tokensAfter[i]=tokens
 atAfter[i]=at
end
local charge={}
local stopped=false
local refusedGroup=false
local prevGroup=nil
for i=2,#KEYS do
 local group=tonumber(ARGV[(i-2)*3+3])
 if prevGroup==nil or group~=prevGroup then
  if refusedGroup then stopped=true end
  refusedGroup=false
  prevGroup=group
 end
 charge[i]=not stopped
 if charge[i] and decision[i]==0 then refusedGroup=true end
end
local additions=0
for i=2,#KEYS do
 if charge[i] and redis.call('ZSCORE',registry,KEYS[i])==false then additions=additions+1 end
end
if redis.call('ZCARD',registry)+additions>100000 then return redis.error_reply('RATE_STATE_CAPACITY') end
local results={}
for i=2,#KEYS do
 if not charge[i] then
  table.insert(results,1)
 else
  local rate=tonumber(ARGV[(i-2)*3+1])
  local burst=tonumber(ARGV[(i-2)*3+2])
  local ttl=math.ceil(burst/rate*1000)+60000
  redis.call('HSET',KEYS[i],'tokens',tokensAfter[i],'at',atAfter[i],'rate',rate,'burst',burst)
  redis.call('PEXPIRE',KEYS[i],ttl)
  redis.call('ZADD',registry,now+ttl,KEYS[i])
  table.insert(results,decision[i])
 end
end
redis.call('PEXPIRE',registry,2000060000)
return results
`)

func init() { registerSnapshotSection(30, "rate state", (*App).loadRateState) }
