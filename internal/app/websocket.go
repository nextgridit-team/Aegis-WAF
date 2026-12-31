package app

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WebSocket connection control (issue #900, stage 1). A policy can allow or
// refuse upgrades, restrict the Origin header to an explicit list (or to
// same-origin when the list is empty), cap message size, message rate and open
// sockets per client, and record one close summary per socket without logging
// message content. Existing policies carry no block and keep today's behavior.
const (
	websocketDefaultMessageBytes      = 65536
	websocketMinMessageBytes          = 1024
	websocketMaxMessageBytes          = 16 << 20
	websocketDefaultMessagesPerSecond = 100
	websocketMaxMessagesPerSecond     = 100000
	websocketDefaultOpenPerClient     = 10
	websocketMaxOpenPerClient         = 10000
	websocketMaxAllowedOrigins        = 32
	websocketMaxOriginBytes           = 512
)

// websocketSettings is the stored per-policy WebSocket control block. Allow is
// a pointer so an omitted field keeps the safe default (true) while a saved
// policy always carries an explicit value.
type websocketSettings struct {
	Mode                 string   `json:"mode"`
	Allow                *bool    `json:"allow,omitempty"`
	AllowedOrigins       []string `json:"allowed_origins"`
	MaxMessageBytes      int      `json:"max_message_bytes"`
	MaxMessagesPerSecond int      `json:"max_messages_per_second"`
	MaxOpenPerClient     int      `json:"max_open_per_client"`
}

// compiledWebsocket is the validated form carried on protectionPolicy and in
// the snapshot cache. Mode is already capped by the policy's overall mode.
type compiledWebsocket struct {
	Mode                 string   `json:"mode"`
	Allow                bool     `json:"allow"`
	AllowedOrigins       []string `json:"allowed_origins"`
	MaxMessageBytes      int      `json:"max_message_bytes"`
	MaxMessagesPerSecond int      `json:"max_messages_per_second"`
	MaxOpenPerClient     int      `json:"max_open_per_client"`
}

func (s websocketSettings) allows() bool { return s.Allow == nil || *s.Allow }

// defaultWebsocketSettings is the block a newly created policy starts with:
// Observe mode with the documented limits, so it records what it would do
// without refusing upgrades or closing sockets.
func defaultWebsocketSettings() *websocketSettings {
	allow := true
	return &websocketSettings{Mode: "observe", Allow: &allow, AllowedOrigins: []string{}, MaxMessageBytes: websocketDefaultMessageBytes, MaxMessagesPerSecond: websocketDefaultMessagesPerSecond, MaxOpenPerClient: websocketDefaultOpenPerClient}
}

// normalizeWebsocket validates and fills defaults for one policy block.
func normalizeWebsocket(input *websocketSettings) (*websocketSettings, error) {
	if input == nil {
		return nil, nil
	}
	v := *input
	if v.Mode == "" {
		v.Mode = "off"
	}
	if !validWebsocketMode(v.Mode) {
		return nil, invalid("websocket mode must be off, observe or block")
	}
	applyWebsocketDefaults(&v)
	if err := validateWebsocketLimits(v); err != nil {
		return nil, err
	}
	origins, err := normalizeWebsocketOrigins(v.AllowedOrigins)
	if err != nil {
		return nil, err
	}
	allow := v.allows()
	v.Allow = &allow
	v.AllowedOrigins = origins
	return &v, nil
}

func validWebsocketMode(mode string) bool {
	return mode == "off" || mode == "observe" || mode == "block"
}

func applyWebsocketDefaults(v *websocketSettings) {
	if v.MaxMessageBytes == 0 {
		v.MaxMessageBytes = websocketDefaultMessageBytes
	}
	if v.MaxMessagesPerSecond == 0 {
		v.MaxMessagesPerSecond = websocketDefaultMessagesPerSecond
	}
	if v.MaxOpenPerClient == 0 {
		v.MaxOpenPerClient = websocketDefaultOpenPerClient
	}
}

func validateWebsocketLimits(v websocketSettings) error {
	if !numberInRange(v.MaxMessageBytes, websocketMinMessageBytes, websocketMaxMessageBytes) {
		return invalid("websocket message size must be 1024–16777216 bytes")
	}
	if !numberInRange(v.MaxMessagesPerSecond, 1, websocketMaxMessagesPerSecond) {
		return invalid("websocket message rate must be 1–100000 messages per second")
	}
	if !numberInRange(v.MaxOpenPerClient, 1, websocketMaxOpenPerClient) {
		return invalid("websocket open sockets per client must be 1–10000")
	}
	return nil
}

func numberInRange(value, low, high int) bool { return value >= low && value <= high }

func normalizeWebsocketOrigins(raw []string) ([]string, error) {
	if len(raw) > websocketMaxAllowedOrigins {
		return nil, invalid("at most 32 websocket allowed origins")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, value := range raw {
		origin, err := normalizeWebsocketOrigin(value)
		if err != nil {
			return nil, err
		}
		if seen[origin] {
			continue
		}
		seen[origin] = true
		out = append(out, origin)
	}
	sort.Strings(out)
	return out, nil
}

// normalizeWebsocketOrigin accepts an exact http or https origin and returns
// its canonical scheme://host[:port] spelling with the default port removed.
func normalizeWebsocketOrigin(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" || value == "null" || len(value) > websocketMaxOriginBytes {
		return "", invalid("websocket allowed origins must be exact http or https origins")
	}
	u, err := url.Parse(value)
	if err != nil || !validOriginParts(u) {
		return "", invalid("websocket allowed origins must be exact http or https origins")
	}
	host, port, err := normalizedOriginAuthority(u)
	if err != nil {
		return "", err
	}
	return originString(strings.ToLower(u.Scheme), host, port), nil
}

func validOriginParts(u *url.URL) bool {
	scheme := strings.ToLower(u.Scheme)
	return validOriginScheme(scheme) && u.User == nil && u.RawQuery == "" && u.Fragment == "" && originPathEmpty(u.Path) && validOriginHost(u.Hostname())
}

func validOriginScheme(scheme string) bool { return scheme == "http" || scheme == "https" }

func originPathEmpty(path string) bool { return path == "" || path == "/" }

func validOriginHost(host string) bool {
	host = strings.ToLower(host)
	return host != "" && !strings.ContainsAny(host, " */")
}

func normalizedOriginAuthority(u *url.URL) (string, string, error) {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		return host, "", nil
	}
	n, convErr := strconv.Atoi(port)
	if convErr != nil || n < 1 || n > 65535 {
		return "", "", invalid("websocket allowed origins must carry a valid port")
	}
	if isDefaultOriginPort(strings.ToLower(u.Scheme), port) {
		port = ""
	}
	return host, port, nil
}

func isDefaultOriginPort(scheme, port string) bool {
	return scheme == "http" && port == "80" || scheme == "https" && port == "443"
}

func originString(scheme, host, port string) string {
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	return scheme + "://" + hostPort
}

func effectiveWebsocketMode(websocketMode, policyMode string) string {
	if policyMode == "" || policyMode == "off" {
		return "off"
	}
	if policyMode == "observe" && websocketMode == "block" {
		return "observe"
	}
	if policyMode == "observe" || policyMode == "block" {
		return websocketMode
	}
	return "off"
}

func compileWebsocket(input *websocketSettings, policyMode string) (*compiledWebsocket, error) {
	v, err := normalizeWebsocket(input)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, nil
	}
	mode := effectiveWebsocketMode(v.Mode, policyMode)
	if mode == "off" {
		return nil, nil
	}
	return &compiledWebsocket{Mode: mode, Allow: v.allows(), AllowedOrigins: v.AllowedOrigins, MaxMessageBytes: v.MaxMessageBytes, MaxMessagesPerSecond: v.MaxMessagesPerSecond, MaxOpenPerClient: v.MaxOpenPerClient}, nil
}

// validateCachedWebsocket re-checks the compiled block restored from the
// snapshot cache, mirroring the load path's bounds.
func validateCachedWebsocket(input *compiledWebsocket) (*compiledWebsocket, error) {
	if input == nil {
		return nil, nil
	}
	if !validWebsocketMode(input.Mode) {
		return nil, invalid("cached websocket mode is invalid")
	}
	if input.Mode == "off" {
		return nil, nil
	}
	settings := websocketSettings{MaxMessageBytes: input.MaxMessageBytes, MaxMessagesPerSecond: input.MaxMessagesPerSecond, MaxOpenPerClient: input.MaxOpenPerClient}
	if err := validateWebsocketLimits(settings); err != nil {
		return nil, err
	}
	origins, err := normalizeWebsocketOrigins(input.AllowedOrigins)
	if err != nil {
		return nil, err
	}
	out := *input
	out.AllowedOrigins = origins
	return &out, nil
}

// isWebsocketHandshake reports whether the request asks to upgrade to
// WebSocket over HTTP/1.1.
func isWebsocketHandshake(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet || r.ProtoMajor != 1 {
		return false
	}
	return headerHasToken(r.Header.Values("Connection"), "upgrade") &&
		headerHasToken(r.Header.Values("Upgrade"), "websocket")
}

func headerHasToken(values []string, token string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// websocketOriginAllowed checks the browser Origin header. A request without
// Origin (a non-browser client) is allowed; an explicit list must match
// exactly; an empty list allows only the request's own origin.
func websocketOriginAllowed(r *http.Request, allowedOrigins []string, scheme string) bool {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	origin, err := normalizeWebsocketOrigin(values[0])
	if err != nil {
		return false
	}
	if len(allowedOrigins) > 0 {
		for _, candidate := range allowedOrigins {
			if origin == candidate {
				return true
			}
		}
		return false
	}
	own, err := normalizeWebsocketOrigin(scheme + "://" + r.Host)
	return err == nil && origin == own
}

// websocketSocketLimiter counts open WebSocket sockets per application,
// selected policy and client on this replica.
type websocketSocketLimiter struct {
	mu      sync.Mutex
	buckets map[connectionBucketKey]map[netip.Addr]int
}

func (l *websocketSocketLimiter) acquire(key connectionBucketKey, client netip.Addr, limit int, mode string) (func(), bool) {
	// The per-client cap counts the per-client limit identity, so an IPv6
	// sender cannot multiply its share by changing address within its /64.
	client = clientLimitAddr(client)
	l.mu.Lock()
	if l.buckets == nil {
		l.buckets = map[connectionBucketKey]map[netip.Addr]int{}
	}
	clients := l.buckets[key]
	if clients == nil {
		clients = map[netip.Addr]int{}
		l.buckets[key] = clients
	}
	over := clients[client] >= limit
	if over && mode == "block" {
		l.mu.Unlock()
		return nil, true
	}
	clients[client]++
	l.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			clients[client]--
			if clients[client] <= 0 {
				delete(clients, client)
			}
			if len(clients) == 0 {
				delete(l.buckets, key)
			}
		})
	}, over
}

// websocketLog is the structured close summary stored on the handshake's
// access row. It carries counts and the close reason, never message content.
// FullChecks counts suspicious text messages sent to the full engine; Unchecked
// counts text messages that were not fully checked (message-size or
// decompression bound, decode or UTF-8 error, spend of the socket, client or
// replica full-check work window, unavailable engine or inspection limit);
// Binary counts binary messages, which are limited by size and rate only.
type websocketLog struct {
	Opened          bool   `json:"opened"`
	CloseReason     string `json:"close_reason"`
	Messages        int    `json:"messages"`
	Bytes           int64  `json:"bytes"`
	Outbound        int64  `json:"outbound_bytes"`
	DurationMS      int64  `json:"duration_ms"`
	FullChecks      int    `json:"full_checks"`
	Unchecked       int    `json:"unchecked"`
	Binary          int    `json:"binary_messages"`
	MatchedMessages int    `json:"matched_messages"`
}

// websocketSessionKey carries the controlled socket on the handshake
// request's context so the proxy can capture the upstream 101 response's
// extension negotiation.
type websocketSessionKey struct{}

type websocketCompressionSettings struct {
	enabled         bool
	clientNoContext bool
}

type websocketSession struct {
	settings        compiledWebsocket
	inspector       *websocketInspector
	started         time.Time
	mu              sync.Mutex
	messages        int
	bytesIn         int64
	bytesOut        int64
	reason          string
	signals         []string
	rateSec         int64
	rateN           int
	checkWindow     websocketWorkWindow
	budgets         *websocketCheckBudgets
	clientWork      *websocketClientWork
	fullChecks      int
	unchecked       int
	binary          int
	matchedMessages int
	compression     bool
	clientNoContext bool
	blocked         bool
	ruleIDs         map[int]bool
	decoded         []decodedField
	targets         map[int][]string
	customResults   []RuleResult
}

// configureCompression records the extension the upstream 101 response
// accepted. It runs before the client connection is hijacked, so the frame
// parser and decoder start with the negotiated setting.
func (s *websocketSession) configureCompression(header string) {
	enabled, clientNoContext := parseWebsocketExtensions(header)
	s.mu.Lock()
	s.compression, s.clientNoContext = enabled, clientNoContext
	s.mu.Unlock()
}

func (s *websocketSession) compressionSettings() websocketCompressionSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return websocketCompressionSettings{enabled: s.compression, clientNoContext: s.clientNoContext}
}

func (s *websocketSession) signal(name string) {
	if name == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.signals {
		if existing == name {
			return
		}
	}
	s.signals = append(s.signals, name)
}

func (s *websocketSession) snapshot() websocketLog {
	s.mu.Lock()
	defer s.mu.Unlock()
	return websocketLog{Messages: s.messages, Bytes: s.bytesIn, Outbound: s.bytesOut, CloseReason: s.reason, DurationMS: time.Since(s.started).Milliseconds(), FullChecks: s.fullChecks, Unchecked: s.unchecked, Binary: s.binary, MatchedMessages: s.matchedMessages}
}

func (s *websocketSession) takeSignals() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]string{}, s.signals...)
	s.signals = nil
	return out
}

// beginMessage records a new client message and enforces the per-socket
// message rate. It returns the rate-violation signal when the limit trips.
func (s *websocketSession) beginMessage(now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.messages++
	second := now.Unix()
	if s.rateSec != second {
		s.rateSec = second
		s.rateN = 0
	}
	s.rateN++
	if s.rateN > s.settings.MaxMessagesPerSecond {
		return s.limitSignal("websocket_rate_exceeded", "websocket_rate_would_close")
	}
	return ""
}

func (s *websocketSession) limitSignal(blockName, observeName string) string {
	if s.settings.Mode == "block" {
		return blockName
	}
	return observeName
}

func (s *websocketSession) markBlocked() {
	s.mu.Lock()
	s.blocked = true
	s.mu.Unlock()
}

func (s *websocketSession) isBlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blocked
}

func (s *websocketSession) addBytesIn(n int) {
	s.mu.Lock()
	s.bytesIn += int64(n)
	s.mu.Unlock()
}

func (s *websocketSession) addBytesOut(n int) {
	s.mu.Lock()
	s.bytesOut += int64(n)
	s.mu.Unlock()
}

func (s *websocketSession) setReason(reason string) {
	s.mu.Lock()
	if s.reason == "" {
		s.reason = reason
	}
	s.mu.Unlock()
}

// evaluateWebsocketPolicy enforces the handshake decision for a WebSocket
// upgrade before the request is forwarded. It reports whether it already
// answered the request with a refusal.
func (f *requestFlow) evaluateWebsocketPolicy(r *http.Request) bool {
	policy := f.policy
	if policy == nil || policy.websocket == nil || !isWebsocketHandshake(r) {
		return false
	}
	session := &websocketSession{settings: *policy.websocket, started: time.Now(), inspector: f.newWebsocketInspector(r), budgets: &f.app.websocketChecks}
	f.websocket = session
	f.r = r.WithContext(context.WithValue(r.Context(), websocketSessionKey{}, session))
	if !policy.websocket.Allow {
		return f.websocketRefuse(session, "websocket_refused", "websocket_refused_would_block", "policy_refused", http.StatusForbidden)
	}
	if !websocketOriginAllowed(f.r, policy.websocket.AllowedOrigins, policy.forwardedProto(f.r)) {
		return f.websocketRefuse(session, "websocket_origin_denied", "websocket_origin_would_block", "origin_denied", http.StatusForbidden)
	}
	f.websocketAcquire(session)
	return f.websocketRefused
}

func (f *requestFlow) websocketRefuse(session *websocketSession, blockSignal, observeSignal, reason string, status int) bool {
	if session.settings.Mode == "block" {
		f.signals = append(f.signals, blockSignal)
		f.websocketRefused = true
		f.websocketRefuseReason = reason
		f.rec.Header().Set("Cache-Control", "no-store")
		f.rt.site.rejectRequest(f.rec, f.r, status, "websocket_refused")
		return true
	}
	session.signal(observeSignal)
	return false
}

func (f *requestFlow) websocketAcquire(session *websocketSession) {
	cfg := session.settings
	key := connectionBucketKey{f.rt.site.ID, f.policy.budgetScope}
	release, over := f.app.websockets.acquire(key, f.clientIP, cfg.MaxOpenPerClient, cfg.Mode)
	if release == nil {
		f.signals = append(f.signals, "websocket_limit_exceeded")
		f.websocketRefused = true
		f.websocketRefuseReason = "limit_exceeded"
		f.rec.Header().Set("Retry-After", "1")
		f.rt.site.rejectRequest(f.rec, f.r, http.StatusTooManyRequests, "websocket_limit_reached")
		return
	}
	if over {
		session.signal("websocket_limit_exceeded")
	}
	f.websocketRelease = release
	f.websocketClient = f.app.websocketChecks.open(key, f.clientIP)
	session.clientWork = f.websocketClient
}

// finishWebsocket releases the open-socket lease and folds the session's
// signals and final reason into the request before the access row is built.
func (f *requestFlow) finishWebsocket() {
	session := f.websocket
	if session == nil {
		return
	}
	if f.websocketRelease != nil {
		f.websocketRelease()
		f.websocketRelease = nil
	}
	if f.websocketClient != nil {
		f.app.websocketChecks.close(f.websocketClient)
		f.websocketClient = nil
	}
	if session.isBlocked() {
		f.websocketBlocked = true
	}
	if f.rec.status == http.StatusSwitchingProtocols {
		if session.snapshot().CloseReason == "" {
			switch {
			case f.connectionState != nil && f.connectionState.durationExceeded.Load():
				session.setReason("duration_exceeded")
			case f.connectionState != nil && f.connectionState.idleExceeded.Load():
				session.setReason("idle_timeout")
			default:
				session.setReason("connection_closed")
			}
		}
		f.mergeWebsocketMatches(session.takeMatchState())
	}
	f.signals = append(f.signals, session.takeSignals()...)
}

// websocketAccessLog builds the WebSocket close summary for the access row,
// or nil when the request was never a controlled socket. Refused handshakes
// keep their ordinary access row and refusal signal/reason.
func (f *requestFlow) websocketAccessLog() *websocketLog {
	session := f.websocket
	if session == nil {
		return nil
	}
	entry := session.snapshot()
	if f.rec.status == http.StatusSwitchingProtocols {
		entry.Opened = true
		if entry.CloseReason == "" {
			entry.CloseReason = "connection_closed"
		}
		return &entry
	}
	if f.websocketRefused {
		entry.CloseReason = f.websocketRefuseReason
		return &entry
	}
	if f.rec.status != http.StatusSwitchingProtocols {
		entry.CloseReason = "not_upgraded"
		return &entry
	}
	return &entry
}
