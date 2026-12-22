package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oschwald/maxminddb-golang/v2"
)

//go:embed schema.sql
var schema string

type Site struct {
	AccessRequired    bool                `json:"access_required"`
	UpstreamTLS       upstreamTLSSettings `json:"upstream_tls"`
	TrafficProfile    string              `json:"traffic_profile"`
	StreamWindowBytes int                 `json:"stream_window_bytes"`
	BlockTitle        string              `json:"block_title"`
	BlockContact      string              `json:"block_contact"`
	BlockReference    string              `json:"block_reference"`
	Policies          []sitePolicySummary `json:"policies,omitempty"`
	Headers           *HeaderSettings     `json:"headers,omitempty"`
	Protection        *ProtectionSettings `json:"protection,omitempty"`
	ID                int64               `json:"id"`
	Name              string              `json:"name"`
	Hostnames         []string            `json:"hostnames"`
	Upstream          string              `json:"upstream"`
	CertificateID     *int64              `json:"certificate_id"`
	RedirectHTTPS     bool                `json:"redirect_https"`
	PreserveHost      bool                `json:"preserve_host"`
	Enabled           bool                `json:"enabled"`
}
type route struct {
	site  Site
	proxy *httputil.ReverseProxy
	cert  *tls.Certificate
}
type sitePolicySummary struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Mode        string   `json:"mode"`
	Revision    int64    `json:"revision"`
	SourceCIDRs []string `json:"source_cidrs"`
	Priority    int      `json:"priority"`
}
type snapshot struct {
	applicationAccess map[int64]applicationAccessSnapshot
	rateState         *sharedRateState
	localGeo          *localGeoPolicy
	managedSets       map[string]signatureSet
	geoData           []byte
	policyBindings    map[int64][]compiledPolicyBinding
	certificates      map[int64]*tls.Certificate
	version           int64
	routes            map[string]*route
	rules             map[int64][]compiledRule
	capture           map[int64]*capturePolicy
	protection        map[int64]*protectionPolicy
	geo               *maxminddb.Reader
}
type accessEvent struct {
	requestID, host, siteName                            string
	stdoutEmitted                                        bool
	localGeo                                             *localGeoPolicy
	observedCountry, locationSource, locationReferenceIP string
	securityDisabled, securitySamples                    bool
	responseSource                                       string
	regions                                              *regionCache
	regionCode, regionName                               string
	network                                              networkAccessResult
	managed                                              managedSignatureResult
	bot                                                  botResult
	prepareEvidence                                      func() *evidenceEvent
	releaseEvidence                                      func()
	geo                                                  *maxminddb.Reader
	clientIP                                             netip.Addr
	policyID, policyRevision                             int64
	policyName                                           string
	fingerprint                                          string
	at                                                   time.Time
	site                                                 int64
	method                                               string
	status                                               int
	duration                                             int64
	upstreamUS                                           int64
	peer                                                 string
	pathClass                                            string
	results                                              []RuleResult
	evidence                                             *evidenceEvent
	country                                              string
	blocked                                              bool
	signals                                              []string
	exemptions                                           []string
}
type App struct {
	identityHTTP                  http.RoundTripper
	identitySlots                 chan struct{}
	connections                   connectionLimiter
	upstreamTests                 chan struct{}
	prom                          *gatewayTelemetry
	publicIPHTTP                  http.RoundTripper
	regions                       atomic.Pointer[regionCache]
	geoHTTP                       http.RoundTripper
	managedSlots                  chan struct{}
	engines                       *engineCache
	cacheMu                       sync.Mutex
	cacheAt                       time.Time
	cacheVersion                  int64
	forwardingAuditMu             sync.Mutex
	forwardingAudit               map[string]bool
	cacheAvailable, cacheRestored atomic.Bool
	workerPanics                  atomic.Uint64
	system                        systemSampler
	captureSlots                  chan struct{}
	evidenceDropped               atomic.Uint64
	flood                         floodLimiter
	botRates                      floodLimiter
	notificationTests             chan struct{}
	botWork                       chan struct{}
	simulationWork                chan struct{}
	botClearances                 botClearanceCache
	metrics                       liveMetrics
	pathClasses                   pathClassTracker
	replicaID                     string
	feedHTTP                      http.RoundTripper
	dnsFactory                    func(context.Context, string, *http.Client) (*cloudflareChallenge, error)
	dnsWait                       func(context.Context, string, string) error
	dnsTransport                  http.RoundTripper
	cfg                           Config
	db                            *pgxpool.Pool
	active                        atomic.Pointer[snapshot]
	dbOK                          atomic.Bool
	initialized                   atomic.Bool
	access                        chan accessEvent
	dropped                       atomic.Uint64
	stdoutDropped                 atomic.Uint64
	unexportedAccess              atomic.Int64
	unexportedAudit               atomic.Int64
	backlogSampleFailures         atomic.Int64
	backlogSampleFailing          atomic.Bool
}

func New(ctx context.Context, cfg Config) (*App, error) {
	pc, e := pgxpool.ParseConfig(cfg.DatabaseURL)
	if e != nil {
		return nil, errors.New("invalid DATABASE_URL")
	}
	pc.MaxConns = 20
	pc.ConnConfig.ConnectTimeout = 5 * time.Second
	pc.ConnConfig.RuntimeParams["statement_timeout"] = "15000"
	db, e := pgxpool.NewWithConfig(ctx, pc)
	if e != nil {
		return nil, errors.New("database pool initialization failed")
	}
	a := &App{identitySlots: make(chan struct{}, 8), upstreamTests: make(chan struct{}, 4), notificationTests: make(chan struct{}, 2), simulationWork: make(chan struct{}, 2), botWork: make(chan struct{}, 8), managedSlots: make(chan struct{}, 64), engines: newEngineCache(cfg.ManagedEngineMemory), captureSlots: make(chan struct{}, 64), replicaID: token(), cfg: cfg, db: db, access: make(chan accessEvent, 8192)}
	a.prom = newGatewayTelemetry(a)
	if cfg.SnapshotCacheFile != "" {
		if e := a.restoreSnapshotCache(); e != nil {
			slog.Warn("snapshot cache unavailable; database startup required")
		}
	}
	return a, nil
}
func (a *App) Close() {
	if s := a.active.Load(); s != nil {
		s.rateState.retire()
	}
	a.db.Close()
}
func (a *App) initialize(ctx context.Context) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(700010)"); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, schema); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	if e = upgradeCommunityFeedSource(ctx, tx); e != nil {
		return e
	}
	if e = retireStarterFeed(ctx, tx); e != nil {
		return e
	}
	if e = seedCommunityFeed(ctx, tx); e != nil {
		return e
	}
	if e = seedCommunityCatalogue(ctx, tx); e != nil {
		return e
	}
	if e = seedBaselinePolicy(ctx, tx); e != nil {
		return e
	}
	if e = upgradeCommunityFollowing(ctx, tx); e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	a.initialized.Store(true)
	return nil
}
func (a *App) Background(ctx context.Context) {
	logDone := make(chan struct{})
	logCtx, cancelLogs := context.WithCancel(ctx)
	go func() { defer close(logDone); a.RunWorker(logCtx, "access-log", a.logWorker) }()
	defer func() { cancelLogs(); <-logDone }()
	ticker := time.NewTicker(a.cfg.Refresh)
	defer ticker.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		var e error
		if !a.initialized.Load() {
			e = a.initialize(c)
		}
		if e == nil {
			e = a.refresh(c)
		}
		a.dbOK.Store(e == nil)
		cancel()
		if e != nil {
			slog.Warn("database refresh unavailable; retaining last snapshot")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (a *App) refresh(ctx context.Context) error {
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var version int64
	if e = tx.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&version); e != nil {
		return e
	}
	if old := a.active.Load(); old != nil && old.version == version {
		if e = tx.Commit(ctx); e != nil {
			return e
		}
		a.cacheRestored.Store(false)
		a.persistSnapshot(old)
		return nil
	}
	next, e := a.buildSnapshot(ctx, tx, version)
	if e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	old := a.active.Swap(next)
	if old != nil && old.rateState != next.rateState {
		old.rateState.retire()
	}
	a.cacheRestored.Store(false)
	a.persistSnapshot(next)
	if old != nil {
		for _, r := range old.routes {
			if tr, ok := r.proxy.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
	}
	return nil
}

// buildSnapshot compiles a complete candidate without committing database state
// or changing the active pointer. Refresh and offline simulation share it.
func (a *App) buildSnapshot(ctx context.Context, tx pgx.Tx, version int64) (*snapshot, error) {
	// Certificates restored from a configuration bundle carry the public
	// chain only (private keys are never exported), so rows without sealed
	// key material provide no TLS here; their sites keep serving plain HTTP
	// until the key is re-uploaded or ACME renews. See config_backup.go.
	// A certificate that loses its sealed key material any other way (database
	// corruption, a partial restore) is silently losing TLS here — say so,
	// loudly, rather than letting the skip mask the damage. The count must run
	// BEFORE the rows query: a query issued between tx.Query and the rows
	// drain is refused with "conn busy", and the warning would never fire.
	var skippedCerts int64
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM certificates WHERE chain_pem<>'' AND (key_cipher IS NULL OR key_id IS NULL)").Scan(&skippedCerts); e == nil && skippedCerts > 0 {
		slog.Warn("config load: skipping certificate(s) without sealed key material; their sites serve plain HTTP until re-keyed", "count", skippedCerts)
	}
	rows, e := tx.Query(ctx, "SELECT id,chain_pem,key_cipher,key_id FROM certificates WHERE chain_pem<>'' AND key_cipher IS NOT NULL AND key_id IS NOT NULL")
	if e != nil {
		return nil, e
	}
	certs := map[int64]*tls.Certificate{}
	for rows.Next() {
		var id int64
		var chain, kid string
		var enc []byte
		if e = rows.Scan(&id, &chain, &enc, &kid); e != nil {
			rows.Close()
			return nil, e
		}
		if kid != a.cfg.KeyID {
			rows.Close()
			return nil, errors.New("unknown encryption key identifier")
		}
		key, e := open(a.cfg.Key, kid+":certificate", enc)
		if e != nil {
			rows.Close()
			return nil, e
		}
		pair, e := tls.X509KeyPair([]byte(chain), key)
		if e != nil {
			rows.Close()
			return nil, e
		}
		pair.Leaf, e = x509.ParseCertificate(pair.Certificate[0])
		if e != nil {
			rows.Close()
			return nil, e
		}
		certs[id] = &pair
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	rows, e = tx.Query(ctx, "SELECT s.id,s.name,s.hostnames,s.upstream,s.certificate_id,s.redirect_https,s.preserve_host,s.enabled,s.traffic_profile,s.stream_window_bytes,s.block_title,s.block_contact,s.block_reference,s.upstream_tls,coalesce(h.settings,'{}'::jsonb) FROM sites s LEFT JOIN proxy_headers h ON h.site_id=s.id WHERE s.enabled")
	if e != nil {
		return nil, e
	}
	next := &snapshot{version: version, routes: map[string]*route{}, certificates: certs}
	for rows.Next() {
		var s Site
		var rawHeaders, rawTLS []byte
		if e = rows.Scan(&s.ID, &s.Name, &s.Hostnames, &s.Upstream, &s.CertificateID, &s.RedirectHTTPS, &s.PreserveHost, &s.Enabled, &s.TrafficProfile, &s.StreamWindowBytes, &s.BlockTitle, &s.BlockContact, &s.BlockReference, &rawTLS, &rawHeaders); e != nil {
			rows.Close()
			return nil, e
		}
		if s.UpstreamTLS, e = decodeUpstreamTLS(rawTLS); e != nil {
			rows.Close()
			return nil, e
		}
		if e = normalizeSiteTraffic(&s); e != nil {
			rows.Close()
			return nil, e
		}
		target, e := url.Parse(s.Upstream)
		if e != nil {
			rows.Close()
			return nil, e
		}
		r := &route{site: s}
		if s.CertificateID != nil {
			r.cert = certs[*s.CertificateID]
		}
		var headers HeaderSettings
		if e = json.Unmarshal(rawHeaders, &headers); e != nil {
			rows.Close()
			return nil, e
		}
		headers, e = normalizeHeaders(headers)
		if e != nil {
			rows.Close()
			return nil, e
		}
		r.site.Headers = &headers
		r.proxy = newSiteProxy(target, s, headers, a)
		for _, h := range s.Hostnames {
			next.routes[h] = r
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	if e = a.loadRateState(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadPolicies(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadProtection(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadPolicyBindings(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadManagedSignatures(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadGeo(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadLocalGeo(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = loadApplicationAccess(ctx, tx, next); e != nil {
		return nil, e
	}
	return next, nil
}
func newProxy(target *url.URL, preserve bool) *httputil.ReverseProxy {
	return newProxyWithHeaders(target, preserve, HeaderSettings{})
}
func newProxyWithHeaders(target *url.URL, preserve bool, settings HeaderSettings) *httputil.ReverseProxy {
	p := &httputil.ReverseProxy{BufferPool: &forwardingBuffers, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		rewriteProxyHeaders(pr, settings)
		stripBotCookies(pr.Out)
		stripApplicationCredentials(pr.Out)
		if state, _ := pr.In.Context().Value(managedResponseKey{}).(*managedResponseState); state != nil {
			pr.Out.Header.Set("Accept-Encoding", "identity")
		}
		if preserve {
			pr.Out.Host = pr.In.Host
		}
	}, ModifyResponse: func(response *http.Response) error {
		prepareLimitedResponse(response)
		// The gateway owns the correlation ID: an upstream echoing or
		// spoofing X-Request-ID must not override the value the WAF already
		// stamped on the writer for this request.
		response.Header.Del("X-Request-ID")
		if err := inspectManagedResponse(response); err != nil {
			return err
		}
		settings.applyResponseSecurity(response.Header, forwardingIdentity(response.Request).Proto == "https")
		return nil
	}, Transport: &http.Transport{Proxy: forwardingProxySetting(), DialContext: forwardingGuardedDialContext(), ForceAttemptHTTP2: true, MaxIdleConns: 200, MaxIdleConnsPerHost: 20, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
		var rejected managedResponseError
		if errors.As(e, &rejected) {
			if status, ok := w.(*statusWriter); ok {
				status.responseSource = "waf"
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "upstream response rejected by managed signature protection", http.StatusBadGateway)
			return
		}
		if status, ok := w.(*statusWriter); ok {
			status.responseSource = "gateway_error"
		}
		var refused errForwardingAddressRefused
		if errors.As(e, &refused) {
			http.Error(w, "upstream destination refused", http.StatusBadGateway)
			return
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}}
	return p
}
func requestHost(raw string) string {
	h := raw
	if v, _, e := net.SplitHostPort(raw); e == nil {
		h = v
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
func (a *App) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		s := a.active.Load()
		if s == nil {
			return nil, errors.New("configuration unavailable")
		}
		r := s.routes[requestHost(hello.ServerName)]
		if r == nil || r.cert == nil {
			return nil, errors.New("no certificate for SNI")
		}
		now := time.Now()
		if now.Before(r.cert.Leaf.NotBefore) || !now.Before(r.cert.Leaf.NotAfter) {
			return nil, errors.New("certificate is not currently valid")
		}
		return r.cert, nil
	}}
}
func (a *App) Public(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	// The correlation ID is assigned before any enforcement decision so every
	// response — allowed, denied or gateway error — carries the same ID that
	// lands on the access row for the request.
	requestID := token()
	w.Header().Set("X-Request-ID", requestID)
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		rec := &statusWriter{ResponseWriter: w, status: 200}
		defer func() {
			a.prom.recordHTTP(rec.status, "acme", "allowed")
			a.logEarlyRequest(r, started, rec.status, "acme", "", requestID)
		}()
		a.challenge(rec, r)
		return
	}
	s := a.active.Load()
	if s == nil {
		a.prom.recordHTTP(503, "unrouted", "blocked")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "configuration unavailable", 503)
		a.logEarlyRequest(r, started, 503, "gateway_error", "configuration_unavailable", requestID)
		return
	}
	rt := s.routes[requestHost(r.Host)]
	if rt == nil {
		a.prom.recordHTTP(421, "unrouted", "blocked")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "unknown hostname", 421)
		a.logEarlyRequest(r, started, 421, "gateway_error", "unknown_hostname", requestID)
		return
	}
	if r.TLS != nil && requestHost(r.TLS.ServerName) != requestHost(r.Host) {
		a.prom.recordHTTP(421, "unrouted", "blocked")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "SNI and Host must match", 421)
		a.logEarlyRequest(r, started, 421, "gateway_error", "sni_host_mismatch", requestID)
		return
	}
	if s.rateState != nil && s.rateState.stored.Settings.Backend == "redis" {
		r = r.WithContext(context.WithValue(r.Context(), rateStateKey{}, s.rateState))
	}
	secureApplication := r.TLS != nil
	if protection := s.protection[rt.site.ID]; protection != nil {
		secureApplication = secureApplication || protection.forwardedProto(r) == "https"
		r = r.WithContext(context.WithValue(r.Context(), applicationClientIPKey{}, protection.clientIP(r).String()))
	}
	if a.applicationAccessGate(w, r, rt.site, secureApplication) {
		return
	}
	stripApplicationCredentials(r)
	start := time.Now()
	secureResponse := r.TLS != nil
	botOwnedResponse := strings.HasPrefix(r.URL.Path, botChallengePrefix)
	rec := &statusWriter{ResponseWriter: w, status: 200, responseSource: "waf", beforeHeader: func(h http.Header) {
		if botOwnedResponse {
			// Application header rewrites must not remove proof cookies, cache a
			// challenge or replace its CSP/content type. Retain host HSTS only.
			security := http.Header{}
			rt.site.Headers.applyResponseSecurity(security, secureResponse)
			if value := security.Get("Strict-Transport-Security"); value != "" {
				h.Set("Strict-Transport-Security", value)
			}
			return
		}
		rt.site.Headers.applyResponseSecurity(h, secureResponse)
	}, onHijack: func(c net.Conn) net.Conn {
		return &trackedConnection{Conn: c, closed: func() { a.ConnectionState(c, http.StateClosed) }}
	}}
	policy := s.protection[rt.site.ID]
	clientIP, reliableIdentity := policy.resolveClientIP(r)
	selected := selectPolicy(s.policyBindings[rt.site.ID], clientIP, reliableIdentity)
	activeRules := s.rules[rt.site.ID]
	var connectionState *connectionRequestState
	var policyID, policyRevision int64
	var policyName string
	var managed *managedSignatureRuntime
	var managedOptions managedSignatureOptions
	// engineCompiling marks a request that arrived while its engine was being
	// compiled: Observe allows it (the event records "compiling") and Block
	// fails closed with 503 — inspection is never skipped.
	engineCompiling := false
	if selected != nil {
		policy = selected.Protection
		activeRules = selected.Rules
		policyID = selected.ID
		policyRevision = selected.Revision
		policyName = selected.Name
		if selected.ManagedKey != "" {
			managedOptions = selected.ManagedOptions
			runtime, e := a.acquireManagedEngine(selected.ManagedSet, selected.ManagedKey, selected.ManagedOptions)
			if e != nil {
				if selected.ManagedOptions.Mode == "block" {
					rt.site.rejectRequest(w, r, http.StatusServiceUnavailable, "managed_signature_engine_error")
					return
				}
				slog.Error("managed signature engine compile failed", "policy", selected.ID, "error", e)
			}
			managed = runtime
			engineCompiling = runtime == nil
		}
	}
	secureResponse = secureResponse || policy.forwardedProto(r) == "https"
	exemptions := []string{}
	if reliableIdentity {
		exemptions = policy.exemptions(clientIP)
	}
	network := networkAccessResult{}
	if policy != nil {
		network = policy.network.evaluate(clientIP, reliableIdentity, func() string { return countryFor(s.geo, clientIP) })
	}
	botEndpoint := strings.HasPrefix(r.URL.Path, botChallengePrefix)
	botDecision := botResult{}
	botBlocked, botRequired := false, false
	var botReq botRequest
	signals := []string{}
	protectionBlocked, protectionStatus := false, 0
	// Client fingerprinting is a per-site privacy opt-in. The stored and keyed
	// form is the site-scoped install-key HMAC; absent fingerprints (plain
	// HTTP, unparseable handshakes) leave the identity dimension off.
	fingerprint := ""
	if policy != nil && policy.ClientFingerprinting {
		fingerprint = a.connectionFingerprint(rt.site.ID, r)
		if fingerprint != "" {
			r = r.WithContext(context.WithValue(r.Context(), clientFingerprintKey{}, fingerprint))
		}
	}
	if !network.Blocked && !network.BypassWAF {
		signals, protectionBlocked, protectionStatus = a.protectResolved(policy, rt.site.ID, r, clientIP, start, reliableIdentity)
	}
	if policy != nil && policy.BotChallenge.Enabled && policy.BotMode != "off" && !botEndpoint && !network.Blocked && !network.BypassWAF && !protectionBlocked && (!reliableIdentity || !matchesCIDRs(policy.botExempt, clientIP)) {
		botDecision = a.botScore(policy, rt.site.ID, r, clientIP, start, rt.site.TrafficProfile)
		if botDecision.StateUnavailable {
			signals = append(signals, "bot_rate_state_unavailable")
		}
		if botDecision.RateCapacityExceeded {
			signals = append(signals, "bot_rate_capacity_exceeded")
		}
		if botDecision.StateUnavailable && policy.BotMode == "block" {
			protectionBlocked = true
			protectionStatus = 503
			botDecision.Decision = "state_unavailable"
		} else if botDecision.Score >= botDecision.Threshold {
			if policy.BotMode == "observe" {
				botDecision.Decision = "observe"
				if rt.site.machineEndpoint() {
					signals = append(signals, "bot_would_block")
				} else {
					signals = append(signals, "bot_would_challenge")
				}
			} else if rt.site.machineEndpoint() {
				protectionBlocked, protectionStatus = true, http.StatusForbidden
				botDecision.Decision = "blocked"
				signals = append(signals, "bot_suspicion_blocked")
			} else {
				botReq = a.botContext(policy, rt.site.ID, policyID, policyRevision, r, clientIP, secureResponse)
				botReq.result = botDecision
				ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
				cleared, err := a.hasBotClearance(ctx, r, botReq)
				cancel()
				if err != nil {
					protectionBlocked = true
					protectionStatus = 503
					botDecision.Decision = "unavailable"
					signals = append(signals, "bot_verification_unavailable")
				} else if cleared {
					botDecision.Decision = "cleared"
				} else {
					botRequired = true
					botDecision.Decision = "challenge"
					signals = append(signals, "bot_challenge_required")
				}
			}
		}
	}
	if network.WouldBlock {
		signals = append(signals, network.Decision)
	}
	done := a.metrics.begin(r, rt.site.ID)
	defer done()
	// Upstream service time is measured on the forwarding path: the wall time
	// of the proxy call itself, so WAF-added time falls out as
	// duration - upstream. It stays zero for requests the WAF answers itself
	// (blocks, redirects, challenges), which never reach this leg.
	var upstreamUS int64
	path := r.URL.Path
	facts := newRequestFacts(r)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{clientIP.String()}}
	if fingerprint != "" {
		facts.facts[factKey("client_fingerprint", "")] = Fact{State: "present", Values: []string{fingerprint}}
	}
	results := []RuleResult{}
	blocked := false
	if !botEndpoint && !network.Blocked && !network.BypassWAF {
		results, blocked = evaluateRules(activeRules, facts, start)
	}
	capturePolicy := s.capture[rt.site.ID]
	if botEndpoint {
		capturePolicy = nil
	}
	evidence := a.deferEvidence(capturePolicy, facts, results, start, rt.site.ID)
	managedResult := managedSignatureResult{}
	managedBlocked, managedStatus := false, 0
	// The method allowlist is policy-owned: enforce it natively instead of
	// relying on CRS rule 911100, which a curated set may exclude and which is
	// absent entirely when managed signatures are off. The binding's protection
	// carries the policy's enforcement mode (set at compile, validated on
	// snapshot-cache restore).
	methodBlocked, methodStatus := false, 0
	if !botEndpoint && selected != nil && !network.Blocked && !network.BypassWAF && !protectionBlocked && !blocked && methodDisallowed(selected, r.Method) {
		switch selected.Protection.connectionMode {
		case "block":
			methodBlocked, methodStatus = true, http.StatusForbidden
			signals = append(signals, "method_not_allowed")
		case "observe":
			signals = append(signals, "method_would_block")
		}
	}
	if !botEndpoint && (managed != nil || engineCompiling) && !network.Blocked && !network.BypassWAF && !protectionBlocked && !blocked {
		if managed == nil {
			// The engine is compiling. Inspection is never skipped: Observe
			// allows the request and records why, Block fails closed.
			if managedOptions.Mode == "block" {
				rt.site.rejectRequest(w, r, http.StatusServiceUnavailable, "managed_signature_engine_compiling")
				return
			}
			managedResult = managedSignatureResult{SetID: managedOptions.SetID, Mode: managedOptions.Mode, Inspection: "compiling", RuleIDs: []int{}}
		} else {
			if managedOptions.ResponseMode != "off" {
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				state := &managedResponseState{runtime: managed, options: managedOptions, result: &managedResult, blocked: &managedBlocked, cancel: cancel, app: a, site: rt.site, clientIP: clientIP, reliable: reliableIdentity}
				defer state.Close()
				r = r.WithContext(context.WithValue(ctx, managedResponseKey{}, state))
			}
			r = r.WithContext(withEndpointProfile(r.Context(), rt.site.TrafficProfile))
			inspected := r
			originalBody := r.Body
			managedResult, managedBlocked, managedStatus = a.inspectManaged(managed, managedOptions, r, clientIP, reliableIdentity)
			// The request-body wrapper owns the only reservation when response
			// inspection is off, and a request that stops before the body is
			// forwarded (dead upstream, redirect, rejected limit) never reads it
			// back. Guarantee the release at handler scope like the response side
			// does with state.Close above; the release is once-guarded, so closing
			// after the prefix-drain fast path cannot double-release.
			defer func() {
				if wrapper, ok := inspected.Body.(*bufferedSignatureBody); ok {
					inspected.Body = originalBody
					if e := wrapper.Close(); e != nil {
						slog.Debug("managed request body close", "error", e)
					}
				}
			}()
		}
	}
	a.prom.observeInspection("request", time.Since(start))
	defer func() {
		if len(managedResult.RuleIDs) > 0 {
			signals = append(signals, "managed_signature")
		}
		if len(managedResult.Decoded) > 0 {
			signals = append(signals, "decoded_signature")
		}
		if managedResult.XML != nil {
			signals = append(signals, "xml_"+managedResult.XML.Kind)
		}
		if len(managedResult.ProseWaived) > 0 {
			signals = append(signals, "prose_unconfirmed")
		}
		if len(managedResult.GraphQLWaived) > 0 {
			signals = append(signals, "graphql_confirmed")
		}
		if len(managedResult.RichTextWaived) > 0 {
			signals = append(signals, "rich_text_waived")
		}
		if len(managedResult.HeaderFields) > 0 {
			signals = append(signals, "header_signature")
		}
		if len(managedResult.PathFields) > 0 {
			signals = append(signals, "path_signature")
		}
		if managedResult.RequestBodyError != "" {
			signals = append(signals, "request_body_parse_error")
		}
		if managedResult.Inspection != "" && managedResult.Inspection != "complete" && managedResult.Inspection != "headers" {
			signals = append(signals, "signature_inspection_incomplete")
		}
		switch v := managedResult.ResponseInspection; v {
		case "partial", "body_limit", "error", "read_error_or_timeout", "unsupported_encoding", "stream_busy", "stream_error", "stream_unavailable":
			signals = append(signals, "response_inspection_"+v)
		}

		if connectionState != nil {
			if connectionState.overCapacity {
				signals = append(signals, "connection_limit_exceeded")
			}
			if connectionState.durationExceeded.Load() {
				signals = append(signals, "upstream_duration_exceeded")
				if connectionState.enforce {
					protectionBlocked = true
				}
			}
			if connectionState.idleExceeded.Load() {
				signals = append(signals, "upstream_idle_timeout")
				if connectionState.enforce {
					protectionBlocked = true
				}
			}
		}
		peer := clientIP.String()
		event := accessEvent{host: hostField(r.Host), siteName: rt.site.Name, localGeo: s.localGeo, responseSource: rec.responseSource, regions: a.regions.Load(), network: network, at: time.Now(), site: rt.site.ID, method: r.Method, status: rec.status, duration: time.Since(start).Milliseconds(), upstreamUS: upstreamUS, peer: peer, pathClass: a.pathClasses.classify(rt.site.ID, path), results: results, geo: s.geo, clientIP: clientIP, blocked: network.Blocked || blocked || protectionBlocked || managedBlocked || botBlocked || methodBlocked, bot: botDecision, signals: signals, exemptions: exemptions, policyID: policyID, policyRevision: policyRevision, policyName: policyName, managed: managedResult, requestID: requestID, fingerprint: fingerprint}
		a.prom.observeEvent(event)
		if capture := s.capture[rt.site.ID]; capture != nil {
			event.securityDisabled = capture.Settings.SecurityEventsDisabled
			event.securitySamples = capture.Settings.SecuritySamples
		}
		if network.GeoChecked {
			event.country = network.Country
			event.geo = nil
		}
		if len(a.access) >= cap(a.access) {
			evidence.discard()
			a.dropped.Add(1)
			a.stdoutDropped.Add(1)
			return
		}
		event.prepareEvidence = evidence.finish()
		if evidence != nil {
			event.releaseEvidence = evidence.release
		}
		select {
		case a.access <- event:
		default:
			evidence.release()
			a.dropped.Add(1)
			a.stdoutDropped.Add(1)
		}
	}()
	if network.Blocked {
		rec.Header().Set("Cache-Control", "no-store")
		rt.site.rejectRequest(rec, r, http.StatusForbidden, "network_access_denied")
		return
	}
	if managedBlocked {
		rec.Header().Set("Cache-Control", "no-store")
		rt.site.rejectRequest(rec, r, managedStatus, "managed_signature_rejected")
		return
	}
	if protectionBlocked {
		rec.Header().Set("Cache-Control", "no-store")
		if protectionStatus == 429 {
			rec.Header().Set("Retry-After", "1")
		}
		rt.site.rejectRequest(rec, r, protectionStatus, "gateway_protection_denied")
		return
	}
	if blocked {
		rec.Header().Set("Cache-Control", "no-store")
		rt.site.rejectRequest(rec, r, http.StatusForbidden, "policy_denied")
		return
	}
	if methodBlocked {
		rec.Header().Set("Cache-Control", "no-store")
		rt.site.rejectRequest(rec, r, methodStatus, "method_not_allowed")
		return
	}
	if botEndpoint {
		if rt.site.machineEndpoint() {
			rt.site.rejectRequest(rec, r, http.StatusNotFound, "browser_verification_unavailable")
			return
		}
		if policy == nil {
			http.NotFound(rec, r)
			return
		}
		botReq = a.botContext(policy, rt.site.ID, policyID, policyRevision, r, clientIP, secureResponse)
		botDecision = a.serveBotEndpoint(rec, r, botReq, policy, reliableIdentity)
		botBlocked = botDecision.Decision == "failed"
		if botDecision.Decision == "passed" {
			signals = append(signals, "bot_challenge_passed")
		} else if botBlocked {
			signals = append(signals, "bot_challenge_failed")
		}
		return
	}
	if botRequired {
		botOwnedResponse = true
		botBlocked = true
		if !secureResponse && rt.site.CertificateID != nil {
			http.Redirect(rec, r, "https://"+requestHost(r.Host)+r.URL.RequestURI(), 308)
			return
		}
		a.requireBotChallenge(rec, r, botReq, reliableIdentity)
		return
	}
	if !secureResponse && rt.site.RedirectHTTPS {
		rec.responseSource = "redirect"
		http.Redirect(rec, r, "https://"+requestHost(r.Host)+r.URL.RequestURI(), http.StatusPermanentRedirect)
		return
	}
	if !network.BypassWAF {
		var allowed bool
		r, connectionState, allowed = a.beginConnectionLimits(r, policy, rt.site.ID, clientIP, rec.ResponseWriter)
		if !allowed {
			signals = append(signals, "connection_limit_exceeded")
			protectionBlocked = true
			rec.Header().Set("Retry-After", "1")
			rt.site.rejectRequest(rec, r, http.StatusTooManyRequests, "connection_limit_reached")
			return
		}
		if connectionState != nil {
			rec.limits = connectionState
			defer connectionState.finish(rec.ResponseWriter)
		}
	}
	r = r.WithContext(context.WithValue(r.Context(), proxyIdentityKey{}, proxyIdentity{clientIP, policy.forwardedProto(r)}))
	rec.responseSource = "upstream"
	forwarded := time.Now()
	rt.proxy.ServeHTTP(rec, r)
	upstreamUS = time.Since(forwarded).Microseconds()
	// Attribute the WAF's own buffered response inspection to WAF-added time,
	// not to the upstream: WAF-added = duration - upstream must not count the
	// WAF's inspection work as upstream service time. Streaming window
	// inspections are not subtracted: they run inside this span, because the
	// proxy copies the body while ServeHTTP runs, so their time stays in
	// upstream_us and WAF-added understates it.
	if s, _ := r.Context().Value(managedResponseKey{}).(*managedResponseState); s != nil {
		if v := s.inspectionUS.Load(); v > 0 && upstreamUS > v {
			upstreamUS -= v
		}
	}
}

type statusWriter struct {
	limits         *connectionRequestState
	responseSource string
	http.ResponseWriter
	status       int
	wrote        bool
	onHijack     func(net.Conn) net.Conn
	beforeHeader func(http.Header)
}

func (w *statusWriter) WriteHeader(n int) {
	if n >= 200 {
		if w.limits != nil {
			w.limits.responseStarted.Store(true)
		}
		w.limits.writeDeadline(w.ResponseWriter, n)
	}
	if !w.wrote && n >= 200 {
		w.status = n
		w.wrote = true
		if w.beforeHeader != nil {
			w.beforeHeader(w.Header())
		}
	}
	w.ResponseWriter.WriteHeader(n)
}
func (w *statusWriter) Write(p []byte) (int, error) {
	w.limits.writeDeadline(w.ResponseWriter, w.status)
	if !w.wrote {
		w.WriteHeader(200)
	}
	n, e := w.ResponseWriter.Write(p)
	if n > 0 {
		w.limits.progress()
	}
	return n, e
}
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffer, e := http.NewResponseController(w.ResponseWriter).Hijack()
	if e == nil {
		w.status = http.StatusSwitchingProtocols
		w.wrote = true
	}
	if e == nil && w.onHijack != nil {
		conn = w.onHijack(conn)
	}
	return conn, buffer, e
}

type trackedConnection struct {
	net.Conn
	once   sync.Once
	closed func()
}

func (c *trackedConnection) Close() error           { err := c.Conn.Close(); c.once.Do(c.closed); return err }
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (a *App) challenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	t := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if len(t) > 256 || strings.ContainsAny(t, "/\r\n") {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var response string
	e := a.db.QueryRow(ctx, "SELECT response FROM acme_challenges WHERE hostname=$1 AND token=$2 AND expires_at>now()", requestHost(r.Host), t).Scan(&response)
	if errors.Is(e, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if e != nil {
		http.Error(w, "challenge store unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, response)
}
