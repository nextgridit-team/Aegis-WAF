package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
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
	// RecoveryPending and RecoveryDependencies are read-only restore state
	// (#410). saveSite never writes them; they are omitted from the sealed
	// snapshot so the cache format is unchanged.
	RecoveryPending      bool                 `json:"recovery_pending,omitempty"`
	RecoveryDependencies []recoveryDependency `json:"recovery_dependencies,omitempty"`
	Policies             []sitePolicySummary  `json:"policies,omitempty"`
	Headers              *HeaderSettings      `json:"headers,omitempty"`
	Protection           *ProtectionSettings  `json:"protection,omitempty"`
	ID                   int64                `json:"id"`
	Name                 string               `json:"name"`
	Hostnames            []string             `json:"hostnames"`
	Technologies         []string             `json:"technologies"`
	Upstream             string               `json:"upstream"`
	CertificateID        *int64               `json:"certificate_id"`
	RedirectHTTPS        bool                 `json:"redirect_https"`
	PreserveHost         bool                 `json:"preserve_host"`
	Enabled              bool                 `json:"enabled"`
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
	siteDeclarations  map[int64][]fieldDeclaration
	contracts         map[int64]*apiContractValidator
	rateState         *sharedRateState
	localGeo          *localGeoPolicy
	managedSets       map[string]signatureSet
	geoData           []byte
	policyBindings    map[int64][]compiledPolicyBinding
	temporaryBlocks   map[int64][]compiledTemporaryBlock
	emergencyRules    map[int64][]compiledEmergencyRule
	canaryCredentials map[int64][]canaryCredentialRecord
	canaries          map[int64]*canaryShadow
	ruleSetWatches    map[int64]*ruleSetWatchShadow
	certificates      map[int64]*tls.Certificate
	version           int64
	routes            map[string]*route
	rules             map[int64][]compiledRule
	capture           map[int64]*capturePolicy
	protection        map[int64]*protectionPolicy
	edgeBlocks        map[int64]*edgeBlockPolicy
	geo               *maxminddb.Reader

	contractEnforcement map[int64]contractEnforcementSettings
}
type accessEvent struct {
	requestID, host, siteName                            string
	replica                                              string
	sequence                                             uint64
	stdoutEmitted                                        bool
	localGeo                                             *localGeoPolicy
	observedCountry, locationSource, locationReferenceIP string
	securityDisabled, securitySamples                    bool
	responseSource                                       string
	listener                                             string
	regions                                              *regionCache
	regionCode, regionName                               string
	network                                              networkAccessResult
	managed                                              managedSignatureResult
	bot                                                  botResult
	websocket                                            *websocketLog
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
	violations                                           []contractViolation
	contractMethod, contractPath                         string
	contractDeclared                                     bool
	evidence                                             *evidenceEvent
	country                                              string
	blocked                                              bool
	signals                                              []string
	exemptions                                           []string
}
type App struct {
	canaryRecorder                canaryRecorder
	ruleSetWatchRecorder          ruleSetWatchRecorder
	crawlers                      *crawlerVerifier
	crawlersOnce                  sync.Once
	identityHTTP                  http.RoundTripper
	identitySlots                 chan struct{}
	connections                   connectionLimiter
	websockets                    websocketSocketLimiter
	upstreamTests                 chan struct{}
	prom                          *gatewayTelemetry
	publicIPHTTP                  http.RoundTripper
	regions                       atomic.Pointer[regionCache]
	geoHTTP                       http.RoundTripper
	managedSlots                  chan struct{}
	managedWaits                  managedWaitQuota
	engines                       *engineCache
	enginesWarmDone               atomic.Bool
	engineWarmMu                  sync.Mutex
	engineWarmStarted             bool
	engineWarmAttempted           map[string]bool
	engineWarmCtx                 context.Context
	engineWarmCancel              context.CancelFunc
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
	simulationTimeout             time.Duration
	agentEndpoint                 agentEndpointLimiter
	explanationWork               chan struct{}
	ruleSetPreviewWork            chan struct{}
	botClearances                 botClearanceCache
	riskScores                    riskLimiter
	riskChallengeFailures         botClearanceCache
	metrics                       liveMetrics
	pathClasses                   pathClassTracker
	deception                     deceptionRuntime
	robots                        robotsCache
	fieldLearning                 *fieldLearningStore
	learningOnce                  sync.Once
	botIntelState                 *botIntelligence
	botIntelOnce                  sync.Once
	replicaID                     string
	feedHTTP                      http.RoundTripper
	cloudflareAPIBase             string
	cloudflareHTTP                http.RoundTripper
	dnsFactory                    func(context.Context, string, *http.Client) (*cloudflareChallenge, error)
	dnsWait                       func(context.Context, string, string) error
	dnsTransport                  http.RoundTripper
	cfg                           Config
	autoTLS                       managementAutoTLS
	db                            *pgxpool.Pool
	active                        atomic.Pointer[snapshot]
	dbOK                          atomic.Bool
	initialized                   atomic.Bool
	rotation                      keyRotation
	access                        chan accessEvent
	accessSequence                atomic.Uint64
	loss                          accessLossCounters
	stdoutDropped                 atomic.Uint64
	spool                         *accessSpool
	spoolOverflow                 atomic.Uint64
	spoolExpired                  atomic.Uint64
	spoolCorrupt                  atomic.Uint64
	spoolWriteFailed              atomic.Uint64
	unexportedAccess              atomic.Int64
	unexportedAudit               atomic.Int64
	backlogSampleFailures         atomic.Int64
	backlogSampleFailing          atomic.Bool
	storageSnapshot               atomic.Pointer[storageStatus]
	storageSampleFailures         atomic.Int64
	storageSampleFailing          atomic.Bool
	liveTotals                    liveTotalsShare
	liveSummaryShare              liveSummaryShare
	// simulationEngines is a test seam: production leaves it nil so a
	// simulation compiles its own short-lived harness engines exactly as
	// before; tests may share an engine cache without changing the product.
	simulationEngines *engineCache
	// testValidationCache memoizes repeated policy compatibility checks in
	// tests only; production leaves it nil and compiles on every save.
	testValidationCache *managedValidationCache
	// testCompileEngine supplies compiled engines in tests: replicas in one
	// test binary share one compiled family per engine key instead of each
	// compiling its own copy. Production leaves it nil, so every compile
	// runs compileManagedSignatures.
	testCompileEngine func(set signatureSet, options managedSignatureOptions) (*managedSignatureRuntime, managedSignatureOptions, error)
	// ruleClock is a test seam: production leaves it nil and rule expiry is
	// compared against the request arrival time; a test may supply a clock
	// to observe expiry without waiting for the wall clock.
	ruleClock func() time.Time
	// canaryRollbackChecked is when the background loop last evaluated the
	// canary rollback trigger, keeping its recent-traffic query off most
	// refresh ticks.
	canaryRollbackChecked atomic.Int64
	admissionOnce         sync.Once
	admission             *connectionAdmission
	trustedProxyCache     atomic.Pointer[trustedProxySet]
	memoryPressureRead    func() (used, limit uint64, ok bool)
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
	a := &App{identitySlots: make(chan struct{}, 8), upstreamTests: make(chan struct{}, 4), notificationTests: make(chan struct{}, 2), simulationWork: make(chan struct{}, 2), simulationTimeout: defaultSimulationTimeout, explanationWork: make(chan struct{}, 4), ruleSetPreviewWork: make(chan struct{}, ruleSetPreviewWorkLimit), botWork: make(chan struct{}, 8), managedSlots: make(chan struct{}, 64), engines: newEngineCache(cfg.ManagedEngineMemory), captureSlots: make(chan struct{}, 64), replicaID: token(), cfg: cfg, db: db, access: make(chan accessEvent, 8192), canaryRecorder: canaryRecorder{ch: make(chan canaryRecord, canaryRecordBuffer)}, ruleSetWatchRecorder: ruleSetWatchRecorder{ch: make(chan ruleSetWatchRecord, ruleSetWatchRecordBuffer)}, memoryPressureRead: readContainerMemory}
	a.prom = newGatewayTelemetry(a)
	if cfg.AccessSpoolDir != "" {
		spool, e := newAccessSpool(cfg.AccessSpoolDir, cfg.AccessSpoolMaxBytes, cfg.AccessSpoolMaxAge)
		if e != nil {
			db.Close()
			return nil, fmt.Errorf("access spool: %w", e)
		}
		a.spool = spool
	}
	if cfg.SnapshotCacheFile != "" {
		if e := a.restoreSnapshotCache(); e != nil {
			slog.Warn("snapshot cache unavailable; database startup required")
		}
	}
	return a, nil
}
func (a *App) Close() {
	a.stopEngineWarm()
	if s := a.active.Load(); s != nil {
		s.rateState.retire()
	}
	if a.db != nil {
		a.db.Close()
	}
}
func (a *App) initialize(ctx context.Context) error {
	schemaVersion, e := embeddedSchemaVersion()
	if e != nil {
		return e
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	lockStart := time.Now()
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(700010)"); e != nil {
		return e
	}
	if wait := time.Since(lockStart); wait >= time.Second {
		slog.Warn("schema initialization waited for the migration lock", "wait", wait.Round(time.Millisecond))
	} else {
		slog.Debug("schema initialization acquired the migration lock", "wait", wait.Round(time.Millisecond))
	}
	var hadSchema, hadDefaultAlertMigration, hadCertificateAlertMigration, schemaCurrent bool
	if e = tx.QueryRow(ctx, "SELECT to_regclass('schema_version') IS NOT NULL").Scan(&hadSchema); e != nil {
		return e
	}
	if hadSchema {
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM schema_version WHERE version=54)").Scan(&hadDefaultAlertMigration); e != nil {
			return e
		}
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM schema_version WHERE version=62)").Scan(&hadCertificateAlertMigration); e != nil {
			return e
		}
		var applied int
		if e = tx.QueryRow(ctx, "SELECT count(*) FROM schema_version WHERE version BETWEEN 1 AND $1", schemaVersion).Scan(&applied); e != nil {
			return e
		}
		schemaCurrent = applied == schemaVersion
	}
	if !schemaCurrent {
		if _, e = tx.Exec(ctx, schema); e != nil {
			return e
		}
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
	if !hadSchema {
		if e = seedDefaultAlertRule(ctx, tx); e != nil {
			return e
		}
	}
	if hadSchema && !hadDefaultAlertMigration {
		if e = offerDefaultAlertRuleOnUpgrade(ctx, tx); e != nil {
			return e
		}
	}
	if hadSchema && !hadCertificateAlertMigration {
		if e = offerCertificateAlertRulesOnUpgrade(ctx, tx); e != nil {
			return e
		}
	}
	if e = upgradeCommunityFollowing(ctx, tx); e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	if e = a.checkSealedKeyIDs(ctx); e != nil {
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
	rotDone := make(chan struct{})
	rotCtx, cancelRot := context.WithCancel(ctx)
	go func() { defer close(rotDone); a.RunWorker(rotCtx, "key-rotation", a.runKeyRotation) }()
	defer func() { cancelRot(); <-rotDone }()
	a.startCanaryRecorder(ctx)
	a.startRuleSetWatchRecorder(ctx)
	robotsDone := make(chan struct{})
	robotsCtx, cancelRobots := context.WithCancel(ctx)
	go func() { defer close(robotsDone); a.RunWorker(robotsCtx, "robots-refresh", a.robotsWorker) }()
	defer func() { cancelRobots(); <-robotsDone }()
	ticker := time.NewTicker(a.cfg.Refresh)
	defer ticker.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		var e error
		if !a.initialized.Load() {
			e = retryDeadlocked(c, a.initialize)
		}
		if e == nil {
			a.promoteDueCanaries(c)
			if a.canaryRollbackCheckDue(time.Now()) {
				a.rollbackTriggeredCanaries(c)
			}
			a.advanceRuleSetWatches(c)
			if _, certErr := a.ensureManagementAutoCertificate(c); certErr != nil {
				slog.Warn("automatic management TLS certificate unavailable; retaining the last certificate", "error", certErr)
			}
			if e = a.sweepOverlays(c); e == nil {
				e = a.refresh(c)
			}
		}
		a.dbOK.Store(e == nil)
		cancel()
		if e != nil {
			slog.Warn("database refresh unavailable; retaining last snapshot", "reason", databaseFailureReason(a.cfg, e))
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
		a.startEngineWarm(old)
		return nil
	}
	next, e := a.buildSnapshot(ctx, tx, version)
	if e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	old := a.activateSnapshot(next)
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
	// key material provide no TLS here. A site restored with such a
	// dependency is saved disabled and recovery pending (#410), so it serves
	// no traffic until the key is restored or the dependency is waived; the
	// skip below still matters for sites enabled before a key was lost.
	// A certificate that loses its sealed key material any other way (database
	// corruption, a partial restore) is silently losing TLS here — say so,
	// loudly, rather than letting the skip mask the damage. The count must run
	// BEFORE the rows query: a query issued between tx.Query and the rows
	// drain is refused with "conn busy", and the warning would never fire.
	var skippedCerts int64
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM certificates WHERE chain_pem<>'' AND (key_cipher IS NULL OR key_id IS NULL)").Scan(&skippedCerts); e == nil && skippedCerts > 0 {
		slog.Warn("config load: skipping certificate(s) without sealed key material; TLS cannot be served until they are re-keyed", "count", skippedCerts)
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
		sealingKey, e := a.cfg.keyFor(kid)
		if e != nil {
			rows.Close()
			return nil, errors.New("unknown encryption key identifier")
		}
		key, e := open(sealingKey, kid+":certificate", enc)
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
	rows, e = tx.Query(ctx, "SELECT s.id,s.name,s.hostnames,s.technologies,s.upstream,s.certificate_id,s.redirect_https,s.preserve_host,s.enabled,s.traffic_profile,s.stream_window_bytes,s.block_title,s.block_contact,s.block_reference,s.upstream_tls,coalesce(h.settings,'{}'::jsonb) FROM sites s LEFT JOIN proxy_headers h ON h.site_id=s.id WHERE s.enabled AND NOT s.recovery_pending")
	if e != nil {
		return nil, e
	}
	next := &snapshot{version: version, routes: map[string]*route{}, certificates: certs}
	for rows.Next() {
		var s Site
		var rawHeaders, rawTLS []byte
		if e = rows.Scan(&s.ID, &s.Name, &s.Hostnames, &s.Technologies, &s.Upstream, &s.CertificateID, &s.RedirectHTTPS, &s.PreserveHost, &s.Enabled, &s.TrafficProfile, &s.StreamWindowBytes, &s.BlockTitle, &s.BlockContact, &s.BlockReference, &rawTLS, &rawHeaders); e != nil {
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
	if e = a.loadCloudflareEdgePolicy(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = loadCanaryCredentials(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadPolicyBindings(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = loadTemporaryBlocks(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = loadEmergencyRules(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadCanaries(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = a.loadRuleSetWatches(ctx, tx, next); e != nil {
		return nil, e
	}
	wireDeceptionActions(next)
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
	if e = loadApplicationDeclarations(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = loadAPIContracts(ctx, tx, next); e != nil {
		return nil, e
	}
	if e = loadAPIContractEnforcement(ctx, tx, next); e != nil {
		return nil, e
	}
	return next, nil
}
