package app

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const snapshotCacheLimit = 64 << 20

// Format 1 stored policy-overwritten rule actions and cannot recover the saved
// intent. Require a database rebuild before trusting a cache from that version.
// Format 4 added per-policy endpoint rate overrides: older caches cannot carry
// them (and older binaries would silently drop them on rollback), so any cache
// from another format is rejected and rebuilt from the database.
// Format 5 added stacked-scope contributors (policy composition): older caches
// cannot attribute composed bindings, so they are rejected and rebuilt.
// Format 6 added per-policy deception settings: older caches cannot carry them,
// so they are rejected and rebuilt from the database.
// Format 7 added per-application field declarations (#301): older caches
// cannot waive declared fields, so they are rejected and rebuilt. Numbered 7
// because the deception work already claimed 6 on main.
// Format 8 added policy canaries (#225): an older cache would silently drop
// every open canary's shadow evaluation, so it is rejected and rebuilt.
// Format 9 added per-binding canary credentials (#245): an older cache cannot
// carry a policy's minted credentials, so it is rejected and rebuilt from the
// database.
// Format 10 added per-application API contract validators (#237 stage 2):
// older caches carry no compiled contract, so they are rejected and rebuilt.
// Numbered 10 because the canary credential work already claimed 9 on main.
// Format 11 added temporary per-application block overlays (#554): older
// caches carry no overlay, so they are rejected and rebuilt from the database.
// Format 12 added per-application emergency rule overlays (#553): older caches
// would silently drop an emergency rule over an assigned policy.
// Format 13 added the policy-rules comparison to an open canary's shadow
// (#356): an older cache would silently drop that would_change dimension.
// Format 14 added per-policy WebSocket control settings (#900): an older
// cache cannot carry the compiled block, so it is rejected and rebuilt.
// Format 15 added rule set watch shadows (#717): an older cache would silently
// drop an open watch's candidate comparison, so it is rejected and rebuilt.
// Format 16 added per-application API contract enforcement settings (#593
// stage 2): an older cache cannot carry the opt-in switches and endpoint
// exceptions, so it is rejected and rebuilt from the database.
// Format 17 added the deception robots.txt option (#372): an older cache
// cannot carry the compiled refresh setting, so it is rejected and rebuilt.
// Format 18 added Cloudflare edge blocklists (#907): an older cache would drop
// the local blocklist Aegis enforces for a connected application, so it is
// rejected and rebuilt from the database.
// Format 19 added the Cloudflare automatic edge block mode (#907 stage 3): an
// older cache would read the mode as off, so it is rejected and rebuilt.
// Format 20 added application identity token signing keys (#1168): an older
// cache could not sign tokens or serve the application JWKS endpoint, so it is
// rejected and rebuilt from the database. Numbered 20 because the Cloudflare
// automatic edge block mode (#907 stage 3) claimed 19 on the default branch.
// Format 21 added the deception hidden_link option (#247): an older cache
// cannot carry the compiled route list, so it is rejected and rebuilt.
// Format 22 added the deception honeypot_field option (#373) for the same
// reason.
const snapshotCacheFormat = 22

type cachedCertificate struct {
	Chain [][]byte
	Key   []byte
}
type cachedRule struct {
	ID                       int64
	Spec                     RuleSpec
	Expires                  time.Time
	PolicyID, PolicyRevision int64
	GroupName, GroupPrefix   string
	GroupMethods             []string
}

// cachedIdentitySigningKey is one application identity token signing key in
// the sealed snapshot cache, carrying its PKCS#8 private key material.
type cachedIdentitySigningKey struct {
	KID         string
	Key         []byte
	Active      bool
	VerifyUntil time.Time
}
type cachedBinding struct {
	ConnectionLimits *connectionLimitSettings
	ConnectionMode   string
	Websocket        *compiledWebsocket
	NetworkAccess    networkAccessSettings
	NetworkMode      string
	ManagedOptions   managedSignatureOptions
	// ManagedSetID names the signature set the binding resolved at archive
	// time (the merged detection-pack set when the pack is on).
	ManagedSetID  string
	EndpointRates []compiledEndpointRate
	Traps         []compiledTrap
	Decoy         compiledDecoy
	// Robots carries the compiled deception robots.txt option (nil off).
	Robots *compiledRobots
	// HiddenLink carries the compiled deception hidden_link option (nil off).
	HiddenLink *compiledHiddenLink
	// HoneypotField carries the compiled deception honeypot_field option (nil off).
	HoneypotField *compiledHoneypotField
	// DeceptionActions is the binding's validated deception action settings;
	// the divert proxy is rebuilt from the restored routes, never cached.
	DeceptionActions *deceptionActionSettings
	// Contributors carries the stacked-scope composition (one entry per
	// contributing policy, composition order); single-policy scopes hold one.
	Contributors []composedPolicyRef
	// CanaryCredentials carries the binding's minted canary credentials so
	// the boot-fast-path snapshot matches trips exactly as a freshly loaded
	// one does. Absent on caches written before canaries existed.
	CanaryCredentials []cachedCanaryCredential
	ID, Revision      int64
	Name              string
	Priority          int
	CIDRs             []string
	Protection        ProtectionSettings
	Rules             []cachedRule
}

// cachedCanaryCredential is one minted canary credential in the sealed
// snapshot cache: the hash of the canonical value plus what a trip names.
type cachedCanaryCredential struct {
	ID        int64      `json:"id"`
	Placement string     `json:"placement"`
	Hash      []byte     `json:"hash"`
	Expires   *time.Time `json:"expires,omitempty"`
}

// cachedTemporaryBlock is one active temporary overlay in the sealed
// snapshot cache.
type cachedTemporaryBlock struct {
	ExpiresAt   time.Time
	SourceCIDRs []string
	PathPrefix  string
	ID, SiteID  int64
}

// cachedEmergencyRule is one active emergency rule overlay in the sealed
// snapshot cache.
type cachedEmergencyRule struct {
	Spec      RuleSpec
	ExpiresAt time.Time
	ID        int64
	SiteID    int64
	RuleID    int64
	Permanent bool
}

// cachedCanary is one open policy canary shadow in the sealed snapshot cache.
type cachedCanary struct {
	PriorRevision   int64
	PendingRevision int64
	WindowEnd       time.Time
	AutoPromote     bool
	ManagedOptions  managedSignatureOptions
	// ManagedSetID names the resolved signature set (the merged detection
	// pack set when DetectionPack is on) and ManagedKey is the shared-engine
	// cache key the refresh computed from it. The engine itself is never
	// cached: it compiles on first use from the replica's engine cache.
	ManagedSetID string
	ManagedKey   string
	// Rules is the pending revision's compiled policy rule set for the
	// policy-rules comparison, for an application without its own technology
	// labels; SiteRules is the set for each application that carries its
	// own. RulesReady says whether they compiled.
	Rules      []cachedRule
	SiteRules  map[int64][]cachedRule
	RulesReady bool
}

// cachedRuleSetWatch is one open rule set watch shadow in the sealed snapshot
// cache: the candidate engine resolution and the watch lifecycle fields.
type cachedRuleSetWatch struct {
	WatchID        int64
	FromSetID      string
	ToSetID        string
	WindowEnd      time.Time
	MinCompared    int64
	AllowedResult  string
	ManagedOptions managedSignatureOptions
	ManagedSetID   string
	ManagedKey     string
}
type cachedEdgeBlock struct {
	Blocked       []string
	Allowed       []string
	AllowlistOnly bool
	AutoMode      string
}
type cachedSnapshot struct {
	EdgeBlocks      map[int64]cachedEdgeBlock
	Canaries        map[int64]cachedCanary
	RuleSetWatches  map[int64]cachedRuleSetWatch
	RateState       *storedRateState
	LocalGeo        *localGeoPolicy
	ManagedSets     map[string]signatureSet
	Declarations    map[int64][]fieldDeclaration
	Contracts       map[int64]json.RawMessage
	Format          int
	At              time.Time
	Version         int64
	Certificates    map[int64]cachedCertificate
	Sites           []Site
	Rules           map[int64][]cachedRule
	Capture         map[int64]TrafficSettings
	Protection      map[int64]ProtectionSettings
	Bindings        map[int64][]cachedBinding
	TemporaryBlocks map[int64][]cachedTemporaryBlock
	EmergencyRules  map[int64][]cachedEmergencyRule
	Geo             []byte

	IdentitySigningKeys []cachedIdentitySigningKey

	ContractEnforcement map[int64]contractEnforcementSettings
}

// resolveCachedBindingSet returns the signature set a cached binding used,
// preferring the archived identity and falling back for older caches to the
// detection-pack derived set when the binding enables the pack.
func resolveCachedBindingSet(s *snapshot, b cachedBinding, options managedSignatureOptions) (signatureSet, bool) {
	if b.ManagedSetID != "" {
		set, ok := s.managedSets[b.ManagedSetID]
		return set, ok
	}
	if options.DetectionPack {
		prefix := options.SetID + "+pack:"
		for id, set := range s.managedSets {
			if strings.HasPrefix(id, prefix) {
				return set, true
			}
		}
	}
	set, ok := s.managedSets[options.SetID]
	return set, ok
}

// cachedPackKeySuffix restores the detection-pack digest suffix the refresh
// appends to the shared-engine key for a merged set.
func cachedPackKeySuffix(setID, optionSetID string) string {
	prefix := optionSetID + "+pack:"
	if strings.HasPrefix(setID, prefix) {
		return "+" + strings.TrimPrefix(setID, prefix)
	}
	return ""
}

func cacheRules(rules []compiledRule) []cachedRule {
	out := make([]cachedRule, 0, len(rules))
	for _, r := range rules {
		// The shared body has no application or action; the cached record
		// keeps both on the entry so the format and restore stay unchanged.
		spec := r.Spec
		spec.Scope.SiteID = r.SiteID
		spec.Action = r.Action
		out = append(out, cachedRule{r.ID, spec, r.Expires, r.PolicyID, r.PolicyRevision, r.GroupName, r.GroupPrefix, r.GroupMethods})
	}
	return out
}

// restoreCanarySiteRules restores the per-application rule set a cached
// canary shadow carries for applications with their own technology labels.
func restoreCanarySiteRules(siteRules map[int64][]cachedRule, pool *ruleCompilePool) (map[int64][]compiledRule, error) {
	out := make(map[int64][]compiledRule, len(siteRules))
	for site, rules := range siteRules {
		restored, e := restoreRules(rules, pool)
		if e != nil {
			return nil, errors.New("cached canary policy rules are invalid")
		}
		out[site] = restored
	}
	return out, nil
}
func restoreRules(rules []cachedRule, pool *ruleCompilePool) ([]compiledRule, error) {
	if len(rules) > maxRulesTotal {
		return nil, errors.New("cache rule capacity exceeded")
	}
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		body, e := pool.intern(r.Spec, r.Spec.Action)
		if e != nil {
			return nil, e
		}
		out = append(out, compiledRule{compiledRuleBody: body, ID: r.ID, SiteID: r.Spec.Scope.SiteID, Action: r.Spec.Action, Expires: r.Expires, PolicyID: r.PolicyID, PolicyRevision: r.PolicyRevision, GroupName: r.GroupName, GroupPrefix: r.GroupPrefix, GroupMethods: r.GroupMethods})
	}
	return out, nil
}
func (a *App) cacheAAD() string {
	identity := sha256.Sum256([]byte(a.cfg.DatabaseURL))
	return a.cfg.KeyID + ":snapshot-cache:v1:" + hex.EncodeToString(identity[:])
}
func (a *App) archiveSnapshot(s *snapshot, now time.Time) ([]byte, error) {
	cache := cachedSnapshot{EdgeBlocks: map[int64]cachedEdgeBlock{}, LocalGeo: s.localGeo, ManagedSets: s.managedSets, Declarations: map[int64][]fieldDeclaration{}, Contracts: map[int64]json.RawMessage{}, ContractEnforcement: map[int64]contractEnforcementSettings{}, Format: snapshotCacheFormat, At: now, Version: s.version, Certificates: map[int64]cachedCertificate{}, Sites: []Site{}, Rules: map[int64][]cachedRule{}, Capture: map[int64]TrafficSettings{}, Protection: map[int64]ProtectionSettings{}, Bindings: map[int64][]cachedBinding{}, TemporaryBlocks: map[int64][]cachedTemporaryBlock{}, EmergencyRules: map[int64][]cachedEmergencyRule{}, Geo: s.geoData, Canaries: map[int64]cachedCanary{}, RuleSetWatches: map[int64]cachedRuleSetWatch{}}
	for site, blocks := range s.temporaryBlocks {
		for _, block := range blocks {
			cache.TemporaryBlocks[site] = append(cache.TemporaryBlocks[site], temporaryBlockJSON(block))
		}
	}
	for site, entries := range s.emergencyRules {
		for _, entry := range entries {
			cache.EmergencyRules[site] = append(cache.EmergencyRules[site], cachedEmergencyRuleJSON(entry))
		}
	}
	for id, shadow := range s.canaries {
		setID := ""
		if shadow.ManagedSet != nil {
			setID = shadow.ManagedSet.ID
		}
		siteRules := map[int64][]cachedRule{}
		for site, rules := range shadow.SiteRules {
			siteRules[site] = cacheRules(rules)
		}
		cache.Canaries[id] = cachedCanary{PriorRevision: shadow.PriorRevision, PendingRevision: shadow.PendingRevision, WindowEnd: shadow.WindowEnd, AutoPromote: shadow.AutoPromote, ManagedOptions: shadow.ManagedOptions, ManagedSetID: setID, ManagedKey: shadow.ManagedKey, Rules: cacheRules(shadow.Rules), SiteRules: siteRules, RulesReady: shadow.RulesReady}
	}
	for id, shadow := range s.ruleSetWatches {
		setID := ""
		if shadow.ManagedSet != nil {
			setID = shadow.ManagedSet.ID
		}
		cache.RuleSetWatches[id] = cachedRuleSetWatch{WatchID: shadow.WatchID, FromSetID: shadow.FromSetID, ToSetID: shadow.ToSetID, WindowEnd: shadow.WindowEnd, MinCompared: shadow.MinCompared, AllowedResult: shadow.AllowedResult, ManagedOptions: shadow.ManagedOptions, ManagedSetID: setID, ManagedKey: shadow.ManagedKey}
	}
	if s.rateState != nil {
		stored := s.rateState.stored
		cache.RateState = &stored
	}
	for site, declarations := range s.siteDeclarations {
		cache.Declarations[site] = declarations
	}
	for site, contract := range s.contracts {
		if contract != nil {
			cache.Contracts[site] = json.RawMessage(contract.document)
		}
	}
	for site, settings := range s.contractEnforcement {
		cache.ContractEnforcement[site] = settings
	}
	for id, cert := range s.certificates {
		key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if e != nil {
			return nil, e
		}
		cache.Certificates[id] = cachedCertificate{cert.Certificate, key}
	}
	seen := map[int64]bool{}
	for _, route := range s.routes {
		if !seen[route.site.ID] {
			seen[route.site.ID] = true
			cache.Sites = append(cache.Sites, route.site)
		}
	}
	for id, rules := range s.rules {
		cache.Rules[id] = cacheRules(rules)
	}
	for id, p := range s.capture {
		cache.Capture[id] = p.Settings
	}
	for id, p := range s.protection {
		cache.Protection[id] = p.ProtectionSettings
	}
	for site, policy := range s.edgeBlocks {
		cachedPolicy := cachedEdgeBlock{AllowlistOnly: policy.allowlistOnly, AutoMode: policy.autoMode}
		for _, prefix := range policy.blocked {
			cachedPolicy.Blocked = append(cachedPolicy.Blocked, cloudflarePrefixEntry(prefix))
		}
		for _, prefix := range policy.allowed {
			cachedPolicy.Allowed = append(cachedPolicy.Allowed, cloudflarePrefixEntry(prefix))
		}
		cache.EdgeBlocks[site] = cachedPolicy
	}
	for site, bindings := range s.policyBindings {
		for _, b := range bindings {
			setID := ""
			if b.ManagedSet != nil {
				setID = b.ManagedSet.ID
			}
			binding := cachedBinding{ConnectionLimits: b.Protection.connectionLimits, ConnectionMode: b.Protection.connectionMode, Websocket: b.Protection.websocket, ManagedOptions: b.ManagedOptions, ManagedSetID: setID, EndpointRates: b.Protection.endpoints, Traps: b.Protection.traps, Decoy: b.Protection.decoy, Robots: b.Protection.robots, HiddenLink: b.Protection.hiddenLink, HoneypotField: b.Protection.honeypotField, DeceptionActions: cachedDeceptionActionSettings(b.DeceptionActions), Contributors: b.Contributors, ID: b.ID, Revision: b.Revision, Name: b.Name, Priority: b.Priority, Protection: b.Protection.ProtectionSettings, Rules: cacheRules(b.Rules), CIDRs: []string{}}
			for hash, ref := range b.canaries {
				cached := cachedCanaryCredential{ID: ref.id, Placement: ref.placement, Hash: hash[:]}
				if !ref.expires.IsZero() {
					expires := ref.expires
					cached.Expires = &expires
				}
				binding.CanaryCredentials = append(binding.CanaryCredentials, cached)
			}
			sort.Slice(binding.CanaryCredentials, func(i, j int) bool { return binding.CanaryCredentials[i].ID < binding.CanaryCredentials[j].ID })
			if b.Protection.network != nil {
				binding.NetworkAccess = b.Protection.network.Settings
				binding.NetworkMode = b.Protection.network.Mode
			}
			for _, cidr := range b.CIDRs {
				binding.CIDRs = append(binding.CIDRs, cidr.String())
			}
			cache.Bindings[site] = append(cache.Bindings[site], binding)
		}
	}
	for _, key := range s.identitySigningKeys {
		plain, err := x509.MarshalPKCS8PrivateKey(key.key)
		if err != nil {
			return nil, err
		}
		cache.IdentitySigningKeys = append(cache.IdentitySigningKeys, cachedIdentitySigningKey{KID: key.kid, Key: plain, Active: key.active, VerifyUntil: key.verifyUntil})
	}
	raw, e := json.Marshal(cache)
	if e != nil {
		return nil, e
	}
	if len(raw) > snapshotCacheLimit {
		return nil, errors.New("snapshot cache is too large")
	}
	return seal(a.cfg.Key, a.cacheAAD(), raw)
}
func (a *App) decodeSnapshot(ciphertext []byte, now time.Time) (*snapshot, error) {
	raw, e := open(a.cfg.Key, a.cacheAAD(), ciphertext)
	if e != nil {
		return nil, e
	}
	var cached cachedSnapshot
	if e = json.Unmarshal(raw, &cached); e != nil {
		return nil, e
	}
	age := a.cfg.SnapshotCacheMaxAge
	if age <= 0 {
		age = 24 * time.Hour
	}
	if cached.Format != snapshotCacheFormat || cached.Version < 1 || cached.At.IsZero() || now.Sub(cached.At) > age || cached.At.After(now.Add(5*time.Minute)) {
		return nil, errors.New("snapshot cache format or freshness rejected")
	}
	s := &snapshot{managedSets: map[string]signatureSet{}, version: cached.Version, rulePool: newRuleCompilePool(), certificates: map[int64]*tls.Certificate{}, routes: map[string]*route{}, rules: map[int64][]compiledRule{}, capture: map[int64]*capturePolicy{}, protection: map[int64]*protectionPolicy{}, edgeBlocks: map[int64]*edgeBlockPolicy{}, policyBindings: map[int64][]compiledPolicyBinding{}, temporaryBlocks: map[int64][]compiledTemporaryBlock{}, emergencyRules: map[int64][]compiledEmergencyRule{}, siteDeclarations: map[int64][]fieldDeclaration{}, contracts: map[int64]*apiContractValidator{}, contractEnforcement: map[int64]contractEnforcementSettings{}}
	pool := s.compilePool()
	if len(cached.IdentitySigningKeys) > identitySigningKeyMax {
		return nil, errors.New("cached identity signing key capacity exceeded")
	}
	for _, key := range cached.IdentitySigningKeys {
		parsed, err := parseIdentitySigningKey(key.Key)
		if err != nil {
			return nil, errors.New("cached identity signing key is invalid")
		}
		s.identitySigningKeys = append(s.identitySigningKeys, applicationIdentitySigningKey{kid: key.KID, key: parsed, active: key.Active, verifyUntil: key.VerifyUntil})
	}
	for site, blocks := range cached.TemporaryBlocks {
		if len(blocks) > maxActiveTemporaryBlocks {
			return nil, errors.New("cached temporary block capacity exceeded")
		}
		for _, block := range blocks {
			restored, e := restoreTemporaryBlock(block)
			if e != nil {
				return nil, e
			}
			s.temporaryBlocks[site] = append(s.temporaryBlocks[site], restored)
		}
	}
	for site, entries := range cached.EmergencyRules {
		if len(entries) > maxActiveEmergencyRules {
			return nil, errors.New("cached emergency rule capacity exceeded")
		}
		for _, entry := range entries {
			restored, e := restoreEmergencyRule(entry)
			if e != nil {
				return nil, e
			}
			s.emergencyRules[site] = append(s.emergencyRules[site], restored)
		}
	}
	for site, declarations := range cached.Declarations {
		normalized, e := normalizeFieldDeclarations(declarations)
		if e != nil {
			return nil, e
		}
		if len(normalized) > declarationLimit {
			return nil, errors.New("invalid cached declaration count")
		}
		s.siteDeclarations[site] = normalized
	}
	for site, document := range cached.Contracts {
		validator, e := compileAPIContract(document)
		if e != nil {
			return nil, errors.New("invalid cached API contract")
		}
		s.contracts[site] = validator
	}
	for site, settings := range cached.ContractEnforcement {
		normalized, e := normalizeContractEnforcement(settings)
		if e != nil {
			return nil, errors.New("invalid cached API contract enforcement")
		}
		s.contractEnforcement[site] = normalized
	}
	if cached.RateState != nil {
		s.rateState, e = a.compileRateState(*cached.RateState)
		if e != nil {
			return nil, e
		}
	}
	for id, set := range cached.ManagedSets {
		if e := validateCachedSignatureSet(id, set); e != nil {
			return nil, e
		}
		s.managedSets[id] = set
	}
	for id, cert := range cached.Certificates {
		var chain []byte
		for _, block := range cert.Chain {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block})...)
		}
		pair, e := tls.X509KeyPair(chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: cert.Key}))
		if e != nil {
			return nil, e
		}
		pair.Leaf, e = x509.ParseCertificate(pair.Certificate[0])
		if e != nil {
			return nil, e
		}
		s.certificates[id] = &pair
	}
	for _, site := range cached.Sites {
		target, e := url.Parse(site.Upstream)
		if e != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") {
			return nil, errors.New("invalid cached upstream")
		}
		headers := HeaderSettings{}
		if site.Headers != nil {
			headers = *site.Headers
		}
		headers, e = normalizeHeaders(headers)
		if e != nil {
			return nil, e
		}
		if e = normalizeSiteTraffic(&site); e != nil {
			return nil, e
		}
		site.Headers = &headers
		r := &route{site: site, proxy: newSiteProxy(target, site, headers, a)}
		if site.CertificateID != nil {
			r.cert = s.certificates[*site.CertificateID]
			if r.cert == nil {
				return nil, errors.New("missing cached certificate")
			}
		}
		for _, host := range site.Hostnames {
			if r.cert != nil && r.cert.Leaf.VerifyHostname(host) != nil {
				return nil, errors.New("cached hostname coverage rejected")
			}
			if requestHost(host) != host || host == "" {
				return nil, errors.New("invalid cached hostname")
			}
			if _, exists := s.routes[host]; exists {
				return nil, errors.New("duplicate cached hostname")
			}
			s.routes[host] = r
		}
	}
	for id, rules := range cached.Rules {
		s.rules[id], e = restoreRules(rules, pool)
		if e != nil {
			return nil, e
		}
	}
	for id, settings := range cached.Capture {
		if e = validateTrafficSettings(settings); e != nil {
			return nil, e
		}
		s.capture[id] = &capturePolicy{Settings: settings, budget: &captureBudget{}, redactors: evidenceRedactors(settings)}
	}
	for id, settings := range cached.Protection {
		s.protection[id], e = compileProtection(settings)
		if e != nil {
			return nil, e
		}
	}
	for site, settings := range cached.EdgeBlocks {
		s.edgeBlocks[site], e = compileEdgeBlockPolicy(edgeBlockSettings(settings))
		if e != nil {
			return nil, errors.New("invalid cached Cloudflare edge blocklist")
		}
	}
	for site, bindings := range cached.Bindings {
		if len(bindings) > 10 {
			return nil, errors.New("cache policy capacity exceeded")
		}
		defaults := 0
		previous := -1
		for _, b := range bindings {
			p, e := compileProtection(b.Protection)
			if e != nil {
				return nil, e
			}
			p.connectionLimits, e = normalizeConnectionLimits(b.ConnectionLimits)
			if e != nil {
				return nil, e
			}
			p.connectionMode = b.ConnectionMode
			p.websocket, e = validateCachedWebsocket(b.Websocket)
			if e != nil {
				return nil, e
			}
			if p.connectionLimits != nil && p.connectionMode != "off" && p.connectionMode != "observe" && p.connectionMode != "block" {
				return nil, errors.New("invalid cached connection mode")
			}
			p.endpoints, e = validateCachedEndpointRates(b.EndpointRates)
			if e != nil {
				return nil, e
			}
			p.traps, e = validateCachedTraps(b.Traps)
			if e != nil {
				return nil, e
			}
			p.decoy, e = validateCachedDecoy(b.Decoy)
			if e != nil {
				return nil, e
			}
			p.robots, e = validateCachedRobots(b.Robots)
			if e != nil {
				return nil, e
			}
			p.hiddenLink, e = validateCachedHiddenLink(b.HiddenLink)
			if e != nil {
				return nil, e
			}
			p.honeypotField, e = validateCachedHoneypotField(b.HoneypotField)
			if e != nil {
				return nil, e
			}
			p.budgetScope = b.ID
			p.network, e = compileNetworkAccess(b.NetworkAccess, b.NetworkMode)
			if e != nil {
				return nil, e
			}
			options, e := normalizeManagedSignatures(b.ManagedOptions)
			if e != nil {
				return nil, e
			}
			contributors := b.Contributors
			if len(contributors) == 0 {
				// A composed binding always carries at least its lead; treat a
				// missing list as the lead alone so the cache still restores.
				contributors = []composedPolicyRef{{ID: b.ID, Revision: b.Revision, Name: b.Name, Priority: b.Priority}}
			}
			if len(contributors) > policyCompositionLimit {
				return nil, errors.New("cached policy composition capacity exceeded")
			}
			if contributors[0].ID != b.ID || contributors[0].Revision != b.Revision {
				return nil, errors.New("invalid cached policy composition order")
			}
			binding := compiledPolicyBinding{ManagedOptions: options, Contributors: contributors, ID: b.ID, Revision: b.Revision, Name: b.Name, Priority: b.Priority, Protection: p}
			for _, cached := range b.CanaryCredentials {
				if len(cached.Hash) != 32 {
					return nil, errors.New("invalid cached canary credential hash")
				}
				var hash [32]byte
				copy(hash[:], cached.Hash)
				ref := canaryRef{id: cached.ID, placement: cached.Placement}
				if cached.Expires != nil {
					ref.expires = *cached.Expires
				}
				if binding.canaries == nil {
					binding.canaries = map[[32]byte]canaryRef{}
				}
				binding.canaries[hash] = ref
			}
			// Stacked scopes may share a priority (ties break by policy id at
			// compile), so ordering is non-decreasing rather than strict.
			if b.Priority < previous {
				return nil, errors.New("invalid cached policy ordering")
			}
			previous = b.Priority
			for _, cidr := range b.CIDRs {
				prefix, e := netip.ParsePrefix(cidr)
				if e != nil || prefix.Bits() == 0 {
					return nil, errors.New("invalid cached policy CIDR")
				}
				binding.CIDRs = append(binding.CIDRs, prefix)
			}
			if len(b.CIDRs) == 0 {
				defaults++
				if b.Priority != 10000 {
					return nil, errors.New("invalid cached default policy")
				}
			}
			if options.Mode != "off" {
				set, ok := resolveCachedBindingSet(s, b, options)
				if !ok {
					return nil, errors.New("cached signature set missing")
				}
				// Validate against the restored set exactly as a refresh
				// would; the engine itself compiles on first use.
				validated, e := validateManagedOptions(set, options)
				if e != nil {
					return nil, e
				}
				binding.ManagedOptions = validated
				binding.ManagedKey = managedEngineKey(validated) + cachedPackKeySuffix(set.ID, options.SetID)
				binding.ManagedSet = &set
			}
			binding.Rules, e = restoreRules(b.Rules, pool)
			if e != nil {
				return nil, e
			}
			if b.DeceptionActions != nil {
				if e := validateDeceptionActionSettings(b.DeceptionActions); e != nil {
					return nil, e
				}
				if settings := normalizeDeceptionActions(b.DeceptionActions); settings != nil {
					target, e := divertTargetFor(settings.DivertUpstream)
					if e != nil {
						return nil, errors.New("invalid cached deception divert upstream")
					}
					binding.DeceptionActions = &compiledDeceptionActions{Settings: *settings, DivertTarget: target}
				}
			}
			s.policyBindings[site] = append(s.policyBindings[site], binding)
		}
		if len(bindings) > 0 && defaults != 1 {
			return nil, errors.New("cached policy fallback missing")
		}
	}
	s.ruleSetWatches = map[int64]*ruleSetWatchShadow{}
	for id, c := range cached.RuleSetWatches {
		options, e := normalizeManagedSignatures(c.ManagedOptions)
		if e != nil {
			return nil, e
		}
		shadow := &ruleSetWatchShadow{WatchID: c.WatchID, PolicyID: id, FromSetID: c.FromSetID, ToSetID: c.ToSetID, WindowEnd: c.WindowEnd, MinCompared: c.MinCompared, AllowedResult: c.AllowedResult, ManagedOptions: options}
		if options.Mode != "off" && options.Mode != "" {
			set, ok := s.managedSets[c.ManagedSetID]
			if !ok {
				return nil, errors.New("cached rule set watch signature set missing")
			}
			validated, e := validateManagedOptions(set, options)
			if e != nil {
				return nil, e
			}
			key := managedEngineKey(validated)
			if c.ManagedKey != key && !strings.HasPrefix(c.ManagedKey, key+"+") {
				return nil, errors.New("cached rule set watch engine key mismatch")
			}
			shadow.ManagedOptions = validated
			shadow.ManagedKey = c.ManagedKey
			shadow.ManagedSet = &set
		}
		s.ruleSetWatches[id] = shadow
	}
	s.canaries = map[int64]*canaryShadow{}
	for id, c := range cached.Canaries {
		options, e := normalizeManagedSignatures(c.ManagedOptions)
		if e != nil {
			return nil, e
		}
		shadow := &canaryShadow{PolicyID: id, PriorRevision: c.PriorRevision, PendingRevision: c.PendingRevision, WindowEnd: c.WindowEnd, AutoPromote: c.AutoPromote, ManagedOptions: options, RulesReady: c.RulesReady}
		rules, e := restoreRules(c.Rules, pool)
		if e != nil {
			return nil, errors.New("cached canary policy rules are invalid")
		}
		shadow.Rules = rules
		siteRules, restoreErr := restoreCanarySiteRules(c.SiteRules, pool)
		if restoreErr != nil {
			return nil, restoreErr
		}
		shadow.SiteRules = siteRules
		if options.Mode != "off" && options.Mode != "" {
			set, ok := s.managedSets[c.ManagedSetID]
			if !ok {
				return nil, errors.New("cached canary signature set missing")
			}
			// Validate against the restored set exactly as a refresh
			// would; the engine itself compiles on first use.
			validated, e := validateManagedOptions(set, options)
			if e != nil {
				return nil, e
			}
			// The key must be the one a refresh derives from the same
			// validated options, including a detection pack digest; a
			// key that drifted from its options could reuse a wrong
			// engine for the shadow.
			key := managedEngineKey(validated)
			if c.ManagedKey != key && !strings.HasPrefix(c.ManagedKey, key+"+") {
				return nil, errors.New("cached canary engine key mismatch")
			}
			shadow.ManagedOptions = validated
			shadow.ManagedKey = c.ManagedKey
			shadow.ManagedSet = &set
		}
		s.canaries[id] = shadow
	}
	if len(cached.Geo) > 0 {
		s.geo, e = maxminddb.OpenBytes(cached.Geo)
		if e != nil {
			return nil, e
		}
		s.geoData = cached.Geo
	}
	if cached.LocalGeo != nil {
		if _, e := normalizeLocalPublicIP(cached.LocalGeo.PublicIP); e != nil {
			return nil, e
		}
		if len(cached.LocalGeo.Prefixes) > 1024 {
			return nil, errors.New("invalid cached local object count")
		}
		for prefix := range cached.LocalGeo.Prefixes {
			if !prefix.IsValid() || prefix.Bits() == 0 {
				return nil, errors.New("invalid cached local object")
			}
		}
		s.localGeo = cached.LocalGeo
		s.localGeo.reader = s.geo
	}
	wireDeceptionActions(s)
	return s, nil
}

// Cache files are optional, sealed and written only from database-confirmed snapshots.
func (a *App) persistSnapshot(s *snapshot) {
	if a.cfg.SnapshotCacheFile == "" {
		return
	}
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	if a.cacheVersion == s.version && time.Since(a.cacheAt) < 5*time.Minute {
		return
	}
	e := a.writeSnapshotCache(s)
	a.cacheAvailable.Store(e == nil)
	if e != nil {
		slog.Warn("snapshot cache write unavailable; previous file retained")
		return
	}
	a.cacheVersion = s.version
	a.cacheAt = time.Now()
}
func (a *App) writeSnapshotCache(s *snapshot) error {
	sealed, e := a.archiveSnapshot(s, time.Now())
	if e != nil {
		return e
	}
	file, e := os.CreateTemp(filepath.Dir(a.cfg.SnapshotCacheFile), ".aegis-snapshot-*")
	if e != nil {
		return e
	}
	name := file.Name()
	defer os.Remove(name)
	defer file.Close()
	if e = file.Chmod(0600); e != nil {
		return e
	}
	if _, e = file.Write(sealed); e != nil {
		return e
	}
	if e = file.Sync(); e != nil {
		return e
	}
	if e = file.Close(); e != nil {
		return e
	}
	if e = os.Rename(name, a.cfg.SnapshotCacheFile); e != nil {
		return e
	}
	directory, e := os.Open(filepath.Dir(a.cfg.SnapshotCacheFile))
	if e == nil {
		defer directory.Close()
		if e = directory.Sync(); e != nil {
			return e
		}
	}
	return nil
}
func (a *App) restoreSnapshotCache() error {
	file, e := os.Open(a.cfg.SnapshotCacheFile)
	if e != nil {
		return e
	}
	defer file.Close()
	info, e := file.Stat()
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > snapshotCacheLimit+64 {
		return errors.New("snapshot cache file permissions or size rejected")
	}
	sealed, e := io.ReadAll(io.LimitReader(file, snapshotCacheLimit+65))
	if e != nil {
		return e
	}
	if len(sealed) > snapshotCacheLimit+64 {
		return errors.New("snapshot cache size rejected")
	}
	s, e := a.decodeSnapshot(sealed, time.Now())
	if e != nil {
		return e
	}
	a.activateSnapshot(s)
	a.cacheRestored.Store(true)
	a.cacheAvailable.Store(true)
	return nil
}
