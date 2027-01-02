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
// Format 23 added per-application Under attack switches (#1427): an older
// cache cannot carry the overlay, so it is rejected and rebuilt from the
// database.
const snapshotCacheFormat = 23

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

// cachedUnderAttack is one active per-application Under attack switch in the
// sealed snapshot cache.
type cachedUnderAttack struct {
	ExpiresAt time.Time
	ID        int64
	SiteID    int64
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
	UnderAttack     map[int64]cachedUnderAttack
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
	cache := cachedSnapshot{EdgeBlocks: map[int64]cachedEdgeBlock{}, LocalGeo: s.localGeo, ManagedSets: s.managedSets, Declarations: map[int64][]fieldDeclaration{}, Contracts: map[int64]json.RawMessage{}, ContractEnforcement: map[int64]contractEnforcementSettings{}, Format: snapshotCacheFormat, At: now, Version: s.version, Certificates: map[int64]cachedCertificate{}, Sites: []Site{}, Rules: map[int64][]cachedRule{}, Capture: map[int64]TrafficSettings{}, Protection: map[int64]ProtectionSettings{}, Bindings: map[int64][]cachedBinding{}, TemporaryBlocks: map[int64][]cachedTemporaryBlock{}, UnderAttack: map[int64]cachedUnderAttack{}, EmergencyRules: map[int64][]cachedEmergencyRule{}, Geo: s.geoData, Canaries: map[int64]cachedCanary{}, RuleSetWatches: map[int64]cachedRuleSetWatch{}}
	for site, entry := range s.underAttack {
		cache.UnderAttack[site] = cachedUnderAttack{ID: entry.ID, SiteID: entry.SiteID, ExpiresAt: entry.ExpiresAt}
	}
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
	cached, e := decodeCachedSnapshot(a, ciphertext, now)
	if e != nil {
		return nil, e
	}
	s := newDecodedSnapshot(cached)
	pool := s.compilePool()
	if e = restoreCachedAuxiliaryRecords(s, cached); e != nil {
		return nil, e
	}
	if e = restoreCachedApplicationRecords(s, cached); e != nil {
		return nil, e
	}
	if e = restoreCachedRuntimeState(s, a, cached); e != nil {
		return nil, e
	}
	if e = restoreCachedSites(s, cached, a); e != nil {
		return nil, e
	}
	if e = restoreCachedPolicies(s, cached, pool); e != nil {
		return nil, e
	}
	if e = restoreCachedBindings(s, cached.Bindings, pool); e != nil {
		return nil, e
	}
	if e = restoreCachedShadows(s, cached, pool); e != nil {
		return nil, e
	}
	if e = restoreCachedGeo(s, cached); e != nil {
		return nil, e
	}
	wireDeceptionActions(s)
	return s, nil
}

// decodeCachedSnapshot opens the sealed cache, decodes its JSON payload and
// checks that the format and age are accepted.
func decodeCachedSnapshot(a *App, ciphertext []byte, now time.Time) (cachedSnapshot, error) {
	raw, e := open(a.cfg.Key, a.cacheAAD(), ciphertext)
	if e != nil {
		return cachedSnapshot{}, e
	}
	var cached cachedSnapshot
	if e = json.Unmarshal(raw, &cached); e != nil {
		return cachedSnapshot{}, e
	}
	if e = validateCachedFreshness(cached, a.cfg.SnapshotCacheMaxAge, now); e != nil {
		return cachedSnapshot{}, e
	}
	return cached, nil
}

// validateCachedFreshness rejects a cache from another format or one older
// than the configured maximum age (default 24 hours).
func validateCachedFreshness(cached cachedSnapshot, configuredAge time.Duration, now time.Time) error {
	age := configuredAge
	if age <= 0 {
		age = 24 * time.Hour
	}
	if cached.Format != snapshotCacheFormat || cached.Version < 1 || cached.At.IsZero() || now.Sub(cached.At) > age || cached.At.After(now.Add(5*time.Minute)) {
		return errors.New("snapshot cache format or freshness rejected")
	}
	return nil
}

// newDecodedSnapshot creates the empty runtime snapshot that the restore steps
// fill from the decoded cache.
func newDecodedSnapshot(cached cachedSnapshot) *snapshot {
	return &snapshot{managedSets: map[string]signatureSet{}, version: cached.Version, rulePool: newRuleCompilePool(), certificates: map[int64]*tls.Certificate{}, routes: map[string]*route{}, rules: map[int64][]compiledRule{}, capture: map[int64]*capturePolicy{}, protection: map[int64]*protectionPolicy{}, edgeBlocks: map[int64]*edgeBlockPolicy{}, policyBindings: map[int64][]compiledPolicyBinding{}, temporaryBlocks: map[int64][]compiledTemporaryBlock{}, underAttack: map[int64]compiledUnderAttack{}, emergencyRules: map[int64][]compiledEmergencyRule{}, siteDeclarations: map[int64][]fieldDeclaration{}, contracts: map[int64]*apiContractValidator{}, contractEnforcement: map[int64]contractEnforcementSettings{}}
}

// restoreCachedAuxiliaryRecords restores identity keys and the temporary and
// emergency rule overlays.
func restoreCachedAuxiliaryRecords(s *snapshot, cached cachedSnapshot) error {
	if e := restoreIdentitySigningKeys(s, cached.IdentitySigningKeys); e != nil {
		return e
	}
	if e := restoreTemporaryBlocks(s, cached.TemporaryBlocks); e != nil {
		return e
	}
	if e := restoreUnderAttack(s, cached.UnderAttack); e != nil {
		return e
	}
	return restoreEmergencyRules(s, cached.EmergencyRules)
}

func restoreUnderAttack(s *snapshot, entries map[int64]cachedUnderAttack) error {
	for site, entry := range entries {
		if entry.ID < 1 || entry.SiteID < 1 || entry.SiteID != site || entry.ExpiresAt.IsZero() {
			return errors.New("invalid cached under attack switch")
		}
		s.underAttack[site] = compiledUnderAttack{ID: entry.ID, SiteID: entry.SiteID, ExpiresAt: entry.ExpiresAt}
	}
	return nil
}

func restoreIdentitySigningKeys(s *snapshot, keys []cachedIdentitySigningKey) error {
	if len(keys) > identitySigningKeyMax {
		return errors.New("cached identity signing key capacity exceeded")
	}
	for _, key := range keys {
		parsed, err := parseIdentitySigningKey(key.Key)
		if err != nil {
			return errors.New("cached identity signing key is invalid")
		}
		s.identitySigningKeys = append(s.identitySigningKeys, applicationIdentitySigningKey{kid: key.KID, key: parsed, active: key.Active, verifyUntil: key.VerifyUntil})
	}
	return nil
}

func restoreTemporaryBlocks(s *snapshot, blocks map[int64][]cachedTemporaryBlock) error {
	for site, entries := range blocks {
		if len(entries) > maxActiveTemporaryBlocks {
			return errors.New("cached temporary block capacity exceeded")
		}
		for _, block := range entries {
			restored, e := restoreTemporaryBlock(block)
			if e != nil {
				return e
			}
			s.temporaryBlocks[site] = append(s.temporaryBlocks[site], restored)
		}
	}
	return nil
}

func restoreEmergencyRules(s *snapshot, entries map[int64][]cachedEmergencyRule) error {
	for site, rules := range entries {
		if len(rules) > maxActiveEmergencyRules {
			return errors.New("cached emergency rule capacity exceeded")
		}
		for _, entry := range rules {
			restored, e := restoreEmergencyRule(entry)
			if e != nil {
				return e
			}
			s.emergencyRules[site] = append(s.emergencyRules[site], restored)
		}
	}
	return nil
}

// restoreCachedApplicationRecords restores field declarations, API contracts
// and API contract enforcement settings.
func restoreCachedApplicationRecords(s *snapshot, cached cachedSnapshot) error {
	if e := restoreCachedFieldDeclarations(s, cached.Declarations); e != nil {
		return e
	}
	if e := restoreCachedContracts(s, cached.Contracts); e != nil {
		return e
	}
	return restoreCachedContractEnforcement(s, cached.ContractEnforcement)
}

func restoreCachedFieldDeclarations(s *snapshot, declarations map[int64][]fieldDeclaration) error {
	for site, values := range declarations {
		normalized, e := normalizeFieldDeclarations(values)
		if e != nil {
			return e
		}
		if len(normalized) > declarationLimit {
			return errors.New("invalid cached declaration count")
		}
		s.siteDeclarations[site] = normalized
	}
	return nil
}

func restoreCachedContracts(s *snapshot, contracts map[int64]json.RawMessage) error {
	for site, document := range contracts {
		validator, e := compileAPIContract(document)
		if e != nil {
			return errors.New("invalid cached API contract")
		}
		s.contracts[site] = validator
	}
	return nil
}

func restoreCachedContractEnforcement(s *snapshot, settings map[int64]contractEnforcementSettings) error {
	for site, value := range settings {
		normalized, e := normalizeContractEnforcement(value)
		if e != nil {
			return errors.New("invalid cached API contract enforcement")
		}
		s.contractEnforcement[site] = normalized
	}
	return nil
}

// restoreCachedRuntimeState restores the rate state, signature sets and
// certificates that request handling consults.
func restoreCachedRuntimeState(s *snapshot, a *App, cached cachedSnapshot) error {
	if e := restoreCachedRateState(s, a, cached.RateState); e != nil {
		return e
	}
	if e := restoreCachedManagedSets(s, cached.ManagedSets); e != nil {
		return e
	}
	return restoreCachedCertificates(s, cached.Certificates)
}

func restoreCachedRateState(s *snapshot, a *App, stored *storedRateState) error {
	if stored == nil {
		return nil
	}
	compiled, e := a.compileRateState(*stored)
	if e != nil {
		return e
	}
	s.rateState = compiled
	return nil
}

func restoreCachedManagedSets(s *snapshot, sets map[string]signatureSet) error {
	for id, set := range sets {
		if e := validateCachedSignatureSet(id, set); e != nil {
			return e
		}
		s.managedSets[id] = set
	}
	return nil
}

func restoreCachedCertificates(s *snapshot, certificates map[int64]cachedCertificate) error {
	for id, cert := range certificates {
		var chain []byte
		for _, block := range cert.Chain {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block})...)
		}
		pair, e := tls.X509KeyPair(chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: cert.Key}))
		if e != nil {
			return e
		}
		pair.Leaf, e = x509.ParseCertificate(pair.Certificate[0])
		if e != nil {
			return e
		}
		s.certificates[id] = &pair
	}
	return nil
}

// restoreCachedSites restores each application, validates its upstream,
// headers, traffic profile and certificate, and registers every hostname.
func restoreCachedSites(s *snapshot, cached cachedSnapshot, a *App) error {
	for _, site := range cached.Sites {
		if e := restoreCachedSite(s, site, a); e != nil {
			return e
		}
	}
	return nil
}

func restoreCachedSite(s *snapshot, site Site, a *App) error {
	r, e := cachedSiteRoute(s, site, a)
	if e != nil {
		return e
	}
	for _, host := range r.site.Hostnames {
		if r.cert != nil && r.cert.Leaf.VerifyHostname(host) != nil {
			return errors.New("cached hostname coverage rejected")
		}
		if requestHost(host) != host || host == "" {
			return errors.New("invalid cached hostname")
		}
		if _, exists := s.routes[host]; exists {
			return errors.New("duplicate cached hostname")
		}
		s.routes[host] = r
	}
	return nil
}

func cachedSiteRoute(s *snapshot, site Site, a *App) (*route, error) {
	target, e := cachedSiteUpstream(site.Upstream)
	if e != nil {
		return nil, e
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
	return r, nil
}

func cachedSiteUpstream(raw string) (*url.URL, error) {
	target, e := url.Parse(raw)
	if e != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return nil, errors.New("invalid cached upstream")
	}
	return target, nil
}

// restoreCachedPolicies restores policy rules, traffic capture, protection
// settings and Cloudflare edge blocklists.
func restoreCachedPolicies(s *snapshot, cached cachedSnapshot, pool *ruleCompilePool) error {
	if e := restoreCachedRules(s, cached.Rules, pool); e != nil {
		return e
	}
	if e := restoreCachedCapture(s, cached.Capture); e != nil {
		return e
	}
	if e := restoreCachedProtection(s, cached.Protection); e != nil {
		return e
	}
	return restoreCachedEdgeBlocks(s, cached.EdgeBlocks)
}

func restoreCachedRules(s *snapshot, rules map[int64][]cachedRule, pool *ruleCompilePool) error {
	for id, entries := range rules {
		restored, e := restoreRules(entries, pool)
		if e != nil {
			return e
		}
		s.rules[id] = restored
	}
	return nil
}

func restoreCachedCapture(s *snapshot, settings map[int64]TrafficSettings) error {
	for id, value := range settings {
		if e := validateTrafficSettings(value); e != nil {
			return e
		}
		s.capture[id] = &capturePolicy{Settings: value, budget: &captureBudget{}, redactors: evidenceRedactors(value)}
	}
	return nil
}

func restoreCachedProtection(s *snapshot, settings map[int64]ProtectionSettings) error {
	for id, value := range settings {
		compiled, e := compileProtection(value)
		if e != nil {
			return e
		}
		s.protection[id] = compiled
	}
	return nil
}

func restoreCachedEdgeBlocks(s *snapshot, blocks map[int64]cachedEdgeBlock) error {
	for site, settings := range blocks {
		compiled, e := compileEdgeBlockPolicy(edgeBlockSettings(settings))
		if e != nil {
			return errors.New("invalid cached Cloudflare edge blocklist")
		}
		s.edgeBlocks[site] = compiled
	}
	return nil
}

// restoreCachedBindings restores each application's policy bindings.
func restoreCachedBindings(s *snapshot, bindings map[int64][]cachedBinding, pool *ruleCompilePool) error {
	for site, entries := range bindings {
		if e := restoreSiteBindings(s, site, entries, pool); e != nil {
			return e
		}
	}
	return nil
}

func restoreSiteBindings(s *snapshot, site int64, entries []cachedBinding, pool *ruleCompilePool) error {
	if len(entries) > 10 {
		return errors.New("cache policy capacity exceeded")
	}
	defaults := 0
	previous := -1
	for _, b := range entries {
		binding, isDefault, e := restoreCachedBinding(s, b, previous, pool)
		if e != nil {
			return e
		}
		if isDefault {
			defaults++
		}
		previous = b.Priority
		s.policyBindings[site] = append(s.policyBindings[site], binding)
	}
	if len(entries) > 0 && defaults != 1 {
		return errors.New("cached policy fallback missing")
	}
	return nil
}

func restoreCachedBinding(s *snapshot, b cachedBinding, previous int, pool *ruleCompilePool) (compiledPolicyBinding, bool, error) {
	p, e := restoreBindingProtection(b)
	if e != nil {
		return compiledPolicyBinding{}, false, e
	}
	if e = applyBindingDeceptionAndNetwork(p, b); e != nil {
		return compiledPolicyBinding{}, false, e
	}
	options, contributors, e := cachedBindingComposition(b)
	if e != nil {
		return compiledPolicyBinding{}, false, e
	}
	binding := compiledPolicyBinding{ManagedOptions: options, Contributors: contributors, ID: b.ID, Revision: b.Revision, Name: b.Name, Priority: b.Priority, Protection: p}
	if e = restoreBindingCanaries(b, &binding); e != nil {
		return compiledPolicyBinding{}, false, e
	}
	isDefault, e := restoreBindingCIDRs(&binding, b, previous)
	if e != nil {
		return compiledPolicyBinding{}, false, e
	}
	if e = resolveBindingManagedSet(s, b, options, &binding); e != nil {
		return compiledPolicyBinding{}, false, e
	}
	if e = restoreBindingRulesAndActions(&binding, b, pool); e != nil {
		return compiledPolicyBinding{}, false, e
	}
	return binding, isDefault, nil
}

func restoreBindingProtection(b cachedBinding) (*protectionPolicy, error) {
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
	return p, nil
}

func applyBindingDeceptionAndNetwork(p *protectionPolicy, b cachedBinding) error {
	var e error
	p.endpoints, e = validateCachedEndpointRates(b.EndpointRates)
	if e != nil {
		return e
	}
	p.traps, e = validateCachedTraps(b.Traps)
	if e != nil {
		return e
	}
	p.decoy, e = validateCachedDecoy(b.Decoy)
	if e != nil {
		return e
	}
	p.robots, e = validateCachedRobots(b.Robots)
	if e != nil {
		return e
	}
	p.hiddenLink, e = validateCachedHiddenLink(b.HiddenLink)
	if e != nil {
		return e
	}
	p.honeypotField, e = validateCachedHoneypotField(b.HoneypotField)
	if e != nil {
		return e
	}
	p.budgetScope = b.ID
	p.network, e = compileNetworkAccess(b.NetworkAccess, b.NetworkMode)
	if e != nil {
		return e
	}
	return nil
}

func cachedBindingComposition(b cachedBinding) (managedSignatureOptions, []composedPolicyRef, error) {
	options, e := normalizeManagedSignatures(b.ManagedOptions)
	if e != nil {
		return options, nil, e
	}
	contributors := b.Contributors
	if len(contributors) == 0 {
		// A composed binding always carries at least its lead; treat a
		// missing list as the lead alone so the cache still restores.
		contributors = []composedPolicyRef{{ID: b.ID, Revision: b.Revision, Name: b.Name, Priority: b.Priority}}
	}
	if len(contributors) > policyCompositionLimit {
		return options, nil, errors.New("cached policy composition capacity exceeded")
	}
	if contributors[0].ID != b.ID || contributors[0].Revision != b.Revision {
		return options, nil, errors.New("invalid cached policy composition order")
	}
	return options, contributors, nil
}

func restoreBindingCanaries(b cachedBinding, binding *compiledPolicyBinding) error {
	for _, cached := range b.CanaryCredentials {
		if len(cached.Hash) != 32 {
			return errors.New("invalid cached canary credential hash")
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
	return nil
}

func restoreBindingCIDRs(binding *compiledPolicyBinding, b cachedBinding, previous int) (bool, error) {
	if b.Priority < previous {
		return false, errors.New("invalid cached policy ordering")
	}
	for _, cidr := range b.CIDRs {
		prefix, e := netip.ParsePrefix(cidr)
		if e != nil || prefix.Bits() == 0 {
			return false, errors.New("invalid cached policy CIDR")
		}
		binding.CIDRs = append(binding.CIDRs, prefix)
	}
	if len(b.CIDRs) == 0 {
		if b.Priority != 10000 {
			return false, errors.New("invalid cached default policy")
		}
		return true, nil
	}
	return false, nil
}

func resolveBindingManagedSet(s *snapshot, b cachedBinding, options managedSignatureOptions, binding *compiledPolicyBinding) error {
	if options.Mode == "off" {
		return nil
	}
	set, ok := resolveCachedBindingSet(s, b, options)
	if !ok {
		return errors.New("cached signature set missing")
	}
	// Validate against the restored set exactly as a refresh would; the
	// engine itself compiles on first use.
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		return e
	}
	binding.ManagedOptions = validated
	binding.ManagedKey = managedEngineKey(validated) + cachedPackKeySuffix(set.ID, options.SetID)
	binding.ManagedSet = &set
	return nil
}

func restoreBindingRulesAndActions(binding *compiledPolicyBinding, b cachedBinding, pool *ruleCompilePool) error {
	rules, e := restoreRules(b.Rules, pool)
	if e != nil {
		return e
	}
	binding.Rules = rules
	if b.DeceptionActions == nil {
		return nil
	}
	if e = validateDeceptionActionSettings(b.DeceptionActions); e != nil {
		return e
	}
	settings := normalizeDeceptionActions(b.DeceptionActions)
	if settings == nil {
		return nil
	}
	target, e := divertTargetFor(settings.DivertUpstream)
	if e != nil {
		return errors.New("invalid cached deception divert upstream")
	}
	binding.DeceptionActions = &compiledDeceptionActions{Settings: *settings, DivertTarget: target}
	return nil
}

// restoreCachedShadows restores the open rule set watches and policy canaries.
func restoreCachedShadows(s *snapshot, cached cachedSnapshot, pool *ruleCompilePool) error {
	if e := restoreCachedRuleSetWatches(s, cached.RuleSetWatches); e != nil {
		return e
	}
	return restoreCachedCanaries(s, cached.Canaries, pool)
}

func restoreCachedRuleSetWatches(s *snapshot, watches map[int64]cachedRuleSetWatch) error {
	s.ruleSetWatches = map[int64]*ruleSetWatchShadow{}
	for id, c := range watches {
		options, e := normalizeManagedSignatures(c.ManagedOptions)
		if e != nil {
			return e
		}
		shadow := &ruleSetWatchShadow{WatchID: c.WatchID, PolicyID: id, FromSetID: c.FromSetID, ToSetID: c.ToSetID, WindowEnd: c.WindowEnd, MinCompared: c.MinCompared, AllowedResult: c.AllowedResult, ManagedOptions: options}
		if e = resolveRuleSetWatchSet(s, c, shadow, options); e != nil {
			return e
		}
		s.ruleSetWatches[id] = shadow
	}
	return nil
}

func resolveRuleSetWatchSet(s *snapshot, c cachedRuleSetWatch, shadow *ruleSetWatchShadow, options managedSignatureOptions) error {
	if options.Mode == "off" || options.Mode == "" {
		return nil
	}
	set, ok := s.managedSets[c.ManagedSetID]
	if !ok {
		return errors.New("cached rule set watch signature set missing")
	}
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		return e
	}
	key := managedEngineKey(validated)
	if c.ManagedKey != key && !strings.HasPrefix(c.ManagedKey, key+"+") {
		return errors.New("cached rule set watch engine key mismatch")
	}
	shadow.ManagedOptions = validated
	shadow.ManagedKey = c.ManagedKey
	shadow.ManagedSet = &set
	return nil
}

func restoreCachedCanaries(s *snapshot, canaries map[int64]cachedCanary, pool *ruleCompilePool) error {
	s.canaries = map[int64]*canaryShadow{}
	for id, c := range canaries {
		options, e := normalizeManagedSignatures(c.ManagedOptions)
		if e != nil {
			return e
		}
		shadow := &canaryShadow{PolicyID: id, PriorRevision: c.PriorRevision, PendingRevision: c.PendingRevision, WindowEnd: c.WindowEnd, AutoPromote: c.AutoPromote, ManagedOptions: options, RulesReady: c.RulesReady}
		rules, e := restoreRules(c.Rules, pool)
		if e != nil {
			return errors.New("cached canary policy rules are invalid")
		}
		shadow.Rules = rules
		siteRules, restoreErr := restoreCanarySiteRules(c.SiteRules, pool)
		if restoreErr != nil {
			return restoreErr
		}
		shadow.SiteRules = siteRules
		if e = resolveCanaryShadowSet(s, c, shadow, options); e != nil {
			return e
		}
		s.canaries[id] = shadow
	}
	return nil
}

func resolveCanaryShadowSet(s *snapshot, c cachedCanary, shadow *canaryShadow, options managedSignatureOptions) error {
	if options.Mode == "off" || options.Mode == "" {
		return nil
	}
	set, ok := s.managedSets[c.ManagedSetID]
	if !ok {
		return errors.New("cached canary signature set missing")
	}
	// Validate against the restored set exactly as a refresh would; the
	// engine itself compiles on first use.
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		return e
	}
	// The key must be the one a refresh derives from the same validated
	// options, including a detection pack digest; a key that drifted from
	// its options could reuse a wrong engine for the shadow.
	key := managedEngineKey(validated)
	if c.ManagedKey != key && !strings.HasPrefix(c.ManagedKey, key+"+") {
		return errors.New("cached canary engine key mismatch")
	}
	shadow.ManagedOptions = validated
	shadow.ManagedKey = c.ManagedKey
	shadow.ManagedSet = &set
	return nil
}

// restoreCachedGeo restores the geolocation database and the local location
// reference with its address objects.
func restoreCachedGeo(s *snapshot, cached cachedSnapshot) error {
	if len(cached.Geo) > 0 {
		geo, e := maxminddb.OpenBytes(cached.Geo)
		if e != nil {
			return e
		}
		s.geo = geo
		s.geoData = cached.Geo
	}
	return restoreCachedLocalGeo(s, cached.LocalGeo)
}

func restoreCachedLocalGeo(s *snapshot, local *localGeoPolicy) error {
	if local == nil {
		return nil
	}
	if _, e := normalizeLocalPublicIP(local.PublicIP); e != nil {
		return e
	}
	if len(local.Prefixes) > 1024 {
		return errors.New("invalid cached local object count")
	}
	for prefix := range local.Prefixes {
		if !prefix.IsValid() || prefix.Bits() == 0 {
			return errors.New("invalid cached local object")
		}
	}
	s.localGeo = local
	s.localGeo.reader = s.geo
	return nil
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
