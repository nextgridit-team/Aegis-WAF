package app

import (
	"container/list"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Shared-engine scaling (issue #236). A managed-signature engine used to be
// keyed on the complete option set, so every distinct tuning — mode,
// thresholds, exclusions, methods, content types, streaming window — minted a
// separate compiled Coraza engine per replica, and a save-side budget capped
// the distinct configurations at MANAGED_ENGINE_LIMIT. Engines are now keyed
// on the fields that change the compiled rule set only: the signature set,
// paranoia level, engine body/argument limits, media types and the switches
// that add or remove whole engines. Mode, thresholds, exclusions (including
// scoped), methods, content types and the streaming window are applied per
// transaction on the shared engine (applyManagedTuning), so policies that
// differ only in those fields share one engine, and the per-replica bound is
// a memory budget with LRU eviction instead of a configuration count.

// managedEngineKeyStruct is the exact compile-relevant slice of the managed
// signature options. Every field here changes the compiled rule set; every
// field left out must be applied per transaction by applyManagedTuning or the
// request/response paths that read the binding's options.
type managedEngineKeyStruct struct {
	SetID              string `json:"set_id"`
	Paranoia           int    `json:"paranoia_level"`
	BodyLimit          int    `json:"body_limit_bytes"`
	ResponseBodyLimit  int    `json:"response_body_limit_bytes"`
	ArgumentLimit      int    `json:"argument_limit"`
	XMLMediaTypes      string `json:"xml_media_types,omitempty"`
	TextMediaTypes     string `json:"text_media_types,omitempty"`
	ResponseInspection bool   `json:"response_inspection"`
	DecodeInspection   bool   `json:"decode_inspection"`
	// RxPreFilter: SecRxPreFilter changes how every @rx operator in the
	// engine family is compiled, so a policy that turns it off needs its own
	// engine.
	RxPreFilter bool `json:"rx_prefilter"`
	// BrowserMediaTypes: the plain-text body-selection rules (issue #296)
	// compile into the request engine only when text media types are
	// accepted and no per-transaction allowed-content-types override
	// replaces them, so the derived rules the engine carries follow it.
	BrowserMediaTypes bool `json:"browser_media_types"`
	// DetectionPack: a pack policy compiles from a derived set whose rules
	// differ (issue #149); the pack digest itself joins the key at the
	// binding (see loadManagedSignatures).
	DetectionPack bool `json:"detection_pack"`
}

// managedEngineKey derives the shared-engine cache key from a normalized,
// effective option set. It must be called after effectiveManagedOptions so a
// policy capped to Observe by its global mode does not mint a response engine
// an identical Block policy also compiles (or vice versa: the engine itself is
// always DetectionOnly; only the presence of response rules matters). The
// zero-value enum defaults are applied locally, so a raw (un-normalized)
// option set hashes like its normalized spelling instead of reading every
// unset enum as its opposite.
func managedEngineKey(options managedSignatureOptions) string {
	options = normalizeEngineKeyOptions(options)
	key := managedEngineKeyStruct{
		SetID:              options.SetID,
		Paranoia:           options.Paranoia,
		BodyLimit:          options.BodyLimit,
		ResponseBodyLimit:  options.ResponseBodyLimit,
		ArgumentLimit:      options.ArgumentLimit,
		XMLMediaTypes:      options.XMLMediaTypes,
		TextMediaTypes:     options.TextMediaTypes,
		ResponseInspection: options.ResponseMode != "off",
		DecodeInspection:   options.DecodeInspection == "on",
		RxPreFilter:        options.RxPreFilter != "off",
		// The literal engine exists to inspect the GraphQL string
		// literals of the documents the reader reads (issue #863),
		// whatever the graphql_confirmation setting decided about the
		// waiver, beside the names of confirmed uploads (issue #252),
		// OData query literals (issue #297) and XML document values
		// (issue #664); it compiles whenever the set carries the inbound
		// blocking evaluation the literal pass hangs from, so the
		// confirmation switches are per-transaction tuning and do not
		// fork the key.
		BrowserMediaTypes: options.TextMediaTypes == "on" && len(options.AllowedContentTypes) == 0,
		DetectionPack:     options.DetectionPack,
	}
	raw, e := json.Marshal(key)
	if e != nil {
		// Unreachable: every field is a string, int or bool, so the marshal
		// cannot fail. Fail loudly rather than risk sharing engines across
		// distinct keys.
		panic(e)
	}
	return string(raw)
}

// normalizeEngineKeyOptions applies normalizeManagedOptions' zero-value
// defaults to the enum fields the engine key reads, so the key is safe on raw
// option sets: an unset ResponseMode means off while the other switches mean
// on, and hashing the zero value directly would read each unset field as its
// opposite — aliasing two differently-configured policies onto one engine.
// Every production caller passes validated options, so this is a no-op there.
func normalizeEngineKeyOptions(o managedSignatureOptions) managedSignatureOptions {
	if o.ResponseMode == "" {
		o.ResponseMode = "off"
	}
	if o.DecodeInspection == "" {
		o.DecodeInspection = "on"
	}
	if o.RxPreFilter == "" {
		o.RxPreFilter = "on"
	}
	if o.XMLMediaTypes == "" {
		o.XMLMediaTypes = "on"
	}
	if o.TextMediaTypes == "" {
		o.TextMediaTypes = "on"
	}
	return o
}

// Engine memory accounting. The bundled CRS engine measures ~54 MiB resident
// across ~700 compiled rules (docs/benchmarks.md); the per-rule estimate plus
// a base floor matches that within the accuracy a guidance budget needs — it
// orders evictions, it does not bill.
const (
	engineBytesPerRule = 80 << 10
	engineBaseBytes    = 8 << 20
)

// The replica's engine memory budget (MANAGED_ENGINE_MEMORY, bytes). The
// default 4 GiB holds roughly sixty bundled-CRS engines — far above the
// distinct engine keys realistic after re-keying, and bounded against an
// unbounded compile loop; a replica that has OOM'd should not raise it without
// headroom.
const (
	defaultManagedEngineMemory = 4 << 30
	minManagedEngineMemory     = 64 << 20
	maxManagedEngineMemory     = 64 << 30
)

// engineEstimate approximates one compiled engine family's resident cost.
// The main, decode, literal and stream engines compiled from one set share the
// set's rule corpus, so one estimate covers the family.
func engineEstimate(set *signatureSet) int64 {
	if set == nil {
		return engineBaseBytes
	}
	return engineBaseBytes + int64(set.RuleCount)*engineBytesPerRule
}

type engineEntry struct {
	key      string
	runtime  *managedSignatureRuntime
	estimate int64
	touch    *list.Element
}

// engineCache is the per-replica pool of compiled managed engines. Snapshots
// reference engines by key and compile on first use; the cache bounds the
// total estimated resident cost and evicts least-recently-used engines when
// a new compile exceeds the budget. When the cache owns its runtimes, evicted
// and replaced engines are closed so Coraza releases their memoized-pattern
// ownership (in-flight transactions keep the rule pointers they already hold);
// all engines are then dropped from the map and left to the garbage collector.
type engineCache struct {
	mu      sync.Mutex
	entries map[string]*engineEntry
	order   *list.List
	// ownsRuntimes says whether installed runtimes belong to this cache alone.
	// It is true for production caches; the per-simulation harness sets it
	// false when its runtimes come from the process-wide test compile seam,
	// which other replicas and tests still share, so replacement, eviction
	// and drain all drop them without closing them.
	ownsRuntimes bool
	compiling    map[string]chan struct{}
	seen         map[string]bool
	budget       int64
	bytes        int64
	compiles     atomic.Int64
	recompiles   atomic.Int64
	evictions    atomic.Int64
}

// newEngineCache resolves the configured budget the same way the capacity
// surface does: an out-of-range or unset value (direct-constructed App
// literals in tests carry the zero value) falls back to the default, never
// to a zero budget that would evict after every compile.
func newEngineCache(budget int64) *engineCache {
	if budget < minManagedEngineMemory || budget > maxManagedEngineMemory {
		budget = defaultManagedEngineMemory
	}
	return &engineCache{ownsRuntimes: true, entries: map[string]*engineEntry{}, order: list.New(), compiling: map[string]chan struct{}{}, seen: map[string]bool{}, budget: budget}
}

// lookup returns the cached engine for a key, refreshing its recency.
func (c *engineCache) lookup(key string) *managedSignatureRuntime {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[key]
	if entry == nil {
		return nil
	}
	c.order.MoveToFront(entry.touch)
	return entry.runtime
}

// install stores a freshly compiled engine and evicts least-recently-used
// entries until the estimated total fits the budget. The entry just installed
// is never evicted here; a single engine larger than the whole budget stays
// resident and over-budget, which the capacity endpoint reports.
func (c *engineCache) install(key string, runtime *managedSignatureRuntime, estimate int64) {
	var released []*managedSignatureRuntime
	c.mu.Lock()
	if old := c.entries[key]; old != nil {
		c.order.Remove(old.touch)
		c.bytes -= old.estimate
		delete(c.entries, key)
		released = append(released, old.runtime)
	}
	entry := &engineEntry{key: key, runtime: runtime, estimate: estimate}
	entry.touch = c.order.PushFront(entry)
	c.entries[key] = entry
	c.bytes += estimate
	for c.bytes > c.budget && c.order.Len() > 1 {
		oldest := c.order.Back()
		victim, ok := oldest.Value.(*engineEntry)
		if !ok {
			// Only *engineEntry values are ever pushed; drop a corrupt
			// entry so the loop still makes progress.
			c.order.Remove(oldest)
			continue
		}
		c.order.Remove(oldest)
		delete(c.entries, victim.key)
		c.bytes -= victim.estimate
		c.evictions.Add(1)
		released = append(released, victim.runtime)
	}
	c.mu.Unlock()
	if !c.ownsRuntimes {
		return
	}
	for _, old := range released {
		if old != runtime {
			closeManagedRuntime(old)
		}
	}
}

// drain empties the cache and returns the runtimes it held so the owner of a
// short-lived cache (the per-simulation harness) can close them once no
// transaction can still reference them.
func (c *engineCache) drain() []*managedSignatureRuntime {
	c.mu.Lock()
	defer c.mu.Unlock()
	runtimes := make([]*managedSignatureRuntime, 0, len(c.entries))
	for _, entry := range c.entries {
		runtimes = append(runtimes, entry.runtime)
	}
	c.entries = map[string]*engineEntry{}
	c.order.Init()
	c.bytes = 0
	return runtimes
}

// compileSignal returns the channel closed when the in-flight compile for
// key settles, or nil when no compile is in flight.
func (c *engineCache) compileSignal(key string) <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.compiling[key]
}

// compileManagedEngine compiles one engine family through the test seam when
// one is set (nil in production) and through compileManagedSignatures
// otherwise.
func (a *App) compileManagedEngine(set signatureSet, options managedSignatureOptions) (*managedSignatureRuntime, managedSignatureOptions, error) {
	if a.testCompileEngine != nil {
		return a.testCompileEngine(set, options)
	}
	return compileManagedSignatures(set, options)
}

// acquire resolves the engine for a binding: the cached engine when present,
// nil when the engine is currently compiling (the caller fails closed for
// Block with 503 and allows for Observe — inspection is never skipped), and
// the error from a compile that failed after validation.
func (a *App) acquireManagedEngine(set *signatureSet, key string, options managedSignatureOptions) (*managedSignatureRuntime, error) {
	if a.engines == nil {
		// Ad-hoc App literals (test fixtures) never initialize the engine
		// cache; compile without sharing rather than panicking.
		runtime, _, e := a.compileManagedEngine(*set, options)
		return runtime, e
	}
	if runtime := a.engines.lookup(key); runtime != nil {
		return runtime, nil
	}
	a.engines.mu.Lock()
	if a.engines.entries[key] != nil {
		runtime := a.engines.entries[key].runtime
		a.engines.mu.Unlock()
		return runtime, nil
	}
	if a.engines.compiling[key] != nil {
		a.engines.mu.Unlock()
		return nil, nil
	}
	a.engines.compiling[key] = make(chan struct{})
	recompiled := a.engines.seen[key]
	a.engines.seen[key] = true
	a.engines.mu.Unlock()
	defer func() {
		a.engines.mu.Lock()
		settled := a.engines.compiling[key]
		delete(a.engines.compiling, key)
		if settled != nil {
			close(settled)
		}
		a.engines.mu.Unlock()
	}()
	runtime, _, e := a.compileManagedEngine(*set, options)
	if e != nil {
		return nil, e
	}
	a.engines.compiles.Add(1)
	if recompiled {
		a.engines.recompiles.Add(1)
	}
	a.engines.install(key, runtime, engineEstimate(set))
	return runtime, nil
}

// engineCacheStats is the capacity endpoint's live view of the pool.
type engineCacheStats struct {
	Engines    int   `json:"engines"`
	Bytes      int64 `json:"estimated_bytes"`
	Budget     int64 `json:"budget_bytes"`
	Compiles   int64 `json:"compiles"`
	Recompiles int64 `json:"recompiles"`
	Evictions  int64 `json:"evictions"`
}

func (c *engineCache) stats() engineCacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return engineCacheStats{Engines: len(c.entries), Bytes: c.bytes, Budget: c.budget, Compiles: c.compiles.Load(), Recompiles: c.recompiles.Load(), Evictions: c.evictions.Load()}
}

// txManagedTuning is the transaction surface the shared engines tune through:
// variable access for the threshold setvars and the rule-removal API the
// ctl:ruleRemoveById action drives. It is implemented by coraza's concrete
// transaction; a failure to assert fails closed (the callers reject).
type txManagedTuning interface {
	plugintypes.TransactionState
	RemoveRuleByID(id int)
	RemoveRuleTargetByID(id int, variable variables.RuleVariable, key string, keyRx *regexp.Regexp)
}

// applyManagedTuning applies the per-policy tuning that no longer mints its
// own engine: the inbound and outbound anomaly thresholds as transaction
// variables (CRS 949110/959100 read them; REQUEST-901-INITIALIZATION only
// defaults them when unset, so a value set before processing wins — the same
// order the compiled SecAction's setvars produced), and rule exclusions as
// transaction-scoped removals.
func applyManagedTuning(tx types.Transaction, options managedSignatureOptions) error {
	state, ok := tx.(txManagedTuning)
	if !ok {
		return errors.New("transaction tuning unavailable")
	}
	state.Variables().TX().Set("inbound_anomaly_score_threshold", thresholdVariable(options.Threshold))
	state.Variables().TX().Set("outbound_anomaly_score_threshold", thresholdVariable(options.OutboundThreshold))
	for _, id := range options.Exclusions {
		state.RemoveRuleByID(id)
	}
	return nil
}

// tunedThresholdValues holds the threshold strings the per-transaction tuning
// sets, one single-element slice per value in the validated 1–100 range, so a
// request does not format and allocate them again. Coraza's Set copies the
// values it is given.
var tunedThresholdValues = buildTunedThresholdValues()

// buildTunedThresholdValues builds tunedThresholdValues.
func buildTunedThresholdValues() [101][]string {
	var values [101][]string
	for n := range values {
		values[n] = []string{strconv.Itoa(n)}
	}
	return values
}

// thresholdVariable returns the transaction value for an anomaly threshold:
// the shared slice for a value in the validated range, a fresh slice for any
// other value a raw option set carries.
func thresholdVariable(value int) []string {
	if value >= 0 && value < len(tunedThresholdValues) {
		return tunedThresholdValues[value]
	}
	return []string{strconv.Itoa(value)}
}

// matchedEngineDeny reports whether an @coraza.conf-recommended deny rule has
// matched this transaction so far. Engines compile as DetectionOnly; the
// request path applies the denial itself, preserving the deny rules' status
// and the phase at which each interrupted (200004/200009 at headers, the
// body-phase rules after body processing).
func matchedEngineDeny(tx types.Transaction) int {
	denied := 0
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if engineDenyRules[id] && (denied == 0 || id == 200004 || id == 200005) {
			denied = id
		}
	}
	return denied
}

// matchedOutboundThreshold reports whether CRS's outbound blocking evaluation
// (959100) matched: with the per-transaction outbound threshold applied above,
// the engine's own threshold comparison has already run, so this is exactly
// the condition whose deny used to interrupt response processing.
func matchedOutboundThreshold(tx types.Transaction) bool {
	for _, match := range tx.MatchedRules() {
		if match.Rule().ID() == outboundBlockingRule {
			return true
		}
	}
	return false
}

// responseArgumentLimitRule is the bundled engine configuration's
// response-side argument-limit deny rule (200012, phase 4): parsed response
// values past the argument limit were dropped from RESPONSE_ARGS.
const responseArgumentLimitRule = 200012

// matchedResponseArgumentLimit reports whether the response-side
// argument-limit deny rule matched this transaction.
func matchedResponseArgumentLimit(tx types.Transaction) bool {
	for _, match := range tx.MatchedRules() {
		if match.Rule().ID() == responseArgumentLimitRule {
			return true
		}
	}
	return false
}

// matchedInboundThreshold reports whether CRS's inbound blocking evaluation
// (949110) matched on a transaction whose threshold was set per-transaction:
// exactly the condition whose deny used to interrupt the engine, which the
// decode and literal passes now apply themselves.
func matchedInboundThreshold(tx types.Transaction) bool {
	for _, match := range tx.MatchedRules() {
		if match.Rule().ID() == proseBlockingRule {
			return true
		}
	}
	return false
}
