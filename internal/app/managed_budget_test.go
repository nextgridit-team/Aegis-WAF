package app

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// The shared-engine rework (issue #236) replaces the per-configuration
// engine budget with a memory-bounded engine cache. These tests pin the key
// discipline the cache depends on: options that only tune a transaction
// must not mint an engine, options that change the compiled rule set must,
// and the cache must evict least-recently-used engines inside its budget.

// Per-transaction tuning — mode, thresholds, exclusions (including scoped),
// methods, content types and the streaming window — is applied to the
// shared engine per transaction, so it must never fork the engine key.
// A drift here silently reintroduces the per-configuration engine blow-up.
func TestManagedEngineKeyIgnoresTransactionTuning(t *testing.T) {
	t.Parallel()
	base := managedSignatureOptions{SetID: "crs", Mode: "block", BodyLimit: 1 << 20, ResponseBodyLimit: 2 << 20, ArgumentLimit: 400, Threshold: 5, OutboundThreshold: 4}
	tuned := base
	tuned.Mode = "observe"
	tuned.Threshold = 40
	tuned.OutboundThreshold = 99
	tuned.Exclusions = []int{942100}
	tuned.ScopedExclusions = []signatureException{{PathPrefix: "/api", RuleIDs: []int{942190}}}
	tuned.AllowedMethods = []string{"GET", "HEAD"}
	tuned.StreamWindowBytes = 16384
	if managedEngineKey(base) != managedEngineKey(tuned) {
		t.Fatal("per-transaction tuning must not mint a separate engine")
	}
}

// Every compile-relevant field must fork the engine key: a missing fork
// shares a rule set compiled with the wrong corpus.
func TestManagedEngineKeyTracksCompileRelevantFields(t *testing.T) {
	t.Parallel()
	base := managedSignatureOptions{SetID: "crs", Mode: "block", BodyLimit: 1 << 20, ResponseBodyLimit: 2 << 20, ArgumentLimit: 400, ResponseMode: "block", DecodeInspection: "on", GraphQLConfirmation: "on", UploadNames: "off", ODataConfirmation: "off"}
	reference := managedEngineKey(base)
	for name, mutate := range map[string]func(*managedSignatureOptions){
		"signature set":             func(o *managedSignatureOptions) { o.SetID = "curated" },
		"paranoia level":            func(o *managedSignatureOptions) { o.Paranoia = 2 },
		"body limit":                func(o *managedSignatureOptions) { o.BodyLimit = 4 << 20 },
		"response body limit":       func(o *managedSignatureOptions) { o.ResponseBodyLimit = 4 << 20 },
		"argument limit":            func(o *managedSignatureOptions) { o.ArgumentLimit = 800 },
		"xml media types":           func(o *managedSignatureOptions) { o.XMLMediaTypes = "off" },
		"text media types":          func(o *managedSignatureOptions) { o.TextMediaTypes = "off" },
		"response inspection":       func(o *managedSignatureOptions) { o.ResponseMode = "off" },
		"decode inspection":         func(o *managedSignatureOptions) { o.DecodeInspection = "off" },
		"graphql confirmation":      func(o *managedSignatureOptions) { o.GraphQLConfirmation = "off" },
		"xml document confirmation": func(o *managedSignatureOptions) { o.XMLDocumentConfirmation = "off" },
		"detection pack":            func(o *managedSignatureOptions) { o.DetectionPack = true },
	} {
		variant := base
		mutate(&variant)
		if managedEngineKey(variant) == reference {
			t.Fatalf("%s must mint a distinct engine key", name)
		}
	}
}

// normalizeManagedOptions reads an unset enum as its default — ResponseMode ""
// means off, every other key-consumed switch "" means on — so a raw option set
// must hash exactly like the explicit spelling; hashing the zero value
// directly would read each unset field as its opposite and could alias two
// differently-configured policies onto one engine (review finding on #262).
func TestManagedEngineKeyNormalizesZeroValueEnums(t *testing.T) {
	t.Parallel()
	raw := managedSignatureOptions{SetID: "crs", Mode: "block", BodyLimit: 1 << 20, ResponseBodyLimit: 1 << 20, ArgumentLimit: 400}
	explicit := raw
	explicit.ResponseMode = "off"
	explicit.DecodeInspection = "on"
	explicit.XMLMediaTypes = "on"
	explicit.TextMediaTypes = "on"
	explicit.GraphQLConfirmation = "on"
	explicit.UploadNames = "on"
	explicit.ODataConfirmation = "on"
	if managedEngineKey(raw) != managedEngineKey(explicit) {
		t.Fatal("raw zero-value options must hash like their explicit defaults")
	}
	// The unset spelling must still fork against the opposite setting: an
	// unset decode inspection means on, so it cannot share the off engine.
	off := raw
	off.DecodeInspection = "off"
	if managedEngineKey(raw) == managedEngineKey(off) {
		t.Fatal("unset decode inspection means on and must not share the off engine")
	}
	// An unset response mode means off, so it must not mint the response
	// engine an explicitly inspecting policy compiles.
	inspecting := raw
	inspecting.ResponseMode = "observe"
	if managedEngineKey(raw) == managedEngineKey(inspecting) {
		t.Fatal("unset response mode means off and must not share an inspecting engine")
	}
}

// The cache evicts least-recently-used engines inside the budget and never
// evicts the engine it just installed. Estimates, not live bytes, order the
// eviction.
func TestEngineCacheEvictsLeastRecentlyUsed(t *testing.T) {
	t.Parallel()
	// Sixteen nil-set units keep the two-engine budget above the 64 MiB
	// clamp floor: out-of-range budgets resolve to the default instead.
	unit := engineEstimate(nil) * 16
	cache := newEngineCache(unit * 2)
	cache.install("one", &managedSignatureRuntime{}, unit)
	cache.install("two", &managedSignatureRuntime{}, unit)
	if cache.lookup("one") == nil || cache.lookup("two") == nil {
		t.Fatal("both engines must be resident inside the budget")
	}
	// Touch "one" so "two" becomes the least recently used entry.
	cache.lookup("one")
	cache.install("three", &managedSignatureRuntime{}, unit)
	if cache.lookup("two") != nil {
		t.Fatal("least recently used engine must be evicted")
	}
	if cache.lookup("one") == nil || cache.lookup("three") == nil {
		t.Fatal("recently used and just-installed engines must stay resident")
	}
	stats := cache.stats()
	if stats.Engines != 2 || stats.Evictions != 1 || stats.Bytes != unit*2 {
		t.Fatalf("stats = %+v, want 2 engines, 1 eviction, %d bytes", stats, unit*2)
	}
}

// A single engine whose estimate exceeds the whole budget stays resident:
// the cache never evicts the engine it just installed, and the over-budget
// state is reported through stats for the capacity surface.
func TestEngineCacheKeepsOversizedEngine(t *testing.T) {
	t.Parallel()
	cache := newEngineCache(engineBaseBytes / 2)
	if cache.budget != defaultManagedEngineMemory {
		t.Fatal("out-of-range budgets must resolve to the default, not a zero budget")
	}
	cache.budget = engineBaseBytes / 2
	cache.install("oversized", &managedSignatureRuntime{}, engineEstimate(nil))
	if cache.lookup("oversized") == nil {
		t.Fatal("the just-installed engine must stay resident")
	}
	stats := cache.stats()
	if stats.Engines != 1 || stats.Bytes <= cache.budget {
		t.Fatalf("oversized engine must be reported over budget: %+v", stats)
	}
}

// Replacing an engine under the same key (a recompile racing the LRU) must
// not double-bill the estimate.
func TestEngineCacheReplaceDoesNotDoubleBill(t *testing.T) {
	t.Parallel()
	unit := engineEstimate(nil)
	cache := newEngineCache(unit * 2)
	cache.install("one", &managedSignatureRuntime{}, unit)
	cache.install("one", &managedSignatureRuntime{}, unit)
	if stats := cache.stats(); stats.Engines != 1 || stats.Bytes != unit {
		t.Fatalf("re-install must replace, not stack: %+v", stats)
	}
}

// Loading a snapshot no longer counts engines: every distinct configuration
// validates and resolves a key, and compilation is deferred to first use.
// The old load-time compile guard capped distinct configurations; its
// removal is the scaling fix, so this pins that no count guard returns.
func TestLoadManagedSignaturesAcceptsUnboundedConfigurations(t *testing.T) {
	t.Parallel()
	api, setID, site, a := capacityFixture(t)
	_ = api
	protection, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	next := &snapshot{policyBindings: map[int64][]compiledPolicyBinding{}}
	for n := 0; n < 32; n++ {
		options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: setID, Mode: "observe", Paranoia: 1 + n%4, Threshold: 20 + n})
		if e != nil {
			t.Fatal(e)
		}
		next.policyBindings[site] = append(next.policyBindings[site], compiledPolicyBinding{ManagedOptions: effectiveManagedOptions(options, "observe"), Priority: 10000 + n, Protection: protection})
	}
	tx, e := a.db.Begin(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(context.Background())
	if e = a.loadManagedSignatures(context.Background(), tx, next, nil); e != nil {
		t.Fatalf("distinct configurations must load without a count guard: %s", e)
	}
	distinct := map[string]bool{}
	for _, binding := range next.policyBindings[site] {
		if binding.ManagedKey == "" {
			t.Fatal("load must resolve an engine key for every managed binding")
		}
		distinct[binding.ManagedKey] = true
	}
	if len(distinct) < 4 {
		t.Fatalf("expected several distinct engine keys, got %d", len(distinct))
	}
}

// The snapshot-cache restore path also validates only: a cached binding set
// with many distinct engine keys must restore, not fail closed to
// full-database startup.
func TestSnapshotCacheRestoreAcceptsUnboundedConfigurations(t *testing.T) {
	t.Parallel()
	now := time.Now()
	a := &App{cfg: Config{Key: make([]byte, 32), KeyID: "primary", DatabaseURL: "postgres://cache-test", SnapshotCacheFile: filepath.Join(t.TempDir(), "snapshot"), SnapshotCacheMaxAge: time.Hour}}
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	protection, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	cache := cachedSnapshot{Format: snapshotCacheFormat, At: now, Version: 2, ManagedSets: map[string]signatureSet{set.ID: set}, Certificates: map[int64]cachedCertificate{}, Sites: []Site{}, Rules: map[int64][]cachedRule{}, Capture: map[int64]TrafficSettings{}, Protection: map[int64]ProtectionSettings{}, Bindings: map[int64][]cachedBinding{}}
	// The live per-application rules still bind the cache: at most ten
	// policies per application, and a scoped application keeps one default.
	// Spread the 32 distinct configurations across four sites, each with
	// its default first and seven scoped followers.
	for n := 0; n < 32; n++ {
		site := int64(n/8 + 1)
		scoped := n%8 != 0
		priority := 10000
		cidrs := []string{}
		if scoped {
			priority = 10001 + n%8
			cidrs = []string{fmt.Sprintf("198.51.100.%d/32", n+1)}
		}
		cache.Bindings[site] = append(cache.Bindings[site], cachedBinding{ManagedOptions: managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 1 + n%4, Threshold: 30 + n}, ID: int64(n + 1), Revision: 1, Name: fmt.Sprintf("cached-%d", n), Priority: priority, CIDRs: cidrs, Protection: protection.ProtectionSettings})
	}
	raw, e := json.Marshal(cache)
	if e != nil {
		t.Fatal(e)
	}
	sealed, e := seal(a.cfg.Key, a.cacheAAD(), raw)
	if e != nil {
		t.Fatal(e)
	}
	snapshot, e := a.decodeSnapshot(sealed, now)
	if e != nil {
		t.Fatalf("distinct cached configurations must restore without a count guard: %s", e)
	}
	distinct := map[string]bool{}
	for _, bindings := range snapshot.policyBindings {
		for _, binding := range bindings {
			if binding.ManagedKey == "" {
				t.Fatal("restore must resolve an engine key for every managed binding")
			}
			distinct[binding.ManagedKey] = true
		}
	}
	if len(distinct) < 4 {
		t.Fatalf("expected several distinct engine keys, got %d", len(distinct))
	}
}
