package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// policyMemoryGrowthLimit bounds live-heap growth between the first and last
// rest of TestPolicyChangeMemoryGrowth, and is documented with the release
// memory check in docs/development.md.
const policyMemoryGrowthLimit = 8 << 20

// validationMemoryLimit bounds live-heap growth across repeated validation
// compiles of TestValidationCompileReleasesMemoizedPatterns. The retired
// lifecycle retained roughly 450 KiB per 60 compiles here, and the map
// overhead it grows in comes in steps; the 120 compiles leave the retired
// side clearly above the limit while releasing memoized-pattern ownership
// keeps the fixed side flat.
const validationMemoryLimit = 256 << 10

// restHeap forces collection and returns the live heap after it settles.
func restHeap() runtime.MemStats {
	for i := 0; i < 3; i++ {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats
}

// validationMemorySet is a small synthetic signature set with enough
// distinct regex patterns that retaining a compiled WAF's memoized-pattern
// ownership is measurable in a unit test.
func validationMemorySet(rules int) signatureSet {
	var files strings.Builder
	for i := 0; i < rules; i++ {
		fmt.Fprintf(&files, "SecRule ARGS \"@rx ^needle%04d$\" \"id:%d,phase:2,pass,nolog\"\n", i, 910000+i)
	}
	return signatureSet{ID: "memory-check-set", Digest: "memory-check-digest", Name: "Memory check set", Version: "0", RuleCount: rules, Files: signatureFS{
		"@coraza.conf-recommended":                               []byte(""),
		"@crs-setup.conf.example":                                []byte(""),
		"@owasp_crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf": []byte(files.String()),
	}}
}

// TestValidationCompileReleasesMemoizedPatterns pins the policy-save fix:
// validating a policy compiles a short-lived Coraza engine family, and each
// WAF registers an owner entry on every memoized pattern. Leaving the WAFs
// unclosed retained those entries per save (the measured growth in issue
// #656). Repeated validation compiles must not grow the live heap past
// validationMemoryLimit.
func TestValidationCompileReleasesMemoizedPatterns(t *testing.T) {
	set := validationMemorySet(200)
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe"}
	app := &App{}
	if e := app.validateManagedSignatures(set, options); e != nil {
		t.Fatal(e)
	}
	start := restHeap()
	const iterations = 120
	for i := 0; i < iterations; i++ {
		if e := app.validateManagedSignatures(set, options); e != nil {
			t.Fatal(e)
		}
	}
	end := restHeap()
	if end.HeapAlloc > start.HeapAlloc && end.HeapAlloc-start.HeapAlloc > validationMemoryLimit {
		t.Fatalf("repeated policy validation retained %d bytes (limit %d): heap_alloc %d -> %d", end.HeapAlloc-start.HeapAlloc, validationMemoryLimit, start.HeapAlloc, end.HeapAlloc)
	}
}

// closeRecorder is a coraza.WAF whose Close counts calls; the embedded nil
// interface supplies the remaining methods, which these cleanup tests never
// call.
type closeRecorder struct {
	coraza.WAF
	closed atomic.Int64
}

func (c *closeRecorder) Close() error {
	c.closed.Add(1)
	return nil
}

func TestCloseManagedRuntimeClosesEveryWAF(t *testing.T) {
	mainWAF, streamWAF := &closeRecorder{}, &closeRecorder{}
	decodeWAF, literalWAF := &closeRecorder{}, &closeRecorder{}
	closeManagedRuntime(&managedSignatureRuntime{WAF: mainWAF, StreamWAF: streamWAF, DecodeWAF: decodeWAF, LiteralWAF: literalWAF})
	for name, waf := range map[string]*closeRecorder{"main": mainWAF, "stream": streamWAF, "decode": decodeWAF, "literal": literalWAF} {
		if waf.closed.Load() != 1 {
			t.Fatalf("%s WAF close count = %d, want 1", name, waf.closed.Load())
		}
	}
	closeManagedRuntime(nil)
}

// TestAttachFamilyEnginesClosesPartialFamilyOnError pins the error-path
// cleanup of compileManagedSignatures: when a sibling engine fails, the
// engines compiled so far must be closed instead of keeping their
// memoized-pattern ownership.
func TestAttachFamilyEnginesClosesPartialFamilyOnError(t *testing.T) {
	t.Run("literal stage fails", func(t *testing.T) {
		mainWAF := &closeRecorder{}
		runtime := &managedSignatureRuntime{WAF: mainWAF}
		e := attachFamilyEngines(runtime, managedCompileStages{
			literal: func() (coraza.WAF, coraza.WAF, error) {
				return nil, nil, invalid("decode inspection configuration could not compile")
			},
			stream:   func() (coraza.WAF, error) { return nil, nil },
			anchored: func() (coraza.WAF, error) { return nil, nil },
		})
		if e == nil {
			t.Fatal("attachFamilyEngines accepted a failing literal stage")
		}
		if mainWAF.closed.Load() != 1 {
			t.Fatalf("main WAF close count = %d, want 1", mainWAF.closed.Load())
		}
	})
	t.Run("stream stage fails", func(t *testing.T) {
		mainWAF, decodeWAF, literalWAF := &closeRecorder{}, &closeRecorder{}, &closeRecorder{}
		runtime := &managedSignatureRuntime{WAF: mainWAF}
		e := attachFamilyEngines(runtime, managedCompileStages{
			literal: func() (coraza.WAF, coraza.WAF, error) { return decodeWAF, literalWAF, nil },
			stream: func() (coraza.WAF, error) {
				return nil, invalid("streaming signature configuration could not compile")
			},
			anchored: func() (coraza.WAF, error) { return nil, nil },
		})
		if e == nil {
			t.Fatal("attachFamilyEngines accepted a failing stream stage")
		}
		for name, waf := range map[string]*closeRecorder{"main": mainWAF, "decode": decodeWAF, "literal": literalWAF} {
			if waf.closed.Load() != 1 {
				t.Fatalf("%s WAF close count = %d, want 1", name, waf.closed.Load())
			}
		}
	})
	t.Run("anchored stage fails", func(t *testing.T) {
		mainWAF, streamWAF, decodeWAF := &closeRecorder{}, &closeRecorder{}, &closeRecorder{}
		runtime := &managedSignatureRuntime{WAF: mainWAF}
		e := attachFamilyEngines(runtime, managedCompileStages{
			literal: func() (coraza.WAF, coraza.WAF, error) { return decodeWAF, nil, nil },
			stream:  func() (coraza.WAF, error) { return streamWAF, nil },
			anchored: func() (coraza.WAF, error) {
				return nil, invalid("anchored-rule configuration could not compile")
			},
		})
		if e == nil {
			t.Fatal("attachFamilyEngines accepted a failing anchored stage")
		}
		for name, waf := range map[string]*closeRecorder{"main": mainWAF, "stream": streamWAF, "decode": decodeWAF} {
			if waf.closed.Load() != 1 {
				t.Fatalf("%s WAF close count = %d, want 1", name, waf.closed.Load())
			}
		}
	})
	t.Run("success compiles without closing", func(t *testing.T) {
		mainWAF, streamWAF, anchoredWAF := &closeRecorder{}, &closeRecorder{}, &closeRecorder{}
		runtime := &managedSignatureRuntime{WAF: mainWAF}
		e := attachFamilyEngines(runtime, managedCompileStages{
			literal:  func() (coraza.WAF, coraza.WAF, error) { return nil, nil, nil },
			stream:   func() (coraza.WAF, error) { return streamWAF, nil },
			anchored: func() (coraza.WAF, error) { return anchoredWAF, nil },
		})
		if e != nil {
			t.Fatal(e)
		}
		if runtime.StreamWAF != streamWAF || runtime.AnchoredTextWAF != anchoredWAF || mainWAF.closed.Load() != 0 || streamWAF.closed.Load() != 0 || anchoredWAF.closed.Load() != 0 {
			t.Fatal("successful attach closed an engine or dropped a family engine")
		}
	})
}

func TestEngineCacheClosesEvictedRuntime(t *testing.T) {
	cache := newEngineCache(minManagedEngineMemory)
	cache.budget = 100
	first, second := &closeRecorder{}, &closeRecorder{}
	cache.install("first", &managedSignatureRuntime{WAF: first}, 60)
	cache.install("second", &managedSignatureRuntime{WAF: second}, 60)
	if first.closed.Load() != 1 || second.closed.Load() != 0 {
		t.Fatalf("evicted runtime close counts = %d,%d, want 1,0", first.closed.Load(), second.closed.Load())
	}
	replacement := &closeRecorder{}
	cache.install("second", &managedSignatureRuntime{WAF: replacement}, 40)
	if second.closed.Load() != 1 || replacement.closed.Load() != 0 {
		t.Fatalf("replaced runtime close counts = %d,%d, want 1,0", second.closed.Load(), replacement.closed.Load())
	}
}

// TestPolicyChangeMemoryGrowth is the release memory check: it applies many
// policy changes and reads through the production management path, rests
// with a forced collection after each round, and fails when the live heap
// grows between the first and the last rest by more than
// policyMemoryGrowthLimit. It is skipped unless AEGIS_MEMORY_CHECK=1.
// Setting AEGIS_MEMORY_PROFILE_DIR writes heap profiles at the first and
// last rest; no profiling endpoint is exposed by the product.
func TestPolicyChangeMemoryGrowth(t *testing.T) {
	if os.Getenv("AEGIS_MEMORY_CHECK") == "" {
		t.Skip("set AEGIS_MEMORY_CHECK=1 to run the policy-change memory check")
	}
	api, a, setID, site := policyMemoryFixture(t)
	input := capacityPolicy("Memory check policy", setID, site, 5, true)
	id := mustID(t, api.call("POST", "/api/policies", input, 200))
	var current struct {
		Revision int64 `json:"revision"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d", id), nil, 200), &current); e != nil {
		t.Fatal(e)
	}
	const rounds, changesPerRound = 12, 80
	rests := make([]uint64, 0, rounds)
	total := 0
	for round := 0; round < rounds; round++ {
		for i := 0; i < changesPerRound; i++ {
			total++
			input.Revision = current.Revision
			input.Spec.Name = fmt.Sprintf("Memory check policy %d", total)
			input.Spec.ManagedSignatures.Threshold = 5 + total%50
			input.Applications = []policyAssignment{{SiteID: site, SourceCIDRs: []string{}, Priority: 10000}}
			api.call("PUT", fmt.Sprintf("/api/policies/%d", id), input, 200)
			current.Revision++
			api.call("GET", "/api/policy-capacity", nil, 200)
			api.call("GET", "/api/policies", nil, 200)
		}
		if e := a.refresh(context.Background()); e != nil {
			t.Fatal(e)
		}
		stats := restHeap()
		rests = append(rests, stats.HeapAlloc)
		t.Logf("REST round=%d changes=%d heap_alloc=%d heap_objects=%d", round+1, total, stats.HeapAlloc, stats.HeapObjects)
		if round == 0 || round == rounds-1 {
			writeMemoryProfile(t, fmt.Sprintf("heap-round-%d.pprof", round+1))
		}
	}
	growth := int64(rests[len(rests)-1]) - int64(rests[0])
	if growth > policyMemoryGrowthLimit {
		t.Fatalf("policy changes grew live heap by %d bytes between the first and last rest (limit %d): first=%d last=%d", growth, policyMemoryGrowthLimit, rests[0], rests[len(rests)-1])
	}
	t.Logf("MEMORY_CHECK changes=%d first=%d last=%d growth=%d limit=%d", total, rests[0], rests[len(rests)-1], growth, policyMemoryGrowthLimit)
}

// policyMemoryFixture builds a production replica (no test compile seams)
// with one application and one loaded signature set.
func policyMemoryFixture(t *testing.T) (testAPI, *App, string, int64) {
	t.Helper()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Close)
	a.initialized.Store(true)
	a.dbOK.Store(true)
	if e = a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	waitForCondition(t, "startup engine load", func() bool { return a.enginesWarmDone.Load() })
	management := httptest.NewServer(a.Management())
	t.Cleanup(management.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "memory check password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "memory check password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	api.call("POST", "/api/signature-sets", map[string]string{"id": set.ID}, 200)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	t.Cleanup(upstream.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Memory check app", "hostnames": []string{"memory-check.test"}, "upstream": upstream.URL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	return api, a, set.ID, site
}

// writeMemoryProfile writes a heap profile at the current rest when the
// operator asked for profile files; it never serves one from the product.
func writeMemoryProfile(t *testing.T, name string) {
	t.Helper()
	dir := os.Getenv("AEGIS_MEMORY_PROFILE_DIR")
	if dir == "" {
		return
	}
	if e := os.MkdirAll(dir, 0o750); e != nil {
		t.Fatal(e)
	}
	file, e := os.Create(filepath.Join(dir, name))
	if e != nil {
		t.Fatal(e)
	}
	if e = pprof.WriteHeapProfile(file); e != nil {
		_ = file.Close() // cleanup after the write error that is being reported
		t.Fatal(e)
	}
	if e = file.Close(); e != nil {
		t.Fatal(e)
	}
}
