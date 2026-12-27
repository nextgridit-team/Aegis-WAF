package app

import (
	"sync"
	"testing"
)

// testRuntimes holds one compiled engine family per distinct engine key,
// using the same managedEngineKey production uses to share an engine across
// policies. The race-detector suite otherwise recompiles the bundled CRS
// engine for every test that asks for its own option combination, which
// dominates its run time. The runtime is read-only after compile and every
// inspection opens its own transaction, so a shared runtime behaves as the
// production shared engine does; the caller still gets the validated options
// for its own request.
var testRuntimes = struct {
	mu      sync.Mutex
	entries map[string]*testRuntime
}{entries: map[string]*testRuntime{}}

type testRuntime struct {
	once    sync.Once
	runtime *managedSignatureRuntime
	err     error
}

// testRuntimeFor validates options for set (merged with pack when selected)
// and returns the shared engine family for their engine key.
func testRuntimeFor(set signatureSet, options managedSignatureOptions, pack *detectionPack) (*managedSignatureRuntime, managedSignatureOptions, error) {
	merged := set
	if pack != nil && options.DetectionPack {
		var e error
		merged, e = mergedDetectionSet(set, *pack)
		if e != nil {
			return nil, options, e
		}
	}
	prepared, e := validateManagedOptions(merged, options)
	if e != nil {
		return nil, options, e
	}
	key := merged.ID + "|" + merged.Digest + "|" + managedEngineKey(prepared)
	testRuntimes.mu.Lock()
	entry := testRuntimes.entries[key]
	if entry == nil {
		entry = &testRuntime{}
		testRuntimes.entries[key] = entry
	}
	testRuntimes.mu.Unlock()
	entry.once.Do(func() {
		entry.runtime, _, entry.err = compileManagedSignatures(merged, options)
	})
	if entry.err != nil {
		return nil, prepared, entry.err
	}
	return entry.runtime, prepared, nil
}

// cleanupTestRuntimes closes the shared engines after the test binary ends.
func cleanupTestRuntimes() {
	testRuntimes.mu.Lock()
	defer testRuntimes.mu.Unlock()
	for _, entry := range testRuntimes.entries {
		if entry.runtime == nil {
			continue
		}
		if closer, ok := entry.runtime.WAF.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}
	testRuntimes.entries = map[string]*testRuntime{}
}

// TestTestRuntimeSharesByEngineKey proves the test-only cache shares one
// compiled engine for options with the same engine key, keeps validated
// options per caller and compiles a distinct engine for a different key.
func TestTestRuntimeSharesByEngineKey(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	base := managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20}
	first, firstOptions, e := testRuntimeFor(set, base, nil)
	if e != nil {
		t.Fatal(e)
	}
	second, secondOptions, e := testRuntimeFor(set, base, nil)
	if e != nil {
		t.Fatal(e)
	}
	if first != second || firstOptions.Mode != secondOptions.Mode {
		t.Fatal("identical configurations did not share one compiled runtime")
	}
	perTransaction := base
	perTransaction.ProseConfirmation = "off"
	shared, sharedOptions, e := testRuntimeFor(set, perTransaction, nil)
	if e != nil {
		t.Fatal(e)
	}
	if shared != first {
		t.Fatal("options differing only per transaction compiled a second engine")
	}
	if sharedOptions.ProseConfirmation != "off" || firstOptions.ProseConfirmation != "on" {
		t.Fatal("validated options were not kept per caller")
	}
	other, _, e := testRuntimeFor(set, managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20, Paranoia: 2}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if other == first {
		t.Fatal("a different engine key shared one compiled runtime")
	}
}

// testCompileEngineShared is the test seam a replica gets from
// newTestReplica: every replica in one test binary compiles each engine key
// once, the same sharing one replica already does across the policies bound
// to it, while each replica keeps its own engine cache, counters and
// validated options.
func testCompileEngineShared(set signatureSet, options managedSignatureOptions) (*managedSignatureRuntime, managedSignatureOptions, error) {
	return testRuntimeFor(set, options, nil)
}

// testTinySignatureSet is a signature set whose engine compiles in
// microseconds, for tests about the compile seam itself.
func testTinySignatureSet() signatureSet {
	return signatureSet{ID: "tiny-seam-set", Digest: "tiny-seam-digest", Name: "Tiny seam set", Version: "0", RuleCount: 1, Files: signatureFS{
		"@coraza.conf-recommended":                               []byte(""),
		"@crs-setup.conf.example":                                []byte(""),
		"@owasp_crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf": []byte("SecRule ARGS \"@rx needle\" \"id:900001,phase:1,deny\"\n"),
	}}
}

// TestCompileManagedEngineSeam proves the test compile seam shares one
// compiled family per engine key across replicas, keeps validated options per
// caller, and that an App without the seam (production) compiles its own
// engine on every call.
func TestCompileManagedEngineSeam(t *testing.T) {
	t.Parallel()
	set := testTinySignatureSet()
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20}
	production := &App{}
	firstProduction, _, e := production.compileManagedEngine(set, options)
	if e != nil {
		t.Fatal(e)
	}
	secondProduction, _, e := production.compileManagedEngine(set, options)
	if e != nil {
		t.Fatal(e)
	}
	if firstProduction == secondProduction {
		t.Fatal("an App without the test seam reused a compiled engine")
	}
	seamed := &App{testCompileEngine: testCompileEngineShared}
	first, firstOptions, e := seamed.compileManagedEngine(set, options)
	if e != nil {
		t.Fatal(e)
	}
	second, _, e := seamed.compileManagedEngine(set, options)
	if e != nil {
		t.Fatal(e)
	}
	if first != second || first == firstProduction {
		t.Fatal("replicas with the test seam did not share one compiled runtime")
	}
	if firstOptions.Mode != "block" || firstOptions.SetID != set.ID {
		t.Fatalf("validated options not returned per caller: %+v", firstOptions)
	}
	other, _, e := seamed.compileManagedEngine(set, managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20, Paranoia: 2})
	if e != nil {
		t.Fatal(e)
	}
	if other == first {
		t.Fatal("a different engine key shared one compiled runtime")
	}
}
