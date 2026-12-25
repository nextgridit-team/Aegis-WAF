package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func protectionPackBinding(t *testing.T, set signatureSet, merged signatureSet, pack detectionPack) compiledPolicyBinding {
	t.Helper()
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{}}
	packIDs := signatureIDs(pack.Files)
	for id := range packIDs {
		if detectionPackBand(id) {
			options.Exclusions = []int{id}
			break
		}
	}
	validated, e := validateManagedOptions(merged, options)
	if e != nil {
		t.Fatal(e)
	}
	p, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	return compiledPolicyBinding{
		ID: 9, Revision: 1, Name: "Baseline protection (Observe)", Priority: 10000,
		Protection: p, ManagedOptions: validated,
		ManagedKey: managedEngineKey(validated) + "+" + pack.Digest,
		ManagedSet: &merged,
	}
}

func TestSealedSnapshotCacheRestoresDetectionPackSet(t *testing.T) {
	now := time.Now()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	if len(pack.Files) == 0 {
		t.Fatal("no detection pack files")
	}
	merged, e := mergedDetectionSet(set, pack)
	if e != nil {
		t.Fatal(e)
	}
	binding := protectionPackBinding(t, set, merged, pack)
	s := &snapshot{
		version:        2,
		managedSets:    map[string]signatureSet{set.ID: set, merged.ID: merged},
		policyBindings: map[int64][]compiledPolicyBinding{1: {binding}},
	}
	cfg := Config{Key: make([]byte, 32), KeyID: "primary", DatabaseURL: "postgres://cache-test", SnapshotCacheMaxAge: time.Hour}
	a := &App{cfg: cfg}
	sealed, e := a.archiveSnapshot(s, now)
	if e != nil {
		t.Fatal(e)
	}
	restored, e := a.decodeSnapshot(sealed, now)
	if e != nil {
		t.Fatal(e)
	}
	got := restored.policyBindings[1][0]
	if got.ManagedSet == nil || got.ManagedSet.ID != merged.ID || !setHasDetectionPack(*got.ManagedSet) {
		t.Fatalf("restored binding set %+v, want %s", got.ManagedSet, merged.ID)
	}
	if got.ManagedKey != binding.ManagedKey {
		t.Fatalf("restored engine key %q, want %q", got.ManagedKey, binding.ManagedKey)
	}
	// An older cache without the archived set identity still restores the
	// detection-pack set for a pack binding.
	raw, e := open(a.cfg.Key, a.cacheAAD(), sealed)
	if e != nil {
		t.Fatal(e)
	}
	var cached cachedSnapshot
	if e = json.Unmarshal(raw, &cached); e != nil {
		t.Fatal(e)
	}
	for site, bindings := range cached.Bindings {
		for n := range bindings {
			bindings[n].ManagedSetID = ""
		}
		cached.Bindings[site] = bindings
	}
	raw, e = json.Marshal(cached)
	if e != nil {
		t.Fatal(e)
	}
	old, e := seal(a.cfg.Key, a.cacheAAD(), raw)
	if e != nil {
		t.Fatal(e)
	}
	legacy, e := a.decodeSnapshot(old, now)
	if e != nil {
		t.Fatal(e)
	}
	if legacy.policyBindings[1][0].ManagedSet == nil || legacy.policyBindings[1][0].ManagedSet.ID != merged.ID {
		t.Fatal("older cache did not resolve the detection-pack set")
	}
}

func TestCachedDetectionPackSetValidationBounds(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	merged, e := mergedDetectionSet(set, pack)
	if e != nil {
		t.Fatal(e)
	}
	if e := validateCachedSignatureSet(merged.ID, merged); e != nil {
		t.Fatalf("valid merged set rejected: %v", e)
	}
	cloneSet := func() signatureSet {
		files := signatureFS{}
		for name, data := range merged.Files {
			files[name] = append([]byte{}, data...)
		}
		clone := merged
		clone.Files = files
		return clone
	}
	badPath := cloneSet()
	badPath.Files[detectionPackMount+"1-Bad.conf"] = []byte("SecRule ARGS \"@rx x\" \"id:600999,phase:2,pass,msg:'x'\"")
	oversize := cloneSet()
	for name := range oversize.Files {
		if strings.HasPrefix(name, detectionPackMount) {
			oversize.Files[name] = make([]byte, maxDetectionPackFileBytes+1)
			break
		}
	}
	badCount := signatureFS{}
	for n := 0; n < maxDetectionPackFiles+1; n++ {
		badCount[detectionPackMount+"1-extra-file-"+string(rune('a'+n%26))+string(rune('a'+n/26))+".conf"] = []byte("x")
	}
	badDigest := cloneSet()
	badDigest.Digest = set.Digest
	badCountRule := cloneSet()
	badCountRule.RuleCount++
	badID := cloneSet()
	badID.ID = set.ID
	for name, bad := range map[string]signatureSet{"path": badPath, "oversize": oversize, "digest": badDigest, "count": badCountRule} {
		if e := validateCachedSignatureSet(bad.ID, bad); e == nil {
			t.Fatalf("%s tampered cached set accepted", name)
		}
	}
	if e := validateCachedSignatureSet(badID.ID, badID); e == nil {
		t.Fatal("plain identity with pack files accepted")
	}
	if _, e := mountedDetectionPackDigest(badCount); e == nil {
		t.Fatal("oversized pack file count accepted")
	}
}

func TestSnapshotCacheRestoresDefaultObserveApplication(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.SnapshotCacheFile = filepath.Join(t.TempDir(), "snapshot")
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	c := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	drillLogin(t, &c, cfg, "admin", "snapshot pack restore password")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	defer up.Close()
	site := mustID(t, c.call("POST", "/api/sites", map[string]any{"name": "Observe baseline app", "hostnames": []string{"observe-cache.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(cfg.SnapshotCacheFile); e != nil {
		t.Fatalf("snapshot cache was not written: %v", e)
	}
	restored := &App{cfg: cfg}
	t.Cleanup(restored.stopEngineWarm)
	if e := restored.restoreSnapshotCache(); e != nil {
		t.Fatalf("snapshot cache with the default Observe policy did not restore: %v", e)
	}
	if restored.active.Load() == nil || !restored.cacheRestored.Load() {
		t.Fatal("restored replica has no active snapshot")
	}
	bindings := restored.active.Load().policyBindings[site]
	if len(bindings) != 1 {
		t.Fatalf("restored bindings %d", len(bindings))
	}
	binding := bindings[0]
	if binding.ManagedSet == nil || !setHasDetectionPack(*binding.ManagedSet) {
		t.Fatalf("restored policy did not carry the detection pack: %+v", binding.ManagedSet)
	}
	if !strings.Contains(binding.ManagedKey, "+") || strings.HasSuffix(binding.ManagedKey, "+") {
		t.Fatalf("restored engine key lost the pack digest: %q", binding.ManagedKey)
	}
	// Readiness waits for the startup load of the engines the restored
	// policy references; the cached replica must become ready by itself.
	deadline := time.Now().Add(30 * time.Second)
	for !restored.ready() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	w := httptest.NewRecorder()
	restored.Management().ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), "GET", "/readyz", nil))
	if w.Code != 200 {
		t.Fatalf("restored replica readyz %d", w.Code)
	}
	// The restored binding compiles with pack rules selectable.
	runtime, e := restored.acquireManagedEngine(binding.ManagedSet, binding.ManagedKey, binding.ManagedOptions)
	if e != nil {
		t.Fatalf("restored binding did not compile: %v", e)
	}
	if runtime != nil {
		if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}
}
