package app

import (
	"crypto/tls"
	"testing"
	"time"
)

// TestSnapshotCacheCarriesPolicyCanaryAndCredential proves one snapshot cache
// can hold both canary kinds at once: the policy canary shadow (#225) and a
// binding's minted canary credential (#245). Archiving a snapshot carrying
// one of each restores the shadow's engine resolution and the credential's
// trip target together.
func TestSnapshotCacheCarriesPolicyCanaryAndCredential(t *testing.T) {
	t.Parallel()
	now := time.Now()
	a := canaryCacheTestApp(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "observe", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		t.Fatal(e)
	}
	key := managedEngineKey(validated)
	protection, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	hash := [32]byte{1}
	binding := compiledPolicyBinding{
		ManagedOptions: validated,
		ManagedKey:     key,
		ManagedSet:     &set,
		ID:             3,
		Revision:       2,
		Name:           "External",
		Priority:       10000,
		Protection:     protection,
		canaries:       map[[32]byte]canaryRef{hash: {id: 11, placement: "decoy config file"}},
	}
	shadow := &canaryShadow{
		PolicyID:        7,
		PriorRevision:   1,
		PendingRevision: 2,
		WindowEnd:       now.Add(time.Hour),
		AutoPromote:     true,
		ManagedOptions:  validated,
		ManagedKey:      key,
		ManagedSet:      &set,
	}
	s := &snapshot{
		version:          2,
		managedSets:      map[string]signatureSet{set.ID: set},
		certificates:     map[int64]*tls.Certificate{},
		routes:           map[string]*route{},
		rules:            map[int64][]compiledRule{},
		capture:          map[int64]*capturePolicy{},
		protection:       map[int64]*protectionPolicy{},
		siteDeclarations: map[int64][]fieldDeclaration{},
		policyBindings:   map[int64][]compiledPolicyBinding{1: {binding}},
		canaries:         map[int64]*canaryShadow{7: shadow},
	}
	sealed, e := a.archiveSnapshot(s, now)
	if e != nil {
		t.Fatal(e)
	}
	restored, e := a.decodeSnapshot(sealed, now)
	if e != nil {
		t.Fatalf("a cache holding both canary kinds must restore: %s", e)
	}
	restoredShadow := restored.canaries[7]
	if restoredShadow == nil || restoredShadow.ManagedKey != key || restoredShadow.ManagedSet == nil || restoredShadow.ManagedSet.ID != set.ID {
		t.Fatalf("restored canary shadow lost its engine resolution: %+v", restoredShadow)
	}
	if restoredShadow.PriorRevision != 1 || restoredShadow.PendingRevision != 2 || !restoredShadow.AutoPromote || !restoredShadow.WindowEnd.Equal(now.Add(time.Hour)) {
		t.Fatalf("restored canary shadow lost its lifecycle fields: %+v", restoredShadow)
	}
	bindings := restored.policyBindings[1]
	if len(bindings) != 1 {
		t.Fatalf("restored bindings: %+v", bindings)
	}
	ref, ok := bindings[0].canaries[hash]
	if !ok || ref.id != 11 || ref.placement != "decoy config file" {
		t.Fatalf("restored binding lost its canary credential: %+v", bindings[0].canaries)
	}
}
