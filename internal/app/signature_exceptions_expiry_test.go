package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A stored scoped exclusion whose end time has passed keeps loading: the
// shared normalization and the set validation both accept it, so a
// configuration refresh, a snapshot cache restore, a canary snapshot and the
// protection status all keep working. Only the upper bound stays, because it
// holds for every value that was valid when it was saved.
func TestStoredScopedExclusionPastEndKeepsLoading(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	ended := time.Now().Add(-time.Hour).UTC()
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20, ScopedExclusions: []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", Parameters: []string{"q"}, ExpiresAt: &ended}}}
	if _, e = normalizeManagedSignatures(options); e != nil {
		t.Fatalf("normalization refused a stored entry whose end passed: %v", e)
	}
	if _, e = validateManagedOptions(set, options); e != nil {
		t.Fatalf("set validation refused a stored entry whose end passed: %v", e)
	}
	tooFar := time.Now().Add(maxExclusionLifetime + time.Hour).UTC()
	far := options
	far.ScopedExclusions = []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", ExpiresAt: &tooFar}}
	if _, e = normalizeManagedSignatures(far); e == nil || !strings.Contains(e.Error(), "at most 30 days") {
		t.Fatalf("upper bound no longer enforced: %v", e)
	}
}

// A policy save may carry an exclusion whose end has passed unchanged, but a
// newly added or re-dated entry must still end in the future.
func TestSaveRequiresFutureScopedExclusionEnds(t *testing.T) {
	t.Parallel()
	scoped := func(end *time.Time) signatureException {
		return signatureException{RuleIDs: []int{942100}, PathPrefix: "/search", ExpiresAt: end}
	}
	past := time.Now().Add(-time.Hour).UTC()
	earlier := time.Now().Add(-2 * time.Hour).UTC()
	future := time.Now().Add(time.Hour).UTC()
	cases := []struct {
		name   string
		stored []signatureException
		next   []signatureException
		refuse string
	}{
		{name: "carried unchanged", stored: []signatureException{scoped(&past)}, next: []signatureException{scoped(&past)}},
		{name: "added with a past end", next: []signatureException{scoped(&past)}, refuse: "expiry must be in the future"},
		{name: "re-dated to another past end", stored: []signatureException{scoped(&past)}, next: []signatureException{scoped(&earlier)}, refuse: "expiry must be in the future"},
		{name: "re-dated to a future end", stored: []signatureException{scoped(&past)}, next: []signatureException{scoped(&future)}},
		{name: "removed", stored: []signatureException{scoped(&past)}},
		{name: "added with a future end", next: []signatureException{scoped(&future)}},
	}
	for _, c := range cases {
		e := requireFutureExclusions(c.stored, c.next)
		if c.refuse == "" {
			if e != nil {
				t.Errorf("%s: refused: %v", c.name, e)
			}
			continue
		}
		if e == nil || !strings.Contains(e.Error(), c.refuse) {
			t.Errorf("%s: want refusal %q, got %v", c.name, c.refuse, e)
		}
	}
}

// The engine honors a scoped exclusion until its end time and inspects the
// rule again afterwards, without waiting in real time.
func TestScopedExclusionStopsInspectingAfterEnd(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	ended := time.Now().Add(-time.Hour).UTC()
	until := time.Now().Add(time.Hour).UTC()
	with := func(end *time.Time) managedSignatureOptions {
		return managedSignatureOptions{SetID: set.ID, Mode: "observe", BodyLimit: 1 << 20, ScopedExclusions: []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", ExpiresAt: end}}}
	}
	ruleFired := func(options managedSignatureOptions) bool {
		runtime, validated, e := compileManagedSignatures(set, options)
		if e != nil {
			t.Fatal(e)
		}
		if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
			defer closer.Close()
		}
		a := &App{managedSlots: make(chan struct{}, 64)}
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://ended.test/search?q="+url.QueryEscape("1' OR '1'='1' --"), nil)
		r.Header.Set("User-Agent", "Expiry client")
		result, _, _ := a.inspectManaged(runtime, validated, r, netip.MustParseAddr("198.51.100.1"), true)
		for _, id := range result.RuleIDs {
			if id == 942100 {
				return true
			}
		}
		return false
	}
	if ruleFired(with(&until)) {
		t.Fatal("rule fired while the exclusion was in force")
	}
	if !ruleFired(with(&ended)) {
		t.Fatal("rule did not inspect again after the exclusion ended")
	}
}

// endedExclusionFixture is one administrator on a database-backed replica with
// one application and one policy carrying a scoped exclusion.
type endedExclusionFixture struct {
	t    *testing.T
	a    *App
	cfg  Config
	api  testAPI
	site int64
}

func endedExclusionSetup(t *testing.T) endedExclusionFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar, Timeout: 30 * time.Second}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "ended-admin", "password": "long ended exclusion password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "ended-admin", "password": "long ended exclusion password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Ended exclusion app", "hostnames": []string{"ended-exclusion.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	return endedExclusionFixture{t: t, a: a, cfg: cfg, api: api, site: site}
}

// view returns one policy's current view.
func (f endedExclusionFixture) view(id int64) policyView {
	f.t.Helper()
	var policies []policyView
	if e := json.Unmarshal(f.api.call("GET", "/api/policies", nil, 200), &policies); e != nil {
		f.t.Fatal(e)
	}
	for _, current := range policies {
		if current.ID == id {
			return current
		}
	}
	f.t.Fatalf("policy %d is not in the list", id)
	return policyView{}
}

// age moves the stored exclusion's end time one hour into the past, in the
// policy row and in every recorded revision, as passing time does.
func (f endedExclusionFixture) age(id int64) {
	f.t.Helper()
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if _, e := f.a.db.Exec(context.Background(), `UPDATE policies SET spec=jsonb_set(spec,'{managed_signatures,scoped_exclusions,0,expires_at}',to_jsonb($2::text)) WHERE id=$1`, id, past); e != nil {
		f.t.Fatal(e)
	}
	if _, e := f.a.db.Exec(context.Background(), `UPDATE policy_revisions SET spec=jsonb_set(spec,'{managed_signatures,scoped_exclusions,0,expires_at}',to_jsonb($2::text)) WHERE policy_id=$1`, id, past); e != nil {
		f.t.Fatal(e)
	}
}

// A policy whose stored scoped exclusion has ended keeps saving, rolling back
// and loading: an unchanged save and a rollback to a revision that holds the
// entry both work, a new or re-dated entry with a past end is still refused,
// and a replica started on the stored configuration becomes ready.
func TestPolicyWithEndedScopedExclusionKeepsServing(t *testing.T) {
	f := endedExclusionSetup(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	rfc := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }
	exclusion := func(at string) map[string]any {
		return map[string]any{"rule_ids": []int{942100}, "path_prefix": "/search", "expires_at": at}
	}
	shape := func(exclusions []any) map[string]any {
		return map[string]any{"spec": map[string]any{
			"name": "Ended exclusion policy", "mode": "block",
			"requests_per_second": 100, "burst": 200, "site_requests_per_second": 100, "site_burst": 200,
			"groups":             []any{},
			"managed_signatures": map[string]any{"set_id": set.ID, "mode": "block", "paranoia_level": 1, "inbound_threshold": 5, "outbound_threshold": 4, "body_limit_bytes": 1048576, "response_body_limit_bytes": 4096, "scoped_exclusions": exclusions},
		}, "applications": []any{map[string]any{"site_id": f.site, "source_cidrs": []string{}, "priority": 0}}, "revision": 0}
	}
	id := mustID(t, f.api.call("POST", "/api/policies", shape([]any{exclusion(rfc(30 * time.Minute))}), 200))
	path := fmt.Sprintf("/api/policies/%d", id)
	f.age(id)

	// A rollback to the revision that holds the ended entry restores it.
	f.api.call("POST", path+"/rollback", map[string]any{"revision": f.view(id).Revision, "target_revision": 1}, 200)

	// An unchanged save keeps carrying the ended entry.
	f.api.call("PUT", path, echoSave(f.view(id)), 200)

	// A re-dated entry with a past end is still refused.
	redated := echoSave(f.view(id))
	earlier := time.Now().Add(-2 * time.Hour).UTC()
	redated.Spec.ManagedSignatures.ScopedExclusions[0].ExpiresAt = &earlier
	if body := f.api.call("PUT", path, redated, 400); !strings.Contains(string(body), "expiry must be in the future") {
		t.Fatalf("re-dated entry refusal: %s", body)
	}

	// A newly added entry with a past end is still refused.
	added := echoSave(f.view(id))
	added.Spec.ManagedSignatures.ScopedExclusions = append(added.Spec.ManagedSignatures.ScopedExclusions, signatureException{RuleIDs: []int{942100}, PathPrefix: "/upload", ExpiresAt: &earlier})
	if body := f.api.call("PUT", path, added, 400); !strings.Contains(string(body), "expiry must be in the future") {
		t.Fatalf("added entry refusal: %s", body)
	}

	// A replica started on the stored configuration loads it and becomes
	// ready.
	replica := newTestReplica(t, f.cfg)
	eventually(t, func() bool { return managementCode(replica, "/readyz") == http.StatusOK })
}

// A snapshot cache holding an entry whose end has passed restores, and the
// replica serves from it.
func TestSnapshotCacheRestoresEndedScopedExclusion(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	ended := time.Now().Add(-time.Hour).UTC()
	options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, BodyLimit: 1 << 20, ScopedExclusions: []signatureException{{RuleIDs: []int{942100}, PathPrefix: "/search", ExpiresAt: &ended}}})
	if e != nil {
		t.Fatal(e)
	}
	key := managedEngineKey(options)
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	cfg := Config{Key: make([]byte, 32), KeyID: "primary", DatabaseURL: "postgres://ended-exclusion-cache", SnapshotCacheFile: filepath.Join(t.TempDir(), "snapshot"), SnapshotCacheMaxAge: time.Hour}
	writer := &App{cfg: cfg}
	cached := &snapshot{
		version: 1,
		routes:  map[string]*route{"ended.test": {site: Site{ID: 1, Hostnames: []string{"ended.test"}, Upstream: "http://127.0.0.1:9"}}},
		policyBindings: map[int64][]compiledPolicyBinding{1: {{
			ID: 1, Revision: 1, Name: "Ended exclusion", Priority: 10000, Protection: policy,
			ManagedOptions: options, ManagedKey: key, ManagedSet: &set,
		}}},
		managedSets: map[string]signatureSet{set.ID: set},
	}
	if e := writer.writeSnapshotCache(cached); e != nil {
		t.Fatal(e)
	}
	replica, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer replica.Close()
	if replica.active.Load() == nil || !replica.cacheRestored.Load() {
		t.Fatal("cached snapshot not restored")
	}
	waitForCondition(t, "cached engine load", func() bool { return replica.enginesWarmDone.Load() })
	if code := managementCode(replica, "/readyz"); code != http.StatusOK {
		t.Fatalf("restored replica readyz: %d", code)
	}
}
