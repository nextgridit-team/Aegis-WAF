package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Tighten-only policy saves (#224, #606): the delta classifier must compare
// the whole policy — nothing outside the managed signature settings may
// change — against a prior spec resolved the same way the incoming one is,
// and an exclusion a policy already carries may only be kept or shortened.

// tightenFixture is one owner, one application and one tighten-only agent
// key scoped to that application, with a one-hour exclusion cap.
type tightenFixture struct {
	a     *App
	srv   *httptest.Server
	owner testAPI
	key   boundaryClient
	site  int64
}

func newTightenFixture(t *testing.T) tightenFixture {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	// The full parallel suite loads the database more than a single run, so
	// the tighten-policy fixture leaves room above the product's ten-second
	// simulation limit.
	a.simulationTimeout = 30 * time.Second
	// Tests share the replica's compiled engines between policy simulations so
	// repeated saves do not recompile the same configuration.
	a.simulationEngines = a.engines
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	owner := testAPI{t, client, srv.URL, ""}
	owner.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "tighten policy long test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(owner.call("POST", "/api/login", map[string]string{"username": "admin", "password": "tighten policy long test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	owner.csrf = login["csrf"]
	peer := mustID(t, owner.call("POST", "/api/address-objects", map[string]string{"name": "Tighten policy peer", "value": "127.0.0.1"}, 200))
	site := mustID(t, owner.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Tighten policy app", "hostnames": []string{"tighten-policy.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	owner.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, owner, map[string]any{
		"name": "Tighten policy key", "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}},
		"scopes":            []string{"read", "evidence", "draft", "enforce", "configuration"},
		"application_scope": []int64{site}, "tighten_only": true,
		"caps": map[string]any{"max_exclusion_seconds": 3600},
	})
	return tightenFixture{a: a, srv: srv, owner: owner, key: boundaryKeySession(t, srv, secret), site: site}
}

// policyViews reads every policy's current view for building faithful echo
// saves.
func (f tightenFixture) policyViews(t *testing.T) []policyView {
	t.Helper()
	var views []policyView
	if e := json.Unmarshal(f.owner.call("GET", "/api/policies", nil, 200), &views); e != nil {
		t.Fatal(e)
	}
	return views
}

// policyViewOf reads one policy's current view.
func (f tightenFixture) policyViewOf(t *testing.T, id int64) policyView {
	t.Helper()
	for _, view := range f.policyViews(t) {
		if view.ID == id {
			return view
		}
	}
	t.Fatalf("policy %d not found", id)
	return policyView{}
}

// policySaveInput is one policy save request body: the spec, the
// application assignments and the revision the save builds on.
type policySaveInput struct {
	Spec           policySpec         `json:"spec"`
	Applications   []policyAssignment `json:"applications"`
	Revision       int64              `json:"revision"`
	RefreshRules   bool               `json:"refresh_rules,omitempty"`
	RefreshRuleIDs []int64            `json:"refresh_rule_ids,omitempty"`
	RuleUpdates    []policyRuleUpdate `json:"rule_updates,omitempty"`
}

// echoSave builds an unchanged-save input for a policy from its current view.
func echoSave(view policyView) policySaveInput {
	return policySaveInput{Spec: view.Spec, Applications: view.Applications, Revision: view.Revision}
}

// keySave runs one policy save through the tighten-only key: the simulation
// first (candidate validation), then the live call with its receipt. The
// returned text and refusal flag come from whichever step refused.
func (f tightenFixture) keySave(t *testing.T, id int64, input policySaveInput) (string, bool) {
	t.Helper()
	path := fmt.Sprintf("/api/policies/%d", id)
	text, isErr := f.key.call("simulate_rule_impact", map[string]any{
		"method": "PUT", "path": path, "input": input,
		"test_payloads": []any{map[string]any{"host": "tighten-policy.test", "path": "/x", "expected": "allow"}},
	})
	if isErr {
		return text, true
	}
	var summary simulationSummary
	if e := json.Unmarshal([]byte(text), &summary); e != nil || summary.ID == "" {
		t.Fatalf("simulation receipt: %v %s", e, text)
	}
	return f.key.call("management_operation", map[string]any{"method": "PUT", "path": path, "input": input, "simulation_id": summary.ID})
}

// specString reads one nested string out of a stored policy spec.
func (f tightenFixture) specString(t *testing.T, id int64, path string) string {
	t.Helper()
	var value string
	if e := f.a.db.QueryRow(context.Background(), "SELECT coalesce(spec#>>string_to_array($2,','),'') FROM policies WHERE id=$1", id, path).Scan(&value); e != nil {
		t.Fatal(e)
	}
	return value
}

// A tighten-only key can save every built-in policy unchanged, tighten its
// managed thresholds, and may not change the policy's other settings —
// including its community protections — at all (#606).
func TestAgentTightenBuiltInPolicySave(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	assignment := []any{map[string]any{"site_id": f.site, "source_cidrs": []string{}, "priority": 0}}
	pinned := false
	found := 0
	for _, view := range f.policyViews(t) {
		if view.Spec.Community == nil {
			continue
		}
		found++
		path := fmt.Sprintf("/api/policies/%d", view.ID)

		// The owner assigns the built-in policy to the key's application.
		f.owner.call("PUT", path, map[string]any{"spec": view.Spec, "applications": assignment, "revision": view.Revision}, 200)

		// Cover both community update modes: the built-ins follow the
		// feed by default; the second one is pinned by the owner.
		if pinned {
			view = f.policyViewOf(t, view.ID)
			view.Spec.Community.UpdateMode = "pinned"
			f.owner.call("PUT", path, map[string]any{"spec": view.Spec, "applications": assignment, "revision": view.Revision}, 200)
		}
		pinned = true

		// An unchanged save of the built-in policy is accepted.
		if text, refused := f.keySave(t, view.ID, echoSave(f.policyViewOf(t, view.ID))); refused {
			t.Fatalf("unchanged save of %q refused: %.300s", view.Spec.Name, text)
		}

		// A permitted tightening — a lower inbound threshold — is accepted.
		tightened := echoSave(f.policyViewOf(t, view.ID))
		tightened.Spec.ManagedSignatures.Threshold = 4
		if text, refused := f.keySave(t, view.ID, tightened); refused {
			t.Fatalf("tightened save of %q refused: %.300s", view.Spec.Name, text)
		}
		if got := f.specString(t, view.ID, "managed_signatures,inbound_threshold"); got != "4" {
			t.Fatalf("tightened threshold = %q, want 4", got)
		}

		// Changing the community protections themselves is refused.
		communityChange := echoSave(f.policyViewOf(t, view.ID))
		communityChange.Spec.Community.Enabled = false
		if text, refused := f.keySave(t, view.ID, communityChange); !refused || !strings.Contains(text, "cannot change the policy outside its managed signature settings") {
			t.Fatalf("community change of %q: refused=%v %.300s", view.Spec.Name, refused, text)
		}
	}
	if found < 2 {
		t.Fatalf("expected the built-in policies to carry community protections, found %d", found)
	}
}

// A tighten-only policy save must deliver the whole policy: leaving a
// setting out is a change, and an exclusion the policy carries may be
// shortened but not extended or made standing.
func TestAgentTightenPolicySaveMustBeComplete(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	rfc := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }
	exclusion := func(at any) []any {
		x := map[string]any{"rule_ids": []int{920100}, "path_prefix": "/upload"}
		if at != nil {
			x["expires_at"] = at
		}
		return []any{x}
	}
	shape := func(exclusions []any, risk any) map[string]any {
		return map[string]any{"spec": map[string]any{
			"name": "Tighten policy target", "mode": "block",
			"requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000,
			"groups":             []any{},
			"managed_signatures": map[string]any{"set_id": set.ID, "mode": "block", "paranoia_level": 1, "inbound_threshold": 5, "outbound_threshold": 4, "body_limit_bytes": 1048576, "response_body_limit_bytes": 4096, "scoped_exclusions": exclusions},
			"client_risk":        risk,
		}, "applications": []any{map[string]any{"site_id": f.site, "source_cidrs": []string{}, "priority": 0}}, "revision": 0}
	}
	risk := map[string]any{"mode": "enforce", "half_life_s": 3600, "block_minutes": 5, "escalation_factor": 2}
	id := mustID(t, f.owner.call("POST", "/api/policies", shape(exclusion(rfc(30*time.Minute)), risk), 200))

	// An exclusion may be shortened.
	shortened := echoSave(f.policyViewOf(t, id))
	later := time.Now().Add(10 * time.Minute).UTC()
	shortened.Spec.ManagedSignatures.ScopedExclusions[0].ExpiresAt = &later
	if text, refused := f.keySave(t, id, shortened); refused {
		t.Fatalf("shortened exclusion refused: %.300s", text)
	}
	if got := f.specString(t, id, "managed_signatures,scoped_exclusions,0,expires_at"); !strings.HasPrefix(got, later.Format("2006-01-02T15")) {
		t.Fatalf("stored expiry = %q, want the shortened one", got)
	}

	// An unchanged save is accepted.
	if text, refused := f.keySave(t, id, echoSave(f.policyViewOf(t, id))); refused {
		t.Fatalf("unchanged save refused: %.300s", text)
	}

	refuse := func(name string, mutate func(spec *policySpec)) {
		t.Helper()
		input := echoSave(f.policyViewOf(t, id))
		mutate(&input.Spec)
		if text, refused := f.keySave(t, id, input); !refused {
			t.Fatalf("%s accepted", name)
		} else {
			t.Logf("%s refused: %.200s", name, text)
		}
	}

	// Extending the exclusion, dropping its expiry, leaving settings out and
	// renaming the policy are all refused.
	refuse("extended exclusion", func(spec *policySpec) {
		later := time.Now().Add(20 * 24 * time.Hour).UTC()
		spec.ManagedSignatures.ScopedExclusions[0].ExpiresAt = &later
	})
	refuse("standing exclusion", func(spec *policySpec) {
		spec.ManagedSignatures.ScopedExclusions[0].ExpiresAt = nil
	})
	refuse("setting left out", func(spec *policySpec) { spec.ClientRisk = nil })
	refuse("renamed policy", func(spec *policySpec) { spec.Name = "Another name" })
	refuse("redescribed policy", func(spec *policySpec) { spec.Description = "Another description" })

	// A scope the policy does not carry yet still needs a bounded expiry.
	refuse("new exclusion without expiry", func(spec *policySpec) {
		spec.ManagedSignatures.ScopedExclusions = []signatureException{{RuleIDs: []int{920120}, PathPrefix: "/new"}}
	})
}

// The comparison baseline resolves the stored spec the way the engine
// reads it now, not the way it was stored: a setting the engine no longer
// honors must not block the comparison, and a save that re-adds it meets the
// rules for added settings instead of carrying the stored one.
func TestAgentTightenPolicySaveCanonicalPrior(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	rfc := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }
	exclusion := func(at any) []any {
		x := map[string]any{"rule_ids": []int{920100}, "path_prefix": "/upload"}
		if at != nil {
			x["expires_at"] = at
		}
		return []any{x}
	}
	shape := func(exclusions []any) map[string]any {
		return map[string]any{"spec": map[string]any{
			"name": "Tighten policy aged", "mode": "block",
			"requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000,
			"groups":             []any{},
			"managed_signatures": map[string]any{"set_id": set.ID, "mode": "block", "paranoia_level": 1, "inbound_threshold": 5, "outbound_threshold": 4, "body_limit_bytes": 1048576, "response_body_limit_bytes": 4096, "scoped_exclusions": exclusions},
		}, "applications": []any{map[string]any{"site_id": f.site, "source_cidrs": []string{}, "priority": 0}}, "revision": 0}
	}
	id := mustID(t, f.owner.call("POST", "/api/policies", shape(exclusion(rfc(30*time.Minute))), 200))

	// Age the stored exclusion past its end, as passing time does.
	age := func() {
		if _, e := f.a.db.Exec(context.Background(), `UPDATE policies SET spec=jsonb_set(spec,'{managed_signatures,scoped_exclusions,0,expires_at}',to_jsonb($2::text)) WHERE id=$1`, id, rfc(-time.Hour)); e != nil {
			t.Fatal(e)
		}
	}
	age()

	// Echoing the stored entry as it stands is accepted: an entry whose end
	// has passed is carried on unchanged, without effect, until it is
	// dropped.
	if text, refused := f.keySave(t, id, echoSave(f.policyViewOf(t, id))); refused {
		t.Fatalf("echo of the aged entry: %.300s", text)
	}
	view := f.policyViewOf(t, id)

	// Re-dating the aged entry to another past instant is refused: a
	// changed entry must end in the future.
	redated := echoSave(view)
	earlier := time.Now().Add(-2 * time.Hour).UTC()
	redated.Spec.ManagedSignatures.ScopedExclusions[0].ExpiresAt = &earlier
	if text, refused := f.keySave(t, id, redated); !refused || !strings.Contains(text, "expiry must be in the future") {
		t.Fatalf("re-dated aged entry: refused=%v %.300s", refused, text)
	}

	// Re-adding the scope is adding an exclusion: its expiry must sit
	// inside the key's cap.
	beyond := echoSave(view)
	later := time.Now().Add(2 * time.Hour).UTC()
	beyond.Spec.ManagedSignatures.ScopedExclusions[0].ExpiresAt = &later
	if text, refused := f.keySave(t, id, beyond); !refused || !strings.Contains(text, "at most 3600 seconds") {
		t.Fatalf("re-add beyond the cap: refused=%v %.300s", refused, text)
	}

	// Dropping the stored entry, with nothing else changed, is accepted.
	removed := echoSave(view)
	removed.Spec.ManagedSignatures.ScopedExclusions = nil
	if text, refused := f.keySave(t, id, removed); refused {
		t.Fatalf("removal refused: %.300s", text)
	}

	// Re-adding the scope inside the cap is accepted.
	within := echoSave(f.policyViewOf(t, id))
	soon := time.Now().Add(20 * time.Minute).UTC()
	within.Spec.ManagedSignatures.ScopedExclusions = []signatureException{{RuleIDs: []int{920100}, PathPrefix: "/upload", ExpiresAt: &soon}}
	if text, refused := f.keySave(t, id, within); refused {
		t.Fatalf("re-add inside the cap refused: %.300s", text)
	}

	// Dropping it again while tightening is accepted.
	age()
	tightened := echoSave(f.policyViewOf(t, id))
	tightened.Spec.ManagedSignatures.ScopedExclusions = nil
	tightened.Spec.ManagedSignatures.Threshold = 4
	if text, refused := f.keySave(t, id, tightened); refused {
		t.Fatalf("removal with tightening refused: %.300s", text)
	}
	if got := f.specString(t, id, "managed_signatures,inbound_threshold"); got != "4" {
		t.Fatalf("stored threshold = %q, want 4", got)
	}
}

// A catalogue rule withdrawn after the policy stored its selection must
// not block a tighten-only save: the comparison baseline resolves the
// stored selection the same way the save does, so the withdrawal is not a
// change made by the key.
func TestAgentTightenPolicySaveWithdrawnMitigation(t *testing.T) {
	t.Parallel()
	f := newTightenFixture(t)
	assignment := []any{map[string]any{"site_id": f.site, "source_cidrs": []string{}, "priority": 0}}
	for _, view := range f.policyViews(t) {
		if view.Spec.Community == nil || len(view.Spec.Community.Rules) < 2 {
			continue
		}
		path := fmt.Sprintf("/api/policies/%d", view.ID)
		f.owner.call("PUT", path, map[string]any{"spec": view.Spec, "applications": assignment, "revision": view.Revision}, 200)

		withdrawn := f.policyViewOf(t, view.ID).Spec.Community.Rules[0].RuleID
		if _, e := f.a.db.Exec(context.Background(), "UPDATE rule_catalog SET available=false WHERE id=$1", withdrawn); e != nil {
			t.Fatal(e)
		}

		if text, refused := f.keySave(t, view.ID, echoSave(f.policyViewOf(t, view.ID))); refused {
			t.Fatalf("unchanged save after withdrawal refused: %.300s", text)
		}
		tightened := echoSave(f.policyViewOf(t, view.ID))
		tightened.Spec.ManagedSignatures.Threshold = 4
		if text, refused := f.keySave(t, view.ID, tightened); refused {
			t.Fatalf("tightened save after withdrawal refused: %.300s", text)
		}
		return
	}
	t.Fatal("no built-in policy with at least two community mitigations found")
}

// The delta classifier refuses a change to every field of policySpec outside
// the managed signature block and the rate-limit fields tightenRateDelta
// classifies directionally, including fields added after this test was
// written: the walk fails closed on kinds it cannot mutate.
func TestTightenPolicyDeltaFieldCoverage(t *testing.T) {
	classified := map[string]bool{
		"ManagedSignatures": true, "FloodEnabled": true, "RequestsPerSecond": true,
		"Burst": true, "SiteRequestsPerSecond": true, "SiteBurst": true, "EndpointRates": true,
	}
	typ := reflect.TypeOf(policySpec{})
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if classified[field.Name] {
			continue // classified directionally by tightenManagedDelta or tightenRateDelta
		}
		prior := policySpec{}
		next := policySpec{}
		if !mutatePolicyField(reflect.ValueOf(&next).Elem().Field(i)) {
			t.Fatalf("%s: no mutation available to prove the field is guarded", field.Name)
		}
		if e := tightenPolicyDelta(agentCaps{}, prior, next); e == nil {
			t.Fatalf("%s: a change to this field was accepted", field.Name)
		}
	}
}

// mutatePolicyField changes one field so it no longer equals its zero value,
// descending into structs, and reports whether it could.
func mutatePolicyField(v reflect.Value) bool {
	if v.Kind() == reflect.String {
		v.SetString("changed")
		return true
	}
	if v.Kind() == reflect.Bool {
		v.SetBool(true)
		return true
	}
	if v.Kind() >= reflect.Int && v.Kind() <= reflect.Int64 {
		v.SetInt(1)
		return true
	}
	if v.Kind() == reflect.Slice {
		v.Set(reflect.Append(reflect.MakeSlice(v.Type(), 0, 1), reflect.Zero(v.Type().Elem())))
		return true
	}
	if v.Kind() == reflect.Pointer {
		v.Set(reflect.New(v.Type().Elem()))
		return true
	}
	if v.Kind() == reflect.Struct {
		for n := 0; n < v.NumField(); n++ {
			if v.Field(n).CanSet() && mutatePolicyField(v.Field(n)) {
				return true
			}
		}
	}
	return false
}

// Scoped exclusions a policy already carries may be kept or shortened;
// extending one, making it standing, or adding a scope without a bounded
// expiry inside the cap is refused.
func TestTightenExclusionDeltaShortenOnly(t *testing.T) {
	base := time.Now()
	at := func(d time.Duration) *time.Time {
		t := base.Add(d)
		return &t
	}
	scoped := func(expiry *time.Time) signatureException {
		return signatureException{RuleIDs: []int{920100}, PathPrefix: "/upload", ExpiresAt: expiry}
	}
	cases := []struct {
		name    string
		caps    agentCaps
		old     []signatureException
		new     []signatureException
		refused string
	}{
		{name: "kept as is", old: []signatureException{scoped(at(time.Hour))}, new: []signatureException{scoped(at(time.Hour))}},
		{name: "shortened", old: []signatureException{scoped(at(time.Hour))}, new: []signatureException{scoped(at(30 * time.Minute))}},
		{name: "removed", old: []signatureException{scoped(at(time.Hour))}, new: nil},
		{name: "standing prior shortened", old: []signatureException{scoped(nil)}, new: []signatureException{scoped(at(time.Hour))}},
		{name: "standing prior kept", old: []signatureException{scoped(nil)}, new: []signatureException{scoped(nil)}},
		{name: "extended", old: []signatureException{scoped(at(time.Hour))}, new: []signatureException{scoped(at(2 * time.Hour))}, refused: "cannot extend"},
		{name: "made standing", old: []signatureException{scoped(at(time.Hour))}, new: []signatureException{scoped(nil)}, refused: "cannot extend"},
		{name: "duplicate scope extended", old: []signatureException{scoped(at(time.Hour)), scoped(at(2 * time.Hour))}, new: []signatureException{scoped(nil)}, refused: "cannot extend"},
		{name: "duplicate scope shortened", old: []signatureException{scoped(nil), scoped(at(2 * time.Hour))}, new: []signatureException{scoped(at(time.Hour)), scoped(at(30 * time.Minute))}},
		{name: "new scope needs an expiry", old: nil, new: []signatureException{scoped(nil)}, refused: "must give every added scoped exclusion an expiry"},
		{name: "new scope inside the cap", caps: agentCaps{MaxExclusionSeconds: 3600}, old: nil, new: []signatureException{scoped(at(30 * time.Minute))}},
		{name: "new scope beyond the cap", caps: agentCaps{MaxExclusionSeconds: 3600}, old: nil, new: []signatureException{scoped(at(2 * time.Hour))}, refused: "at most 3600 seconds"},
	}
	for _, c := range cases {
		e := tightenExclusionDelta(c.caps, c.old, c.new)
		if c.refused == "" {
			if e != nil {
				t.Errorf("%s: refused: %v", c.name, e)
			}
			continue
		}
		if e == nil || !strings.Contains(e.Error(), c.refused) {
			t.Errorf("%s: want refusal %q, got %v", c.name, c.refused, e)
		}
	}
}
