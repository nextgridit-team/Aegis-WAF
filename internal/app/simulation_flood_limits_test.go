package app

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func floodState(protection json.RawMessage, policies map[int64]string, assignments []simulationAssignmentRow) simulationConfigState {
	state := simulationConfigState{
		Protection:  map[int64]json.RawMessage{},
		Policies:    map[int64]json.RawMessage{},
		Sites:       map[int64]simulationSiteRow{},
		Assignments: assignments,
	}
	if len(protection) > 0 {
		state.Protection[1] = protection
	}
	for id, spec := range policies {
		state.Policies[id] = json.RawMessage(spec)
		state.Sites[1] = simulationSiteRow{ID: 1, Name: "Editor"}
	}
	return state
}

// floodCandidate compiles the candidate snapshot bindings from a state's
// stored assignments and policy specs the way loadPolicyBindings does.
func floodCandidate(t *testing.T, state simulationConfigState) *snapshot {
	t.Helper()
	bySite := map[int64][]simulationAssignmentRow{}
	for _, assignment := range state.Assignments {
		bySite[assignment.SiteID] = append(bySite[assignment.SiteID], assignment)
	}
	sites := make([]int64, 0, len(bySite))
	for site := range bySite {
		sites = append(sites, site)
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i] < sites[j] })
	next := &snapshot{policyBindings: map[int64][]compiledPolicyBinding{}}
	bindings := next.policyBindings
	for _, site := range sites {
		rows := bySite[site]
		sort.SliceStable(rows, func(i, j int) bool {
			if rows[i].Priority != rows[j].Priority {
				return rows[i].Priority < rows[j].Priority
			}
			return rows[i].PolicyID < rows[j].PolicyID
		})
		scopes := []policyScope{}
		for _, row := range rows {
			raw, ok := state.Policies[row.PolicyID]
			if !ok {
				t.Fatalf("assignment references missing policy %d", row.PolicyID)
			}
			var spec policySpec
			if e := json.Unmarshal(raw, &spec); e != nil {
				t.Fatal(e)
			}
			member := scopeMember{ID: row.PolicyID, Name: spec.Name, Priority: row.Priority, CIDRs: row.SourceCIDRs, Spec: spec}
			managed, e := normalizeManagedSignatures(spec.ManagedSignatures)
			if e != nil {
				t.Fatal(e)
			}
			member.managed = effectiveManagedOptions(managed, spec.Mode)
			key := scopeKey(row.SourceCIDRs)
			placed := false
			for n := range scopes {
				if scopeKey(scopes[n].CIDRs) == key {
					scopes[n].Members = append(scopes[n].Members, member)
					placed = true
					break
				}
			}
			if !placed {
				scopes = append(scopes, policyScope{CIDRs: row.SourceCIDRs, Members: []scopeMember{member}})
			}
		}
		pool := next.compilePool()
		for n := range scopes {
			binding, e := compileScopeBinding(site, &scopes[n], addressCatalog{}, nil, pool)
			if e != nil {
				t.Fatal(e)
			}
			bindings[site] = append(bindings[site], *binding)
		}
	}
	return next
}

func floodAppSettings(t *testing.T) json.RawMessage {
	t.Helper()
	appSettings := defaultProtection()
	appSettings.Mode = "block"
	appSettings.RequestsPerSecond, appSettings.Burst, appSettings.SiteRequestsPerSecond, appSettings.SiteBurst = 30, 90, 600, 1200
	raw, e := json.Marshal(appSettings)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func TestSimulationFloodLimitEffects(t *testing.T) {
	t.Parallel()
	rawApp := floodAppSettings(t)
	offSettings := defaultProtection()
	rawOff, e := json.Marshal(offSettings)
	if e != nil {
		t.Fatal(e)
	}
	cases := []struct {
		name     string
		settings json.RawMessage
		policy   string
		want     string
	}{
		{"matching limits stay", rawApp, `{"name":"Same","mode":"block","flood_enabled":true,"requests_per_second":30,"burst":90,"site_requests_per_second":600,"site_burst":1200}`, floodLimitEffectStay},
		{"different blocking limits change", rawApp, `{"name":"Tighter","mode":"block","flood_enabled":true,"requests_per_second":10,"burst":30,"site_requests_per_second":100,"site_burst":200}`, floodLimitEffectChange},
		{"disabled flood stops blocking", rawApp, `{"name":"No flood","mode":"block","flood_enabled":false,"requests_per_second":30,"burst":90,"site_requests_per_second":600,"site_burst":1200}`, floodLimitEffectStopBlocking},
		{"observe policy stops blocking", rawApp, `{"name":"Observe","mode":"observe","flood_enabled":true,"requests_per_second":30,"burst":90,"site_requests_per_second":600,"site_burst":1200}`, floodLimitEffectStopBlocking},
		{"application flood off is skipped", rawOff, `{"name":"Same","mode":"block","flood_enabled":true,"requests_per_second":30,"burst":90,"site_requests_per_second":600,"site_burst":1200}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := floodState(tc.settings, nil, nil)
			after := floodState(tc.settings, map[int64]string{7: tc.policy}, []simulationAssignmentRow{{PolicyID: 7, SiteID: 1}})
			effects, warnings, e := simulationFloodLimitEffects(before, after, floodCandidate(t, after))
			if e != nil {
				t.Fatal(e)
			}
			if tc.want == "" {
				if len(effects) != 0 || len(warnings) != 0 {
					t.Fatalf("expected no effect, got %+v %v", effects, warnings)
				}
				return
			}
			if len(effects) != 1 || effects[0].Effect != tc.want || len(warnings) != 1 || warnings[0] != effects[0].Message {
				t.Fatalf("effect = %+v warnings = %v, want %s", effects, warnings, tc.want)
			}
			if effects[0].Application.Mode != "block" || effects[0].Application.RequestsPerSecond != 30 || effects[0].Name != "Editor" || effects[0].PolicyName == "" {
				t.Fatalf("effect details = %+v", effects[0])
			}
		})
	}
}

func TestSimulationFloodLimitEffectsScopeAndExistingAssignment(t *testing.T) {
	t.Parallel()
	rawApp := floodAppSettings(t)
	policies := map[int64]string{7: `{"name":"Scoped","mode":"block","flood_enabled":false,"requests_per_second":10,"burst":30,"site_requests_per_second":100,"site_burst":200}`}
	existing := []simulationAssignmentRow{{PolicyID: 7, SiteID: 1, SourceCIDRs: []string{"203.0.113.0/24"}}}
	before := floodState(rawApp, policies, existing)
	after := floodState(rawApp, policies, append(existing, simulationAssignmentRow{PolicyID: 7, SiteID: 1, SourceCIDRs: []string{"203.0.113.0/24"}}))
	effects, warnings, e := simulationFloodLimitEffects(before, after, floodCandidate(t, after))
	if e != nil || len(effects) != 0 || len(warnings) != 0 {
		t.Fatalf("existing assignment reported: %+v %v %v", effects, warnings, e)
	}
	beforeUnassigned := floodState(rawApp, policies, nil)
	scoped := floodState(rawApp, policies, existing)
	effects, warnings, e = simulationFloodLimitEffects(beforeUnassigned, scoped, floodCandidate(t, scoped))
	if e != nil || len(effects) != 1 {
		t.Fatalf("scoped effect = %+v %v", effects, e)
	}
	if len(effects[0].SourceCIDRs) != 1 || effects[0].SourceCIDRs[0] != "203.0.113.0/24" || !strings.Contains(effects[0].Message, "for clients 203.0.113.0/24") || len(warnings) != 1 {
		t.Fatalf("scoped effect details = %+v warnings=%v", effects[0], warnings)
	}
}

// Same-scope stacked policies compose into one binding: the report uses the
// composed flood minimum and names the stacking.
func TestSimulationFloodLimitEffectsComposesSameScope(t *testing.T) {
	t.Parallel()
	rawApp := floodAppSettings(t)
	policies := map[int64]string{
		5: `{"name":"Existing default","mode":"block","flood_enabled":true,"requests_per_second":5,"burst":10,"site_requests_per_second":50,"site_burst":100}`,
		7: `{"name":"Candidate","mode":"block","flood_enabled":true,"requests_per_second":10,"burst":30,"site_requests_per_second":100,"site_burst":200}`,
	}
	existing := []simulationAssignmentRow{{PolicyID: 5, SiteID: 1, Priority: 100}}
	before := floodState(rawApp, policies, existing)
	after := floodState(rawApp, policies, append(existing, simulationAssignmentRow{PolicyID: 7, SiteID: 1, Priority: 100}))
	effects, warnings, e := simulationFloodLimitEffects(before, after, floodCandidate(t, after))
	if e != nil || len(effects) != 1 || len(warnings) != 1 {
		t.Fatalf("effects = %+v warnings = %v err = %v", effects, warnings, e)
	}
	effect := effects[0]
	if effect.PolicyID != 7 || effect.Effect != floodLimitEffectChange {
		t.Fatalf("effect = %+v", effect)
	}
	if effect.Effective.Mode != "block" || effect.Effective.RequestsPerSecond != 5 || effect.Effective.Burst != 10 || effect.Effective.SiteRequestsPerSecond != 50 || effect.Effective.SiteBurst != 100 {
		t.Fatalf("composed effective limits = %+v", effect.Effective)
	}
	if !strings.Contains(effect.Message, `"Existing default"`) || !strings.Contains(effect.Message, `"Candidate"`) {
		t.Fatalf("message does not name the stacking: %s", effect.Message)
	}
	if len(effect.EffectivePolicies) != 2 || effect.EffectivePolicies[0].ID != 5 || effect.EffectivePolicies[1].ID != 7 {
		t.Fatalf("effective policies = %+v", effect.EffectivePolicies)
	}
}

// A same-scope sibling that enables flood keeps blocking even when the new
// member disables it.
func TestSimulationFloodLimitEffectsStackKeepsFloodOn(t *testing.T) {
	t.Parallel()
	rawApp := floodAppSettings(t)
	policies := map[int64]string{
		5: `{"name":"Existing flood","mode":"block","flood_enabled":true,"requests_per_second":5,"burst":10,"site_requests_per_second":50,"site_burst":100}`,
		7: `{"name":"Candidate no flood","mode":"block","flood_enabled":false,"requests_per_second":10,"burst":30,"site_requests_per_second":100,"site_burst":200}`,
	}
	existing := []simulationAssignmentRow{{PolicyID: 5, SiteID: 1, Priority: 100}}
	before := floodState(rawApp, policies, existing)
	after := floodState(rawApp, policies, append(existing, simulationAssignmentRow{PolicyID: 7, SiteID: 1, Priority: 100}))
	effects, _, e := simulationFloodLimitEffects(before, after, floodCandidate(t, after))
	if e != nil || len(effects) != 1 {
		t.Fatalf("effects = %+v err = %v", effects, e)
	}
	if effects[0].Effective.Mode != "block" || effects[0].Effective.RequestsPerSecond != 5 || effects[0].Effect != floodLimitEffectChange {
		t.Fatalf("stacked effective = %+v", effects[0])
	}
}

// A higher-priority overlapping scope wins part of the assignment's clients:
// the report states the limits that actually take effect and names it.
func TestSimulationFloodLimitEffectsReportsWinningScope(t *testing.T) {
	t.Parallel()
	rawApp := floodAppSettings(t)
	policies := map[int64]string{
		5: `{"name":"Existing default","mode":"block","flood_enabled":true,"requests_per_second":30,"burst":90,"site_requests_per_second":600,"site_burst":1200}`,
		7: `{"name":"Candidate flood on","mode":"block","flood_enabled":true,"requests_per_second":10,"burst":30,"site_requests_per_second":100,"site_burst":200}`,
		9: `{"name":"Existing scoped no-flood","mode":"block","flood_enabled":false,"requests_per_second":20,"burst":60,"site_requests_per_second":1000,"site_burst":2000}`,
	}
	existing := []simulationAssignmentRow{
		{PolicyID: 5, SiteID: 1, Priority: 100},
		{PolicyID: 9, SiteID: 1, SourceCIDRs: []string{"198.51.100.0/24"}, Priority: 10},
	}
	before := floodState(rawApp, policies, existing)
	after := floodState(rawApp, policies, append(existing, simulationAssignmentRow{PolicyID: 7, SiteID: 1, Priority: 100}))
	effects, _, e := simulationFloodLimitEffects(before, after, floodCandidate(t, after))
	if e != nil || len(effects) != 1 {
		t.Fatalf("effects = %+v err = %v", effects, e)
	}
	effect := effects[0]
	if effect.Effect != floodLimitEffectStopBlocking || effect.Effective.Mode != "off" {
		t.Fatalf("shadowed effective = %+v", effect)
	}
	if len(effect.EffectivePolicies) != 1 || effect.EffectivePolicies[0].ID != 9 {
		t.Fatalf("effective policies = %+v", effect.EffectivePolicies)
	}
	if !strings.Contains(effect.Message, "Existing scoped no-flood") || !strings.Contains(effect.Message, "198.51.100.0/24") {
		t.Fatalf("message does not name the winning scope: %s", effect.Message)
	}
}

// A candidate whose own binding outranks an existing scoped policy serves
// every client; the shadowed scoped policy is not reported.
func TestSimulationFloodLimitEffectsAssignedPolicyWinsPriority(t *testing.T) {
	t.Parallel()
	rawApp := floodAppSettings(t)
	policies := map[int64]string{
		7: `{"name":"Candidate flood on","mode":"block","flood_enabled":true,"requests_per_second":10,"burst":30,"site_requests_per_second":100,"site_burst":200}`,
		9: `{"name":"Existing scoped no-flood","mode":"block","flood_enabled":false,"requests_per_second":20,"burst":60,"site_requests_per_second":1000,"site_burst":2000}`,
	}
	existing := []simulationAssignmentRow{{PolicyID: 9, SiteID: 1, SourceCIDRs: []string{"198.51.100.0/24"}, Priority: 100}}
	before := floodState(rawApp, policies, existing)
	after := floodState(rawApp, policies, append(existing, simulationAssignmentRow{PolicyID: 7, SiteID: 1, Priority: 10}))
	effects, _, e := simulationFloodLimitEffects(before, after, floodCandidate(t, after))
	if e != nil || len(effects) != 1 {
		t.Fatalf("effects = %+v err = %v", effects, e)
	}
	effect := effects[0]
	if effect.Effect != floodLimitEffectChange || effect.Effective.Mode != "block" || effect.Effective.RequestsPerSecond != 10 {
		t.Fatalf("winning effective = %+v", effect)
	}
	if len(effect.EffectivePolicies) != 0 || strings.Contains(effect.Message, "Existing scoped no-flood") {
		t.Fatalf("shadowed policy reported: %+v message=%s", effect.EffectivePolicies, effect.Message)
	}
}

// Two applications whose assignments share one rule snapshot compile the rule
// once, and each application's reported effective flood limits still come from
// its own compiled binding.
func TestSimulationFloodLimitEffectsWithSharedRules(t *testing.T) {
	t.Parallel()
	rawApp := floodAppSettings(t)
	rule := probeRule("path", "", "equals", "/shared")
	sharedPolicy := func(name string, rate, burst, siteRate, siteBurst int) json.RawMessage {
		raw, e := json.Marshal(policySpec{
			Name: name, Mode: "block", FloodEnabled: true,
			RequestsPerSecond: rate, Burst: burst,
			SiteRequestsPerSecond: siteRate, SiteBurst: siteBurst,
			Groups: []policyGroup{{Name: "Shared", Rules: []policyRule{{RuleID: 1, Spec: rule}}}},
		})
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	first := sharedPolicy("Shared first", 10, 30, 100, 200)
	second := sharedPolicy("Shared second", 5, 20, 80, 160)
	state := simulationConfigState{
		Protection: map[int64]json.RawMessage{1: rawApp, 2: rawApp},
		Policies:   map[int64]json.RawMessage{7: first, 8: second},
		Sites:      map[int64]simulationSiteRow{1: {ID: 1, Name: "First editor"}, 2: {ID: 2, Name: "Second editor"}},
		Assignments: []simulationAssignmentRow{
			{PolicyID: 7, SiteID: 1},
			{PolicyID: 8, SiteID: 2},
		},
	}
	before := simulationConfigState{Protection: state.Protection, Policies: state.Policies, Sites: state.Sites}
	candidate := floodCandidate(t, state)
	if candidate.rulePool == nil {
		t.Fatal("candidate has no rule compile pool")
	}
	if got := candidate.rulePool.compiledRuleCount(); got != 1 {
		t.Fatalf("pool compiled %d rule bodies, want 1 shared body", got)
	}
	effects, warnings, e := simulationFloodLimitEffects(before, state, candidate)
	if e != nil || len(effects) != 2 || len(warnings) != 2 {
		t.Fatalf("effects = %+v warnings = %v err = %v", effects, warnings, e)
	}
	if effects[0].SiteID != 1 || effects[0].Effective.RequestsPerSecond != 10 || effects[0].Effective.Burst != 30 || effects[0].Effective.SiteRequestsPerSecond != 100 || effects[0].Effective.SiteBurst != 200 {
		t.Fatalf("first effect = %+v", effects[0])
	}
	if effects[1].SiteID != 2 || effects[1].Effective.RequestsPerSecond != 5 || effects[1].Effective.Burst != 20 || effects[1].Effective.SiteRequestsPerSecond != 80 || effects[1].Effective.SiteBurst != 160 {
		t.Fatalf("second effect = %+v", effects[1])
	}
}

func TestAssignedPolicyOverridesApplicationFloodLimits(t *testing.T) {
	t.Parallel()
	base := defaultProtection()
	base.Mode = "block"
	base.RequestsPerSecond, base.Burst, base.SiteRequestsPerSecond, base.SiteBurst = 30, 90, 600, 1200
	compiled, e := compileProtection(base)
	if e != nil {
		t.Fatal(e)
	}
	disabled, e := policyProtection(compiled, policySpec{Name: "No flood", Mode: "block", FloodEnabled: false, RequestsPerSecond: 10, Burst: 30, SiteRequestsPerSecond: 100, SiteBurst: 200}, 7)
	if e != nil {
		t.Fatal(e)
	}
	if disabled.Mode != "off" || disabled.RequestsPerSecond != 10 || disabled.Burst != 30 || disabled.SiteRequestsPerSecond != 100 || disabled.SiteBurst != 200 || disabled.TrustedProxies == nil {
		t.Fatalf("disabled policy protection = %+v", disabled.ProtectionSettings)
	}
	enabled, e := policyProtection(compiled, policySpec{Name: "Block flood", Mode: "block", FloodEnabled: true, RequestsPerSecond: 10, Burst: 30, SiteRequestsPerSecond: 100, SiteBurst: 200}, 7)
	if e != nil {
		t.Fatal(e)
	}
	if enabled.Mode != "block" || enabled.RequestsPerSecond != 10 || enabled.SiteBurst != 200 {
		t.Fatalf("enabled policy protection = %+v", enabled.ProtectionSettings)
	}
}
