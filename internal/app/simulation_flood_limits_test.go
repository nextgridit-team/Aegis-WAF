package app

import (
	"encoding/json"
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

func TestSimulationFloodLimitEffects(t *testing.T) {
	t.Parallel()
	appSettings := defaultProtection()
	appSettings.Mode = "block"
	appSettings.RequestsPerSecond, appSettings.Burst, appSettings.SiteRequestsPerSecond, appSettings.SiteBurst = 30, 90, 600, 1200
	rawApp, e := json.Marshal(appSettings)
	if e != nil {
		t.Fatal(e)
	}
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
			effects, warnings, e := simulationFloodLimitEffects(before, after)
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
	appSettings := defaultProtection()
	appSettings.Mode = "block"
	appSettings.RequestsPerSecond, appSettings.Burst, appSettings.SiteRequestsPerSecond, appSettings.SiteBurst = 30, 90, 600, 1200
	rawApp, e := json.Marshal(appSettings)
	if e != nil {
		t.Fatal(e)
	}
	policies := map[int64]string{7: `{"name":"Scoped","mode":"block","flood_enabled":false,"requests_per_second":10,"burst":30,"site_requests_per_second":100,"site_burst":200}`}
	existing := []simulationAssignmentRow{{PolicyID: 7, SiteID: 1, SourceCIDRs: []string{"203.0.113.0/24"}}}
	before := floodState(rawApp, policies, existing)
	after := floodState(rawApp, policies, append(existing, simulationAssignmentRow{PolicyID: 7, SiteID: 1, SourceCIDRs: []string{"203.0.113.0/24"}}))
	effects, warnings, e := simulationFloodLimitEffects(before, after)
	if e != nil || len(effects) != 0 || len(warnings) != 0 {
		t.Fatalf("existing assignment reported: %+v %v %v", effects, warnings, e)
	}
	beforeUnassigned := floodState(rawApp, policies, nil)
	scoped := floodState(rawApp, policies, existing)
	effects, warnings, e = simulationFloodLimitEffects(beforeUnassigned, scoped)
	if e != nil || len(effects) != 1 {
		t.Fatalf("scoped effect = %+v %v", effects, e)
	}
	if len(effects[0].SourceCIDRs) != 1 || effects[0].SourceCIDRs[0] != "203.0.113.0/24" || !strings.Contains(effects[0].Message, "for clients 203.0.113.0/24") || len(warnings) != 1 {
		t.Fatalf("scoped effect details = %+v warnings=%v", effects[0], warnings)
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
