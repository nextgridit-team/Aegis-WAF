package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A simulated policy save that assigns the policy to an application with its
// own saved flood limits reports whether those limits stay, change or stop
// blocking (#873, item 15).
func TestSimulationReportsPolicyEffectOnApplicationFloodLimits(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Flood editor")
	saved := defaultProtection()
	saved.Mode = "block"
	saved.RequestsPerSecond, saved.Burst = 30, 90
	saved.SiteRequestsPerSecond, saved.SiteBurst = 600, 1200
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), saved, 200)
	obj := mustID(t, f.api.call("POST", "/api/address-objects", map[string]string{"name": "Agent", "value": "127.0.0.1"}, 200))
	var key struct {
		ID int64 `json:"id"`
	}
	keyData := f.api.call("POST", "/api/agent-keys", map[string]any{"name": "Flood simulator", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read", "enforce", "configuration"}}, 201)
	if e := json.Unmarshal(keyData, &key); e != nil || key.ID == 0 {
		t.Fatalf("agent key missing: %v %s", e, keyData)
	}
	mux := http.NewServeMux()
	policyAPI(f.a, mux)
	principal := agentPrincipal{ID: key.ID, Scopes: []string{"read", "enforce", "configuration"}}
	cases := []struct {
		name        string
		flood       bool
		mode        string
		logicalRate int
		burst       int
		siteRate    int
		siteBurst   int
		want        string
		wantWarning string
	}{
		{"same limits", true, "block", 30, 90, 600, 1200, floodLimitEffectStay, "keeps its own flood limits"},
		{"lower limits", true, "block", 10, 30, 100, 200, floodLimitEffectChange, "flood limits change"},
		{"flood disabled", false, "block", 30, 90, 600, 1200, floodLimitEffectStopBlocking, "stop blocking"},
		{"observe mode", true, "observe", 30, 90, 600, 1200, floodLimitEffectStopBlocking, "stop blocking"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := policyInput{
				Spec: policySpecInput{
					Name: "Flood " + tc.name, Mode: tc.mode, FloodEnabled: tc.flood,
					RequestsPerSecond: tc.logicalRate, Burst: tc.burst,
					SiteRequestsPerSecond: tc.siteRate, SiteBurst: tc.siteBurst,
					Groups: []policyGroupInput{},
					ManagedSignatures: managedSignatureOptions{
						SetID: f.setID, Mode: "off", Paranoia: 1, Threshold: 5,
						BodyLimit: 1 << 20, Exclusions: []int{},
					},
				},
				Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}, Priority: 100}},
			}
			raw, e := json.Marshal(input)
			if e != nil {
				t.Fatal(e)
			}
			summary, e := f.a.simulateRuleImpact(context.Background(), principal, mux, simulationInput{
				Method: "POST", Path: "/api/policies", Input: raw,
				TestPayloads: []simulationPayload{{Host: "flood-editor.test", Method: "GET", Path: "/", ClientIP: "198.51.100.10", Headers: map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, Expected: "allow"}},
			})
			if e != nil {
				t.Fatal(e)
			}
			if !summary.Eligible || summary.ID == "" {
				t.Fatalf("simulation did not issue a receipt: %+v", summary)
			}
			if len(summary.FloodLimitEffects) != 1 {
				t.Fatalf("flood_limit_effects = %+v, want one entry", summary.FloodLimitEffects)
			}
			effect := summary.FloodLimitEffects[0]
			if effect.SiteID != site || effect.Name != "Flood editor" || effect.Effect != tc.want || effect.PolicyName != "Flood "+tc.name {
				t.Fatalf("effect = %+v, want %s", effect, tc.want)
			}
			if effect.Application.Mode != "block" || effect.Application.RequestsPerSecond != 30 {
				t.Fatalf("application limits = %+v", effect.Application)
			}
			wantMode := "off"
			if tc.flood {
				wantMode = tc.mode
			}
			if effect.Effective.Mode != wantMode || effect.Effective.RequestsPerSecond != tc.logicalRate {
				t.Fatalf("effective limits = %+v, want mode %s rate %d", effect.Effective, wantMode, tc.logicalRate)
			}
			if len(summary.Warnings) == 0 || !strings.Contains(strings.Join(summary.Warnings, " "), tc.wantWarning) {
				t.Fatalf("warnings = %v, want %q", summary.Warnings, tc.wantWarning)
			}
		})
	}
	// An application without saved flood limits gets no effect entry.
	plainSite := f.site(t, "No local flood")
	plain := policyInput{
		Spec: policySpecInput{
			Name: "Plain assignment", Mode: "block", FloodEnabled: false,
			RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Groups: []policyGroupInput{},
			ManagedSignatures: managedSignatureOptions{
				SetID: f.setID, Mode: "off", Paranoia: 1, Threshold: 5,
				BodyLimit: 1 << 20, Exclusions: []int{},
			},
		},
		Applications: []policyAssignment{{SiteID: plainSite, SourceCIDRs: []string{}, Priority: 100}},
	}
	raw, e := json.Marshal(plain)
	if e != nil {
		t.Fatal(e)
	}
	summary, e := f.a.simulateRuleImpact(context.Background(), principal, mux, simulationInput{
		Method: "POST", Path: "/api/policies", Input: raw,
		TestPayloads: []simulationPayload{{Host: "no-local-flood.test", Method: "GET", Path: "/", ClientIP: "198.51.100.10", Headers: map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, Expected: "allow"}},
	})
	if e != nil {
		t.Fatal(e)
	}
	if len(summary.FloodLimitEffects) != 0 {
		t.Fatalf("application without saved flood limits reported: %+v", summary.FloodLimitEffects)
	}
}

// floodIntegrationPolicyConfig describes one policy the stacked flood tests
// store before simulating another assignment.
type floodIntegrationPolicyConfig struct {
	name      string
	mode      string
	flood     bool
	rate      int
	burst     int
	siteRate  int
	siteBurst int
	site      int64
	cidrs     []string
	priority  int
}

func floodIntegrationPolicy(cfg floodIntegrationPolicyConfig, setID string) policyInput {
	return policyInput{
		Spec: policySpecInput{
			Name: cfg.name, Mode: cfg.mode, FloodEnabled: cfg.flood,
			RequestsPerSecond: cfg.rate, Burst: cfg.burst,
			SiteRequestsPerSecond: cfg.siteRate, SiteBurst: cfg.siteBurst,
			Groups: []policyGroupInput{},
			ManagedSignatures: managedSignatureOptions{
				SetID: setID, Mode: "off", Paranoia: 1, Threshold: 5,
				BodyLimit: 1 << 20, Exclusions: []int{},
			},
		},
		Applications: []policyAssignment{{SiteID: cfg.site, SourceCIDRs: cfg.cidrs, Priority: cfg.priority}},
	}
}

// The report follows the compiled candidate bindings: a higher-priority
// scoped policy that wins part of the application's clients is what the entry
// states and names, not limits that never take effect.
func TestSimulationReportsStackedFloodLimitSelection(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Stacked flood")
	saved := defaultProtection()
	saved.Mode = "block"
	saved.RequestsPerSecond, saved.Burst = 30, 90
	saved.SiteRequestsPerSecond, saved.SiteBurst = 600, 1200
	f.api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), saved, 200)
	obj := mustID(t, f.api.call("POST", "/api/address-objects", map[string]string{"name": "Stacked agent", "value": "127.0.0.1"}, 200))
	var key struct {
		ID int64 `json:"id"`
	}
	keyData := f.api.call("POST", "/api/agent-keys", map[string]any{"name": "Stacked simulator", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read", "enforce", "configuration"}}, 201)
	if e := json.Unmarshal(keyData, &key); e != nil || key.ID == 0 {
		t.Fatalf("agent key missing: %v %s", e, keyData)
	}
	mux := http.NewServeMux()
	policyAPI(f.a, mux)
	principal := agentPrincipal{ID: key.ID, Scopes: []string{"read", "enforce", "configuration"}}
	f.api.call("POST", "/api/policies", floodIntegrationPolicy(floodIntegrationPolicyConfig{name: "Existing default", mode: "block", flood: true, rate: 30, burst: 90, siteRate: 600, siteBurst: 1200, site: site, priority: 100}, f.setID), 200)
	scopedID := mustID(t, f.api.call("POST", "/api/policies", floodIntegrationPolicy(floodIntegrationPolicyConfig{name: "Existing scoped no-flood", mode: "block", rate: 20, burst: 60, siteRate: 1000, siteBurst: 2000, site: site, cidrs: []string{"198.51.100.0/24"}, priority: 10}, f.setID), 200))
	candidate := floodIntegrationPolicy(floodIntegrationPolicyConfig{name: "Candidate flood on", mode: "block", flood: true, rate: 10, burst: 30, siteRate: 100, siteBurst: 200, site: site, priority: 100}, f.setID)
	raw, e := json.Marshal(candidate)
	if e != nil {
		t.Fatal(e)
	}
	summary, e := f.a.simulateRuleImpact(context.Background(), principal, mux, simulationInput{
		Method: "POST", Path: "/api/policies", Input: raw,
		TestPayloads: []simulationPayload{{Host: "stacked-flood.test", Method: "GET", Path: "/", ClientIP: "198.51.100.10", Headers: map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, Expected: "allow"}},
	})
	if e != nil {
		t.Fatal(e)
	}
	if len(summary.FloodLimitEffects) != 1 {
		t.Fatalf("flood_limit_effects = %+v, want one entry", summary.FloodLimitEffects)
	}
	effect := summary.FloodLimitEffects[0]
	if effect.Effect != floodLimitEffectStopBlocking || effect.Effective.Mode != "off" {
		t.Fatalf("effect = %+v, want stop_blocking with off", effect)
	}
	if len(effect.EffectivePolicies) != 1 || effect.EffectivePolicies[0].ID != scopedID {
		t.Fatalf("effective policies = %+v, want scoped policy %d", effect.EffectivePolicies, scopedID)
	}
	if !strings.Contains(effect.Message, "Existing scoped no-flood") || !strings.Contains(effect.Message, "198.51.100.0/24") {
		t.Fatalf("message = %q", effect.Message)
	}
}
