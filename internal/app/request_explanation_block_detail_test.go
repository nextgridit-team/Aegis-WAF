package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// assertBlockingLayerDetail proves one blocking explanation names the
// deciding policy and a matched request field (#873, item 2).
func assertBlockingLayerDetail(t *testing.T, explained requestExplanation, layer string) {
	t.Helper()
	if explained.Decision != "block" || explained.Layer != layer {
		t.Fatalf("decision/layer = %q/%q, want block/%s: %+v", explained.Decision, explained.Layer, layer, explained)
	}
	if explained.Policy == nil || explained.Policy.ID == 0 {
		t.Fatalf("%s block has no deciding policy: %+v", layer, explained)
	}
	if len(explained.Matched) == 0 {
		t.Fatalf("%s block has no matched request field: %+v", layer, explained)
	}
	for _, match := range explained.Matched {
		if match.Field == "" {
			t.Fatalf("%s matched field is empty: %+v", layer, explained.Matched)
		}
	}
}

// assertMatchedRuleDetail additionally proves a rule-driven block names a
// matched rule with its own matched field.
func assertMatchedRuleDetail(t *testing.T, explained requestExplanation, layer string) {
	t.Helper()
	assertBlockingLayerDetail(t, explained, layer)
	for _, rule := range explained.Rules {
		if rule.Result != "matched" || rule.ID == 0 {
			continue
		}
		for _, match := range rule.Matched {
			if match.Field != "" {
				return
			}
		}
	}
	t.Fatalf("%s block names no matched rule with a matched field: %+v", layer, explained.Rules)
}

// TestExplainBlockingLayersCarryPolicyRuleAndMatch covers every layer that can
// decide a blocking explanation and checks the deciding policy, rule id and
// matched field are filled in. Client risk and connection limits stay unknown
// offline, so they cannot decide a blocking explanation.
func TestExplainBlockingLayersCarryPolicyRuleAndMatch(t *testing.T) {
	t.Run("custom_rule", func(t *testing.T) {
		f := newExplainFixture(t)
		explained := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/blocked", ClientIP: "198.51.100.5"}})
		assertMatchedRuleDetail(t, explained, "custom_rule")
	})
	t.Run("managed_signatures", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
		defer up.Close()
		app := managedPublicFixture(t, up.URL)
		explained := explainRequestFor(t, app, explainRequestInput{Request: &explainRequestSpec{Host: "managed.test", Method: "GET", Path: "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", ClientIP: "192.0.2.1"}})
		assertMatchedRuleDetail(t, explained, "managed_signatures")
	})
	t.Run("emergency_rule", func(t *testing.T) {
		f := newExplainFixture(t)
		spec := probeRule("path", "", "equals", "/emergency")
		spec.Name = "Emergency path"
		rule := mustCompileRule(t, spec)
		rule.ID = 77
		rule.PolicyID = 1
		f.snapshot.emergencyRules = map[int64][]compiledEmergencyRule{1: {{ID: 1, SiteID: 1, RuleID: 77, Rule: rule, Permanent: true}}}
		explained := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/emergency", ClientIP: "198.51.100.5"}})
		assertMatchedRuleDetail(t, explained, "emergency_rule")
	})
	t.Run("network_access", func(t *testing.T) {
		f := newExplainFixture(t)
		network, e := compileNetworkAccess(networkAccessSettings{BlockCIDRs: []string{"203.0.113.0/24"}}, "block")
		if e != nil {
			t.Fatal(e)
		}
		f.policy.network = network
		explained := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/allowed", ClientIP: "203.0.113.7"}})
		assertBlockingLayerDetail(t, explained, "network_access")
	})
	t.Run("temporary_block", func(t *testing.T) {
		f := newExplainFixture(t)
		f.snapshot.temporaryBlocks = map[int64][]compiledTemporaryBlock{1: {{ID: 1, SiteID: 1, ExpiresAt: time.Now().Add(time.Hour), PathPrefix: "/temp-only"}}}
		explained := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/temp-only", ClientIP: "198.51.100.5"}})
		assertBlockingLayerDetail(t, explained, "temporary_block")
	})
	t.Run("application_access", func(t *testing.T) {
		f := newExplainFixture(t)
		f.snapshot.applicationAccess = map[int64]applicationAccessSnapshot{1: {applicationAccess: applicationAccess{SiteID: 1, Settings: applicationAccessSettings{Enabled: true}}, ProviderEnabled: false}}
		explained := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Path: "/allowed", ClientIP: "198.51.100.5"}})
		assertBlockingLayerDetail(t, explained, "application_access")
	})
	t.Run("method", func(t *testing.T) {
		f := newExplainFixture(t)
		binding := f.snapshot.policyBindings[1][0]
		binding.ManagedOptions.AllowedMethods = []string{"GET"}
		f.snapshot.policyBindings[1] = []compiledPolicyBinding{binding}
		explained := explainRequestFor(t, f.app, explainRequestInput{Request: &explainRequestSpec{Host: "explain.test", Method: "POST", Path: "/allowed", ClientIP: "198.51.100.5"}})
		assertBlockingLayerDetail(t, explained, "method")
	})
	t.Run("rate_limit", func(t *testing.T) {
		f := newExplainFixture(t)
		settings := defaultProtection()
		settings.Mode = "block"
		settings.RequestsPerSecond = 1
		settings.Burst = 1
		explainBotChallengePolicy(t, f, settings)
		payload := simulationPayload{Host: "explain.test", Method: "GET", Path: "/allowed", ClientIP: "198.51.100.5"}
		app := &App{}
		if _, e := simulatePayloadExplanation(context.Background(), app, f.snapshot, payload); e != nil {
			t.Fatal(e)
		}
		explained, e := simulatePayloadExplanation(context.Background(), app, f.snapshot, payload)
		if e != nil {
			t.Fatal(e)
		}
		assertBlockingLayerDetail(t, explained, "rate_limit")
	})
	t.Run("bot", func(t *testing.T) {
		f := newExplainFixture(t)
		f.snapshot.routes["explain.test"].site.TrafficProfile = "api"
		settings := defaultProtection()
		settings.Mode = "block"
		settings.RequestsPerSecond = 1000
		settings.Burst = 2000
		settings.SiteRequestsPerSecond = 10000
		settings.SiteBurst = 20000
		settings.BotMode = "block"
		settings.BotChallenge = botChallengeSettings{Enabled: true, Threshold: 50}
		explainBotChallengePolicy(t, f, settings)
		payload := simulationPayload{Host: "explain.test", Method: "GET", Path: "/allowed", ClientIP: "198.51.100.5", Headers: map[string]string{"User-Agent": "sqlmap/1.8"}}
		explained, e := simulatePayloadExplanation(context.Background(), &App{}, f.snapshot, payload)
		if e != nil {
			t.Fatal(e)
		}
		assertBlockingLayerDetail(t, explained, "bot")
	})
}

// TestExplainRateLimitMatchedFieldNamesTheKeyedPart proves each rate-limit
// denial names the request part its budget was keyed on, and an outage
// denial names none.
func TestExplainRateLimitMatchedFieldNamesTheKeyedPart(t *testing.T) {
	cases := []struct{ reason, field string }{
		{"client_rate", "client_ip"},
		{"endpoint_rate", "path"},
		{"application_rate", "host"},
		{"fingerprint_rate", "client_fingerprint"},
		{"rate_state_unavailable", ""},
	}
	for _, tc := range cases {
		b := newDecisionBuilder(requestEvaluation{})
		b.policy = &protectionPolicy{}
		b.policy.Mode = "block"
		b.recordRateBlock(tc.reason, http.StatusTooManyRequests)
		got := ""
		if len(b.exp.Matched) > 0 {
			got = b.exp.Matched[0].Field
		}
		if got != tc.field || len(b.exp.Matched) > 1 {
			t.Fatalf("reason %s matched = %+v, want field %q", tc.reason, b.exp.Matched, tc.field)
		}
	}
}
