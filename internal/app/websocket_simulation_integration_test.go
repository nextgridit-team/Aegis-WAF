package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSimulateRuleImpactWebsocketMessage(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	client := srv.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	api := testAPI{t, client, srv.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "websocket simulate password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if err := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "websocket simulate password 123"}, 200), &login); err != nil {
		t.Fatal(err)
	}
	api.csrf = login["csrf"]
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "WebSocket sim", "hostnames": []string{"wssim.test"}, "upstream": upstream.URL, "enabled": true,
	}, 200))
	ruleSpec := probeRule("websocket_message", "", "contains", "wstoken")
	ruleSpec.Scope.SiteID = site
	ruleSpec.Name = "WebSocket token rule"
	ruleSpec.TTLSeconds = 3600
	rule := mustID(t, api.call("POST", "/api/rules", ruleSpec, 200))
	allow := true
	policy := policyInput{
		Spec: policySpecInput{
			Name: "WebSocket sim policy", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000,
			Websocket: &websocketSettings{Mode: "observe", Allow: &allow, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10},
			ManagedSignatures: managedSignatureOptions{
				Mode: "off", Exclusions: []int{},
			},
			Groups: []policyGroupInput{{Name: "WS", RuleIDs: []int64{rule}}},
		},
		Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}},
	}
	policyID := mustID(t, api.call("POST", "/api/policies", policy, 200))
	if err := a.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	object := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "WS sim agent", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, api, map[string]any{
		"name": "WS sim key", "allowed_addresses": addressSelection{ObjectIDs: []int64{object}},
		"scopes": []string{"read", "evidence", "enforce"}, "application_scope": []int64{site},
	})
	bc := boundaryKeySession(t, srv, secret)
	wsBlock := *policy.Spec.Websocket
	wsBlock.Mode = "block"
	candidate := policy
	candidate.Revision = 1
	candidate.Spec.Mode = "block"
	candidate.Spec.Websocket = &wsBlock
	payload := map[string]any{"host": "wssim.test", "path": "/socket", "websocket_message": "hello wstoken <x>", "expected": "block"}
	text := bc.mustCall("simulate_rule_impact", map[string]any{
		"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", policyID), "input": candidate,
		"test_payloads": []any{payload},
	})
	var summary simulationSummary
	if err := json.Unmarshal([]byte(text), &summary); err != nil {
		t.Fatal(err)
	}
	if !summary.Eligible || len(summary.Harness) != 1 || summary.Harness[0].Outcome != "block" || len(summary.Harness[0].RuleIDs) != 1 || summary.Harness[0].RuleIDs[0] != rule {
		t.Fatalf("websocket simulation = %s", text)
	}
	explanation := summary.Harness[0].Explanation
	if explanation == nil || explanation.Decision != "block" || !hasExplanationRule(*explanation, rule, "WebSocket token rule") || !hasExplanationLayer(*explanation, "websocket_message", "block") {
		t.Fatalf("websocket simulation explanation = %s", text)
	}
	if !strings.Contains(text, `"websocket_message"`) {
		t.Fatalf("explanation omitted websocket_message layer: %s", text)
	}
	// The same message payload is allowed when the candidate keeps Observe,
	// proving the candidate WebSocket mode decides the test.
	observe := policy
	observe.Revision = 1
	observe.Spec.Description = "observe candidate"
	observeText := bc.mustCall("simulate_rule_impact", map[string]any{
		"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", policyID), "input": observe,
		"test_payloads": []any{map[string]any{"host": "wssim.test", "path": "/socket", "websocket_message": "hello wstoken <x>", "expected": "allow"}},
	})
	var observeSummary simulationSummary
	if err := json.Unmarshal([]byte(observeText), &observeSummary); err != nil {
		t.Fatal(err)
	}
	if !observeSummary.Eligible || len(observeSummary.Harness) != 1 || observeSummary.Harness[0].Outcome != "allow" || !hasExplanationLayer(*observeSummary.Harness[0].Explanation, "websocket_message", "observe") {
		t.Fatalf("observe websocket simulation = %s", observeText)
	}
	bc.mustRefuse("simulate_rule_impact", map[string]any{
		"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", policyID),
		"input":         policy,
		"test_payloads": []any{map[string]any{"host": "wssim.test", "path": "/socket", "websocket_message": "hello wstoken <x>", "body": "not allowed"}},
	}, "body")
}
