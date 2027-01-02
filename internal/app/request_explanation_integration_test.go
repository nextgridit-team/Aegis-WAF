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

func TestExplainRequestRecordedAndMCP(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	srv := httptest.NewTLSServer(a.Management())
	defer srv.Close()
	client := srv.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client.Jar = jar
	api := testAPI{t, client, srv.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "explain recorded password 123", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "explain recorded password 123"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer upstream.Close()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Recorded app", "hostnames": []string{"recorded.test"}, "upstream": upstream.URL, "enabled": true}, 200))
	spec := probeRule("path", "", "equals", "/recorded-block")
	spec.Scope.SiteID = site
	spec.Name = "Recorded block rule"
	rule := mustID(t, api.call("POST", "/api/rules", spec, 200))
	basePolicy := policyInput{Spec: policySpecInput{Name: "Recorded policy", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{{Name: "Recorded", RuleIDs: []int64{rule}}}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	policyResponse := api.call("POST", "/api/policies", basePolicy, 200)
	var createdPolicy struct {
		ID int64 `json:"id"`
	}
	if e := json.Unmarshal(policyResponse, &createdPolicy); e != nil {
		t.Fatal(e)
	}
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	var logID int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,event_id) VALUES(now(),$1,'GET',200,1,'198.51.100.3','recorded.test','rec-evidence-1') RETURNING id`, site).Scan(&logID); e != nil {
		t.Fatal(e)
	}
	evidence := `{"schema_version":1,"facts":{"path:":{"state":"present","values":["/recorded-block"]},"header:user-agent":{"state":"present","values":["curl/8"]},"header:accept":{"state":"missing"},"header:accept-language":{"state":"missing"}}}`
	if _, e := a.db.Exec(ctx, "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES('rec-evidence-1',now(),$1,now()+interval '1 hour',$2)", site, evidence); e != nil {
		t.Fatal(e)
	}
	var missingID int64
	if e := a.db.QueryRow(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host) VALUES(now(),$1,'GET',200,1,'198.51.100.4','recorded.test') RETURNING id", site).Scan(&missingID); e != nil {
		t.Fatal(e)
	}
	data := api.call("POST", "/api/request-explanations", map[string]any{"id": logID}, 200)
	var explained requestExplanation
	if e := json.Unmarshal(data, &explained); e != nil {
		t.Fatal(e)
	}
	if explained.RecordedRequestID != logID || explained.Decision != "block" || explained.Layer != "custom_rule" || !hasExplanationRule(explained, rule, "Recorded block rule") {
		t.Fatalf("recorded explanation: %s", data)
	}
	if len(explained.Matched) == 0 || explained.Matched[0].Field != "path" {
		t.Fatalf("recorded matched part missing: %s", data)
	}
	// A recorded row blocked by managed signatures suggests the narrowest
	// scoped exclusion from its stored rule ids and targets.
	var managedLog int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,blocked,managed_signatures,event_id) VALUES(now(),$1,'GET',403,1,'198.51.100.6','recorded.test',true,'{"mode":"block","rule_ids":[942100,949110],"targets":{"942100":["ARGS:q"]}}','rec-managed-1') RETURNING id`, site).Scan(&managedLog); e != nil {
		t.Fatal(e)
	}
	managedEvidence := `{"schema_version":1,"facts":{"path:":{"state":"present","values":["/search"]}}}`
	if _, e := a.db.Exec(ctx, "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES('rec-managed-1',now(),$1,now()+interval '1 hour',$2)", site, managedEvidence); e != nil {
		t.Fatal(e)
	}
	managedData := api.call("POST", "/api/request-explanations", map[string]any{"id": managedLog}, 200)
	var managedExplanation requestExplanation
	if e := json.Unmarshal(managedData, &managedExplanation); e != nil {
		t.Fatal(e)
	}
	suggestion := managedExplanation.SuggestedException
	if suggestion == nil || len(suggestion.RuleIDs) != 1 || suggestion.RuleIDs[0] != 942100 || suggestion.PathPrefix != "/search" || len(suggestion.Parameters) != 1 || suggestion.Parameters[0] != "q" {
		t.Fatalf("recorded managed suggestion = %+v in %s", suggestion, managedData)
	}
	// A blocked row with no captured evidence carries the path its recorded
	// path class still names literally, narrowed at its first bucketed segment.
	var noEvidenceLog int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,blocked,path_class,managed_signatures) VALUES(now(),$1,'GET',403,1,'198.51.100.8','recorded.test',true,'/api/items/{id}','{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}') RETURNING id`, site).Scan(&noEvidenceLog); e != nil {
		t.Fatal(e)
	}
	noEvidenceData := api.call("POST", "/api/request-explanations", map[string]any{"id": noEvidenceLog}, 200)
	var noEvidenceExplanation requestExplanation
	if e := json.Unmarshal(noEvidenceData, &noEvidenceExplanation); e != nil {
		t.Fatal(e)
	}
	if got := noEvidenceExplanation.SuggestedException; got == nil || got.PathPrefix != "/api/items/" || len(got.Parameters) != 1 || got.Parameters[0] != "q" {
		t.Fatalf("recorded suggestion without evidence = %+v in %s", got, noEvidenceData)
	}
	// Without captured evidence and without a literal leading path segment the
	// suggestion is withheld rather than offered with parameters only.
	var unknownPathLog int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,blocked,path_class,managed_signatures) VALUES(now(),$1,'GET',403,1,'198.51.100.9','recorded.test',true,'/{id}','{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}') RETURNING id`, site).Scan(&unknownPathLog); e != nil {
		t.Fatal(e)
	}
	unknownPathData := api.call("POST", "/api/request-explanations", map[string]any{"id": unknownPathLog}, 200)
	var unknownPathExplanation requestExplanation
	if e := json.Unmarshal(unknownPathData, &unknownPathExplanation); e != nil {
		t.Fatal(e)
	}
	if unknownPathExplanation.SuggestedException != nil {
		t.Fatalf("pathless recorded suggestion was not withheld: %s", unknownPathData)
	}
	// A recorded path class holding a dot-dot segment resolves to the root
	// path, which would scope the suggestion to every path: it is withheld.
	var dotDotPathLog int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,blocked,path_class,managed_signatures) VALUES(now(),$1,'GET',403,1,'198.51.100.10','recorded.test',true,'/x/../{id}','{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}') RETURNING id`, site).Scan(&dotDotPathLog); e != nil {
		t.Fatal(e)
	}
	dotDotPathData := api.call("POST", "/api/request-explanations", map[string]any{"id": dotDotPathLog}, 200)
	var dotDotPathExplanation requestExplanation
	if e := json.Unmarshal(dotDotPathData, &dotDotPathExplanation); e != nil {
		t.Fatal(e)
	}
	if dotDotPathExplanation.SuggestedException != nil {
		t.Fatalf("dot-dot recorded suggestion was not withheld: %s", dotDotPathData)
	}
	// A retained path the capture marked rewritten (a NUL stripped or an
	// invalid byte replaced before storage) names a path the request never
	// spelled, so the suggestion is built from the stored path class instead.
	var rewrittenPathLog int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,blocked,path_class,managed_signatures,event_id) VALUES(now(),$1,'GET',403,1,'198.51.100.11','recorded.test',true,'/api/items/{id}','{"mode":"block","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}','rec-rewritten-1') RETURNING id`, site).Scan(&rewrittenPathLog); e != nil {
		t.Fatal(e)
	}
	rewrittenEvidence := `{"schema_version":1,"facts":{"path:":{"state":"rewritten","values":["/api/admin"]}}}`
	if _, e := a.db.Exec(ctx, "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES('rec-rewritten-1',now(),$1,now()+interval '1 hour',$2)", site, rewrittenEvidence); e != nil {
		t.Fatal(e)
	}
	rewrittenPathData := api.call("POST", "/api/request-explanations", map[string]any{"id": rewrittenPathLog}, 200)
	var rewrittenPathExplanation requestExplanation
	if e := json.Unmarshal(rewrittenPathData, &rewrittenPathExplanation); e != nil {
		t.Fatal(e)
	}
	if got := rewrittenPathExplanation.SuggestedException; got == nil || got.PathPrefix != "/api/items/" {
		t.Fatalf("rewritten retained path suggestion = %+v in %s, want path prefix /api/items/", got, rewrittenPathData)
	}
	// A row blocked by another layer while managed signatures ran in observe
	// mode stores its matches but must carry no exception suggestion.
	var observeLog int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,blocked,managed_signatures,event_id) VALUES(now(),$1,'GET',403,1,'198.51.100.7','recorded.test',true,'{"mode":"observe","rule_ids":[942100],"targets":{"942100":["ARGS:q"]}}','rec-managed-observe-1') RETURNING id`, site).Scan(&observeLog); e != nil {
		t.Fatal(e)
	}
	observeData := api.call("POST", "/api/request-explanations", map[string]any{"id": observeLog}, 200)
	var observeExplanation requestExplanation
	if e := json.Unmarshal(observeData, &observeExplanation); e != nil {
		t.Fatal(e)
	}
	if observeExplanation.SuggestedException != nil {
		t.Fatalf("observe-mode managed matches suggested an exception: %s", observeData)
	}
	// An allowed row whose managed layer only observed matches while the
	// application was watching carries the same narrow suggestion a blocked
	// row gets (#1443).
	var watchedLog int64
	if e := a.db.QueryRow(ctx, `INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host,blocked,managed_signatures,event_id) VALUES(now(),$1,'GET',200,1,'198.51.100.8','recorded.test',false,'{"mode":"observe","rule_ids":[942100,949110],"targets":{"942100":["ARGS:q"]}}','rec-managed-watched-1') RETURNING id`, site).Scan(&watchedLog); e != nil {
		t.Fatal(e)
	}
	watchedEvidence := `{"schema_version":1,"facts":{"path:":{"state":"present","values":["/search"]}}}`
	if _, e := a.db.Exec(ctx, "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES('rec-managed-watched-1',now(),$1,now()+interval '1 hour',$2)", site, watchedEvidence); e != nil {
		t.Fatal(e)
	}
	watchedData := api.call("POST", "/api/request-explanations", map[string]any{"id": watchedLog}, 200)
	var watchedExplanation requestExplanation
	if e := json.Unmarshal(watchedData, &watchedExplanation); e != nil {
		t.Fatal(e)
	}
	watchedSuggestion := watchedExplanation.SuggestedException
	if watchedExplanation.Decision != "allow" || watchedSuggestion == nil || watchedSuggestion.PathPrefix != "/search" || len(watchedSuggestion.Parameters) != 1 || watchedSuggestion.Parameters[0] != "q" {
		t.Fatalf("watched row suggestion = %+v in %s", watchedSuggestion, watchedData)
	}
	missing := api.call("POST", "/api/request-explanations", map[string]any{"id": missingID}, 200)
	var missingExplanation requestExplanation
	if e := json.Unmarshal(missing, &missingExplanation); e != nil {
		t.Fatal(e)
	}
	if missingExplanation.Decision != "allow" || !hasExplanationUnknown(missingExplanation, "custom_rule_facts") {
		t.Fatalf("missing evidence was not named unknown: %s", missing)
	}
	api.call("POST", "/api/request-explanations", map[string]any{"id": 999999}, 404)
	api.call("POST", "/api/request-explanations", map[string]any{"id": logID, "request": map[string]any{"host": "recorded.test"}}, 400)
	api.call("POST", "/api/request-explanations", map[string]any{"request": map[string]any{"site_id": site, "path": "/recorded-block"}}, 200)

	// Simulation test payloads carry the same explanation object.
	simSpec := probeRule("path", "", "equals", "/simulated-block")
	simSpec.Scope.SiteID = site
	simSpec.Name = "Simulated block rule"
	simRule := mustID(t, api.call("POST", "/api/rules", simSpec, 200))
	candidate := basePolicy
	candidate.Revision = 1
	candidate.Spec.Groups = []policyGroupInput{{Name: "Recorded", RuleIDs: []int64{rule, simRule}}}
	obj := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Explain agent peer", "value": "127.0.0.1"}, 200))
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	secret := boundaryKey(t, api, map[string]any{
		"name": "Explain key", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}},
		"scopes": []string{"read", "evidence", "enforce"}, "application_scope": []int64{site},
	})
	bc := boundaryKeySession(t, srv, secret)
	simulateInvoke := func(payload map[string]any) (simulationSummary, string) {
		t.Helper()
		text := bc.mustCall("simulate_rule_impact", map[string]any{
			"method": "PUT", "path": fmt.Sprintf("/api/policies/%d", createdPolicy.ID),
			"input":         candidate,
			"test_payloads": []any{payload},
		})
		var summary simulationSummary
		if e := json.Unmarshal([]byte(text), &summary); e != nil {
			t.Fatal(e)
		}
		return summary, text
	}
	summary, simText := simulateInvoke(map[string]any{"host": "recorded.test", "path": "/simulated-block", "expected": "block"})
	if len(summary.Harness) != 1 || summary.Harness[0].Explanation == nil || summary.Harness[0].Explanation.Decision != "block" || !hasExplanationRule(*summary.Harness[0].Explanation, simRule, "Simulated block rule") {
		t.Fatalf("simulation explanation missing: %s", simText)
	}

	// The explain_request MCP tool applies the same evidence permission and
	// application scope as request details.
	toolText := bc.mustCall("explain_request", map[string]any{"input": map[string]any{"id": logID}})
	var toolExplanation requestExplanation
	if e := json.Unmarshal([]byte(toolText), &toolExplanation); e != nil || toolExplanation.Decision != "block" {
		t.Fatalf("MCP explain recorded: %v %s", e, toolText)
	}
	bc.mustCall("explain_request", map[string]any{"input": map[string]any{"request": map[string]any{"host": "recorded.test", "path": "/recorded-block"}}})
	siteB := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Other explain app", "hostnames": []string{"other-recorded.test"}, "upstream": upstream.URL, "enabled": true}, 200))
	bc.mustRefuse("explain_request", map[string]any{"input": map[string]any{"request": map[string]any{"site_id": siteB, "path": "/"}}}, "application is outside this key's application scope")
	bc.mustRefuse("explain_request", map[string]any{"input": map[string]any{"request": map[string]any{"host": "other-recorded.test", "path": "/"}}}, "application is outside this key's application scope")
	var otherLog int64
	if e := a.db.QueryRow(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,host) VALUES(now(),$1,'GET',200,1,'198.51.100.5','other-recorded.test') RETURNING id", siteB).Scan(&otherLog); e != nil {
		t.Fatal(e)
	}
	bc.mustRefuse("explain_request", map[string]any{"input": map[string]any{"id": otherLog}}, "request is outside this key's application scope")
	bc.mustRefuse("management_operation", map[string]any{"method": "POST", "path": "/api/request-explanations", "input": map[string]any{"request": map[string]any{"site_id": siteB}}}, "outside this key's application scope")
	// A read-only key does not see explain_request or the evidence route.
	readSecret := boundaryKey(t, api, map[string]any{"name": "Read key", "allowed_addresses": addressSelection{ObjectIDs: []int64{obj}}, "scopes": []string{"read"}})
	readClient := boundaryKeySession(t, srv, readSecret)
	if text := readClient.mustCall("list_management_operations", nil); strings.Contains(text, "POST /api/request-explanations") {
		t.Fatalf("evidence route visible to a read key: %s", text)
	}
}
