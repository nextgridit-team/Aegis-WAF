package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestActionReportToolRegistrationAndInput(t *testing.T) {
	var tool *agentTool
	for _, candidate := range (&App{}).agentTools() {
		if candidate.name == "get_action_report" {
			copy := candidate
			tool = &copy
			break
		}
	}
	if tool == nil {
		t.Fatal("get_action_report is not registered")
	}
	if tool.scope != "evidence" || tool.method != "GET" || !tool.body || tool.needsID {
		t.Fatalf("get_action_report tool = %+v", *tool)
	}
	if got := agentScopeFor("GET /api/action-report"); got != "evidence" {
		t.Fatalf("agentScopeFor(GET /api/action-report) = %q, want evidence", got)
	}
	spec := agentToolInput("get_action_report")
	if spec.optional || spec.schema == nil {
		t.Fatalf("get_action_report input schema = %+v", spec)
	}
	required, ok := spec.schema["required"].([]string)
	if !ok || len(required) != 2 || required[0] != "kind" || required[1] != "id" {
		t.Fatalf("get_action_report required fields = %#v", spec.schema["required"])
	}
	query, e := actionReportQueryFromInput(json.RawMessage(`{"kind":"temporary_block","id":7}`))
	if e != nil || query != "?kind=temporary_block&id=7" {
		t.Fatalf("actionReportQueryFromInput = %q, %v", query, e)
	}
	for _, input := range []string{``, `{}`, `{"kind":"block","id":7}`, `{"kind":"temporary_block"}`, `{"kind":"temporary_block","id":0}`} {
		if _, e := decodeActionReportInput(json.RawMessage(input)); e == nil {
			t.Fatalf("decodeActionReportInput(%s) accepted an invalid input", input)
		}
	}
	if _, e := decodeActionReportInput(json.RawMessage(`{"kind":"temporary_block","id":7,"extra":1}`)); e == nil || !strings.Contains(e.Error(), "extra") {
		t.Fatalf("unknown field refusal = %v", e)
	}
}

func TestActionReportQueryParsing(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   actionReportQuery
	}{
		{"/api/action-report?kind=temporary_block&id=3", actionReportQuery{Kind: actionReportKindTemporaryBlock, ID: 3}},
		{"/api/action-report?kind=emergency_rule&id=4", actionReportQuery{Kind: actionReportKindEmergencyRule, ID: 4}},
		{"/api/action-report?kind=activated_rule&id=5", actionReportQuery{Kind: actionReportKindActivatedRule, ID: 5}},
	} {
		request := httptest.NewRequestWithContext(context.Background(), "GET", tc.target, nil)
		got, e := parseActionReportQuery(request)
		if e != nil || got != tc.want {
			t.Fatalf("parseActionReportQuery(%s) = %+v, %v", tc.target, got, e)
		}
	}
	for _, target := range []string{"/api/action-report", "/api/action-report?kind=unknown&id=1", "/api/action-report?kind=temporary_block", "/api/action-report?kind=temporary_block&id=0", "/api/action-report?kind=temporary_block&id=abc", "/api/action-report?kind=temporary_block&id=1&x=1"} {
		request := httptest.NewRequestWithContext(context.Background(), "GET", target, nil)
		if _, e := parseActionReportQuery(request); e == nil {
			t.Fatalf("parseActionReportQuery(%s) accepted an invalid query", target)
		}
	}
}

func TestActionReportScopeHookDefersMalformedQuery(t *testing.T) {
	hook, ok := adminScopeHooks["GET /api/action-report"]
	if !ok {
		t.Fatal("GET /api/action-report has no administrator scope hook")
	}
	who := identity{ApplicationScope: []int64{1}}
	for _, target := range []string{
		"/api/action-report",
		"/api/action-report?kind=unknown&id=1",
		"/api/action-report?kind=temporary_block",
		"/api/action-report?kind=temporary_block&id=0",
		"/api/action-report?kind=temporary_block&id=1&extra=1",
	} {
		request := httptest.NewRequestWithContext(context.Background(), "GET", target, nil)
		if !hook(context.Background(), &App{}, request, who) {
			t.Fatalf("scope hook refused malformed query %s before the handler validated it", target)
		}
	}
}

func TestActionReportVerdicts(t *testing.T) {
	complete := actionReportCoverage{Complete: true, Note: "Access logs cover the whole period."}
	noRefused := actionReportRefused{Requests: 0, Addresses: 0}
	if got := actionReportVerdict(noRefused, actionReportVisitors{}, actionReportCameBack{}, complete); got.Decision != "end" || !strings.Contains(got.Summary, "No request was refused") {
		t.Fatalf("hit-nothing verdict = %+v", got)
	}
	attack := actionReportRefused{Requests: 5, Addresses: 2}
	noVisitors := actionReportVisitors{AnalysedAddresses: 2}
	if got := actionReportVerdict(attack, noVisitors, actionReportCameBack{}, complete); got.Decision != "keep" {
		t.Fatalf("attack-only verdict = %+v", got)
	}
	mixedVisitors := actionReportVisitors{Addresses: 1, RefusedRequests: 2, AnalysedAddresses: 2}
	if got := actionReportVerdict(attack, mixedVisitors, actionReportCameBack{}, complete); got.Decision != "narrow" {
		t.Fatalf("mixed verdict = %+v", got)
	}
	allVisitors := actionReportVisitors{Addresses: 2, RefusedRequests: 5, AnalysedAddresses: 2}
	if got := actionReportVerdict(attack, allVisitors, actionReportCameBack{}, complete); got.Decision != "end" {
		t.Fatalf("all-visitor verdict = %+v", got)
	}
	truncatedVisitors := actionReportVisitors{Addresses: 2, RefusedRequests: 5, AnalysedAddresses: 2, Truncated: true}
	if got := actionReportVerdict(attack, truncatedVisitors, actionReportCameBack{}, complete); got.Decision != "narrow" {
		t.Fatalf("truncated verdict = %+v", got)
	}
}

func TestActionReportResponseStaysWithinBudget(t *testing.T) {
	result := actionReportResponse{
		Action: actionReportAction{
			Kind: actionReportKindEmergencyRule, ID: 1 << 60, SiteID: 1 << 60, SiteName: strings.Repeat("s", actionReportPathTextMax),
			Status: "expired", Reason: strings.Repeat("r", 500), RuleID: 1 << 60, RuleName: strings.Repeat("n", 500), RuleAction: "block",
		},
		Refused: actionReportRefused{
			Requests: 1 << 60, Addresses: 1 << 60,
			Paths:        make([]actionReportPath, actionReportPathLimit),
			Applications: []actionReportApplication{{SiteID: 1 << 60, Name: strings.Repeat("a", actionReportPathTextMax), Refused: 1 << 60}},
		},
		LooksLikeNormalVisitor: actionReportVisitors{
			Addresses: 1 << 20, RefusedRequests: 1 << 60,
			Reasons: map[string]int{"signed_in_session": 1, "passed_challenge": 1, "ordinary_use_before": 1},
			Samples: make([]actionReportVisitorSample, actionReportSampleLimit),
		},
		CameBack:     actionReportCameBack{Samples: make([]actionReportCameBackSample, actionReportSampleLimit)},
		LogsCoverage: actionReportCoverage{Note: strings.Repeat("c", 160)},
		Result:       actionReportResult{Decision: "narrow", Summary: strings.Repeat("x", 320)},
	}
	for n := range result.Refused.Paths {
		result.Refused.Paths[n] = actionReportPath{PathClass: strings.Repeat("p", actionReportPathTextMax), Requests: 1 << 60}
	}
	for n := range result.LooksLikeNormalVisitor.Samples {
		result.LooksLikeNormalVisitor.Samples[n] = actionReportVisitorSample{Address: strings.Repeat("i", actionReportAddrTextMax), RefusedRequests: 1 << 60, Reasons: []string{"signed_in_session", "passed_challenge", "ordinary_use_before"}}
	}
	for n := range result.CameBack.Samples {
		result.CameBack.Samples[n] = actionReportCameBackSample{Address: strings.Repeat("i", actionReportAddrTextMax), RefusedRequests: 1 << 60, WhileActive: true, AfterEnd: true}
	}
	body, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if len(body) > actionReportByteBudget {
		t.Fatalf("maximal action report is %d bytes, budget is %d", len(body), actionReportByteBudget)
	}
}
