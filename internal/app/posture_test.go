package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPostureToolRegistrationAndInput(t *testing.T) {
	var tool *agentTool
	for _, candidate := range (&App{}).agentTools() {
		if candidate.name == "get_posture" {
			copy := candidate
			tool = &copy
			break
		}
	}
	if tool == nil {
		t.Fatal("get_posture is not registered")
	}
	if tool.scope != "read" || tool.method != "GET" || !tool.body || tool.needsID {
		t.Fatalf("get_posture tool = %+v", *tool)
	}
	spec := agentToolInput("get_posture")
	if spec.optional || spec.schema == nil {
		t.Fatalf("get_posture input schema = %+v", spec)
	}
	required, ok := spec.schema["required"].([]string)
	if !ok || len(required) != 1 || required[0] != "site_id" {
		t.Fatalf("get_posture required fields = %#v", spec.schema["required"])
	}
	query, e := postureQueryFromInput(json.RawMessage(`{"site_id":7}`))
	if e != nil || query != "?site_id=7" {
		t.Fatalf("postureQueryFromInput = %q, %v", query, e)
	}
	for _, input := range []string{``, `{}`, `{"site_id":0}`, `{"site_id":-1}`} {
		if _, e := decodePostureInput(json.RawMessage(input)); e == nil || !strings.Contains(e.Error(), "must name an application") {
			t.Fatalf("decodePostureInput(%s) = %v, want application refusal", input, e)
		}
	}
	if _, e := decodePostureInput(json.RawMessage(`{"site_id":7,"extra":1}`)); e == nil || !strings.Contains(e.Error(), "extra") {
		t.Fatalf("unknown field refusal = %v", e)
	}
}

func TestPostureQueryParsing(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   int64
	}{
		{"/api/posture?site_id=3", 3},
	} {
		request := httptest.NewRequestWithContext(context.Background(), "GET", tc.target, nil)
		got, e := parsePostureQuery(request)
		if e != nil || got != tc.want {
			t.Fatalf("parsePostureQuery(%s) = %d, %v", tc.target, got, e)
		}
	}
	for _, target := range []string{"/api/posture", "/api/posture?site_id=0", "/api/posture?site_id=abc", "/api/posture?site_id=1&x=1"} {
		request := httptest.NewRequestWithContext(context.Background(), "GET", target, nil)
		if _, e := parsePostureQuery(request); e == nil {
			t.Fatalf("parsePostureQuery(%s) accepted an invalid query", target)
		}
	}
}

func TestPostureBaselineFallback(t *testing.T) {
	current := postureCurrent{Requests: 8, Blocked: 4}
	baseline, deltas := postureCompare(current, 32, 16)
	if baseline.Fallback || baseline.RequestsPer15m != 2 || baseline.BlockedPer15m != 1 {
		t.Fatalf("baseline = %+v", baseline)
	}
	if deltas.Requests == nil || *deltas.Requests != 4 || deltas.Blocked == nil || *deltas.Blocked != 4 {
		t.Fatalf("deltas = %+v", deltas)
	}
	fallback, fallbackDeltas := postureCompare(current, 0, 0)
	if !fallback.Fallback || fallback.RequestsPer15m != 8 || fallback.BlockedPer15m != 4 {
		t.Fatalf("fallback baseline = %+v", fallback)
	}
	if fallbackDeltas.Requests == nil || *fallbackDeltas.Requests != 1 || fallbackDeltas.Blocked == nil || *fallbackDeltas.Blocked != 1 {
		t.Fatalf("fallback deltas = %+v", fallbackDeltas)
	}
	empty, emptyDeltas := postureCompare(postureCurrent{}, 0, 0)
	if !empty.Fallback || empty.RequestsPer15m != 0 || empty.BlockedPer15m != 0 || emptyDeltas.Requests != nil || emptyDeltas.Blocked != nil {
		t.Fatalf("empty posture = %+v deltas=%+v", empty, emptyDeltas)
	}
}

func TestPostureResponseStaysWithinBudget(t *testing.T) {
	signal := strings.Repeat("s", postureSignalTextMax)
	result := postureResponse{
		SiteID: 9223372036854775807,
		Policy: &posturePolicy{ID: 9223372036854775807, Revision: 9223372036854775807, Mode: "observe"},
		Current: postureCurrent{
			Minutes: postureCurrentMinutes, Requests: 1 << 60, Blocked: 1 << 60, Clients: 1 << 60,
			Upstream5xx: 1 << 60, MeanDurationMS: 9999999.9,
			Signals: map[string]int64{},
		},
		Baseline: postureBaseline{
			Minutes: postureBaselineMinutes, RequestsPer15m: 9999999.9, BlockedPer15m: 9999999.9,
		},
		TopRules: make([][2]any, postureTopRulesLimit), OpenAlerts: 1 << 60,
	}
	for n := range postureSignalsLimit {
		result.Current.Signals[strings.Repeat(signal, 1)+string(rune('a'+n))] = 1 << 60
	}
	for n := range postureTopRulesLimit {
		result.TopRules[n] = [2]any{strings.Repeat("9", postureRuleTextMax), int64(1 << 60)}
	}
	body, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	if len(body) > postureByteBudget {
		t.Fatalf("maximal posture answer is %d bytes, budget is %d", len(body), postureByteBudget)
	}
}
