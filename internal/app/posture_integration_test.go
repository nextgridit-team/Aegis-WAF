package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// postureOf reads one application's posture through the management API.
func postureOf(t *testing.T, api testAPI, site int64) (postureResponse, []byte) {
	t.Helper()
	body := api.call("GET", fmt.Sprintf("/api/posture?site_id=%d", site), nil, 200)
	var out postureResponse
	if e := json.Unmarshal(body, &out); e != nil {
		t.Fatalf("posture response is not JSON: %v: %.300s", e, body)
	}
	return out, body
}

// postureEventSpec describes one recorded request for the posture tests.
type postureEventSpec struct {
	site           int64
	at             time.Time
	peer           string
	status         int
	blocked        bool
	duration       int64
	rules          []int
	signals        []string
	responseSource string
}

// postureEvent builds one recorded request for the posture tests.
func postureEvent(spec postureEventSpec) accessEvent {
	source := spec.responseSource
	if source == "" {
		source = "upstream"
		if spec.blocked {
			source = "waf"
		}
	}
	event := accessEvent{site: spec.site, at: spec.at, method: "GET", status: spec.status, blocked: spec.blocked, duration: spec.duration,
		peer: spec.peer, host: "posture.example.com", pathClass: "/search", responseSource: source, signals: spec.signals}
	if len(spec.rules) > 0 {
		event.managed = managedSignatureResult{SetID: "test-set", Version: "1", Mode: "block", RuleIDs: spec.rules}
	}
	return event
}

func TestPostureIntegration(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Posture app")
	policyID := f.policy(t, "Posture policy", "block", "block", policyTestAssignment{site: site})
	now := time.Now()
	events := []accessEvent{}
	for n := range 32 {
		blocked := n%2 == 0
		status := 200
		if blocked {
			status = 403
		}
		events = append(events, postureEvent(postureEventSpec{site: site, at: now.Add(-time.Duration(45+n%90) * time.Minute), peer: "198.51.100.9", status: status, blocked: blocked, duration: 1}))
	}
	blockedRules := [][]int{{941100, 949110}, {941100, 949110}, {941100, 949110}, {942100}}
	for n, rules := range blockedRules {
		spec := postureEventSpec{site: site, at: now.Add(-time.Minute), peer: fmt.Sprintf("198.51.100.%d", 1+n%2), status: 403, blocked: true, duration: 10, rules: rules}
		if n < 2 {
			spec.signals = []string{"bot_would_block"}
		}
		events = append(events, postureEvent(spec))
	}
	health := []postureEventSpec{
		{site: site, at: now.Add(-time.Minute), peer: "198.51.100.3", status: 502, duration: 100},
		{site: site, at: now.Add(-time.Minute), peer: "198.51.100.3", status: 502, duration: 300},
		{site: site, at: now.Add(-time.Minute), peer: "198.51.100.3", status: 502, duration: 200, responseSource: "gateway_error"},
		{site: site, at: now.Add(-time.Minute), peer: "198.51.100.3", status: 503, duration: 0, responseSource: "waf"},
	}
	for _, spec := range health {
		events = append(events, postureEvent(spec))
	}
	if e := f.a.storeAccessBatch(context.Background(), events); e != nil {
		t.Fatal(e)
	}
	for _, alert := range []struct {
		site int
		sql  string
	}{
		{int(site), "INSERT INTO alerts(data) VALUES($1::jsonb)"},
		{int(site), "INSERT INTO alerts(data,acknowledged_at) VALUES($1::jsonb,now())"},
		{int(site), "INSERT INTO alerts(data,cleared_at) VALUES($1::jsonb,now())"},
		{int(site) + 9000, "INSERT INTO alerts(data) VALUES($1::jsonb)"},
	} {
		if _, e := f.a.db.Exec(context.Background(), alert.sql, fmt.Sprintf(`{"kind":"blocked_volume","site_id":%d}`, alert.site)); e != nil {
			t.Fatal(e)
		}
	}
	got, body := postureOf(t, f.api, site)
	if len(body) > postureByteBudget {
		t.Fatalf("posture answer is %d bytes, want at most %d", len(body), postureByteBudget)
	}
	if got.SiteID != site || got.Policy == nil || got.Policy.ID != policyID || got.Policy.Revision != 1 || got.Policy.Mode != "block" {
		t.Fatalf("posture identity/policy = %+v", got)
	}
	if got.Current.Minutes != postureCurrentMinutes || got.Current.Requests != 8 || got.Current.Blocked != 4 || got.Current.Clients != 3 {
		t.Fatalf("current counts = %+v", got.Current)
	}
	if got.Current.Upstream5xx != 3 || got.Current.MeanDurationMS != 80 {
		t.Fatalf("current health = %+v", got.Current)
	}
	if got.Current.Signals["bot_would_block"] != 2 {
		t.Fatalf("current signals = %+v", got.Current.Signals)
	}
	if got.Baseline.Minutes != postureBaselineMinutes || got.Baseline.RequestsPer15m != 2 || got.Baseline.BlockedPer15m != 1 || got.Baseline.Fallback {
		t.Fatalf("baseline = %+v", got.Baseline)
	}
	if got.Deltas.Requests == nil || *got.Deltas.Requests != 4 || got.Deltas.Blocked == nil || *got.Deltas.Blocked != 4 {
		t.Fatalf("deltas = %+v", got.Deltas)
	}
	wantRules := [][2]any{{"941100", int64(3)}, {"949110", int64(3)}, {"942100", int64(1)}}
	if fmt.Sprint(got.TopRules) != fmt.Sprint(wantRules) {
		t.Fatalf("top_rules = %v want %v", got.TopRules, wantRules)
	}
	if got.OpenAlerts != 1 {
		t.Fatalf("open_alerts = %d want 1", got.OpenAlerts)
	}
}

func TestPostureNewApplicationFallback(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Posture new app")
	now := time.Now()
	events := []accessEvent{
		postureEvent(postureEventSpec{site: site, at: now.Add(-time.Minute), peer: "198.51.100.1", status: 403, blocked: true, duration: 5, rules: []int{941100}}),
		postureEvent(postureEventSpec{site: site, at: now.Add(-time.Minute), peer: "198.51.100.1", status: 200, duration: 7}),
	}
	if e := f.a.storeAccessBatch(context.Background(), events); e != nil {
		t.Fatal(e)
	}
	got, _ := postureOf(t, f.api, site)
	if got.Policy != nil {
		t.Fatalf("new application policy = %+v, want null", got.Policy)
	}
	if !got.Baseline.Fallback || got.Baseline.RequestsPer15m != 2 || got.Baseline.BlockedPer15m != 1 {
		t.Fatalf("fallback baseline = %+v", got.Baseline)
	}
	if got.Deltas.Requests == nil || *got.Deltas.Requests != 1 || got.Deltas.Blocked == nil || *got.Deltas.Blocked != 1 {
		t.Fatalf("fallback deltas = %+v", got.Deltas)
	}
}

func TestPostureByteBudgetAndCaps(t *testing.T) {
	t.Parallel()
	f := newProtectionTestFixture(t)
	site := f.site(t, "Posture budget app")
	now := time.Now()
	signals := []string{}
	for n := range 20 {
		signals = append(signals, fmt.Sprintf("%02d", n)+strings.Repeat("signal", 20))
	}
	rules := make([]int, 0, 40)
	for n := range 40 {
		rules = append(rules, 900000+n)
	}
	event := postureEvent(postureEventSpec{site: site, at: now.Add(-time.Minute), peer: "198.51.100.1", status: 403, blocked: true, duration: 1, rules: rules, signals: signals})
	if e := f.a.storeAccessBatch(context.Background(), []accessEvent{event}); e != nil {
		t.Fatal(e)
	}
	got, body := postureOf(t, f.api, site)
	if len(body) > postureByteBudget {
		t.Fatalf("posture answer is %d bytes, want at most %d", len(body), postureByteBudget)
	}
	if len(got.TopRules) != postureTopRulesLimit || len(got.Current.Signals) != postureSignalsLimit {
		t.Fatalf("caps: top_rules=%d signals=%d", len(got.TopRules), len(got.Current.Signals))
	}
}

func TestPostureScopeAndErrorsIntegration(t *testing.T) {
	t.Parallel()
	f := scopeBodyFixture(t)
	now := time.Now()
	if e := f.a.storeAccessBatch(context.Background(), []accessEvent{
		postureEvent(postureEventSpec{site: f.siteA, at: now.Add(-time.Minute), peer: "198.51.100.1", status: 403, blocked: true, duration: 1, rules: []int{941100}}),
		postureEvent(postureEventSpec{site: f.siteB, at: now.Add(-time.Minute), peer: "198.51.100.1", status: 200, duration: 1}),
	}); e != nil {
		t.Fatal(e)
	}
	got, _ := postureOf(t, f.limited, f.siteA)
	if got.SiteID != f.siteA || got.Current.Requests != 1 || got.Current.Blocked != 1 {
		t.Fatalf("scoped administrator posture = %+v", got)
	}
	f.limited.call("GET", fmt.Sprintf("/api/posture?site_id=%d", f.siteB), nil, 403)
	text, failed := f.key.call("get_posture", map[string]any{"input": map[string]any{"site_id": f.siteA}})
	if failed {
		t.Fatalf("scoped key posture failed: %s", text)
	}
	var keyPosture postureResponse
	if e := json.Unmarshal([]byte(text), &keyPosture); e != nil || keyPosture.SiteID != f.siteA || keyPosture.Current.Requests != 1 {
		t.Fatalf("scoped key posture = %+v err=%v", keyPosture, e)
	}
	text, failed = f.key.call("get_posture", map[string]any{"input": map[string]any{"site_id": f.siteB}})
	if !failed || !strings.Contains(text, "outside this key's application scope") {
		t.Fatalf("scoped key out-of-scope posture answered failed=%v: %s", failed, text)
	}
	f.key.mustRefuse("management_read", map[string]any{"method": "GET", "path": fmt.Sprintf("/api/posture?site_id=%d", f.siteB)}, "outside this key's application scope")
	f.key.mustRefuse("get_posture", map[string]any{"input": map[string]any{}}, "input.site_id")
	f.owner.call("GET", "/api/posture", nil, 400)
	f.owner.call("GET", "/api/posture?site_id=abc", nil, 400)
	f.owner.call("GET", fmt.Sprintf("/api/posture?site_id=%d&x=1", f.siteA), nil, 400)
	f.owner.call("GET", "/api/posture?site_id=999999", nil, 404)
}
