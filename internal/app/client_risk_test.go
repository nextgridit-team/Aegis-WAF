package app

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClientRiskSettingsNormalization(t *testing.T) {
	if _, e := normalizeClientRisk(&clientRiskSettings{Mode: "block"}); e == nil {
		t.Fatal("stage 2 accepted block mode")
	}
	if _, e := normalizeClientRisk(&clientRiskSettings{Mode: "enforce"}); e != nil {
		t.Fatal("enforce mode must be accepted at stage 3")
	}
	if _, e := normalizeClientRisk(&clientRiskSettings{Mode: "sometimes"}); e == nil {
		t.Fatal("unknown mode accepted")
	}
	if _, e := normalizeClientRisk(&clientRiskSettings{Mode: "observe", Weights: &clientRiskWeights{ManagedRuleHit: 101}}); e == nil {
		t.Fatal("weight above 100 accepted")
	}
	if _, e := normalizeClientRisk(&clientRiskSettings{Mode: "observe", Weights: &clientRiskWeights{ManagedRuleHit: -1}}); e == nil {
		t.Fatal("negative weight accepted")
	}
	if _, e := normalizeClientRisk(&clientRiskSettings{Mode: "observe", Thresholds: &clientRiskThresholds{Log: 30, Challenge: 25, Block: 50, LongBlock: 100}}); e == nil {
		t.Fatal("decreasing thresholds accepted")
	}
	if _, e := normalizeClientRisk(&clientRiskSettings{Mode: "observe", HalfLifeS: 10}); e == nil {
		t.Fatal("short half-life accepted")
	}
	if _, e := normalizeClientRisk(&clientRiskSettings{Mode: "observe", HalfLifeS: 100000}); e == nil {
		t.Fatal("long half-life accepted")
	}
	if _, e := normalizeClientRisk(nil); e != nil {
		t.Fatal("absent settings must mean off")
	}
	normalized, e := normalizeClientRisk(&clientRiskSettings{Mode: "observe"})
	if e != nil {
		t.Fatal(e)
	}
	if normalized.Weights.ManagedRuleHit != 2 || normalized.Weights.ScannerPath != 1 || normalized.Weights.Upstream4xx != 1 || normalized.Weights.ChallengeFailure != 8 || normalized.Weights.RateDenial != 1 {
		t.Fatal("default weights not materialized", normalized.Weights)
	}
	if normalized.Thresholds.Log != 10 || normalized.Thresholds.Challenge != 25 || normalized.Thresholds.Block != 50 || normalized.Thresholds.LongBlock != 100 {
		t.Fatal("default thresholds not materialized", normalized.Thresholds)
	}
	if normalized.HalfLifeS != 1800 || normalized.BlockMinutes != 10 || normalized.EscalationFactor != 2 {
		t.Fatal("defaults not materialized", normalized)
	}
	// A site-level protection spec carries the same validation.
	settings := defaultProtection()
	settings.ClientRisk = &clientRiskSettings{Mode: "block"}
	if _, e := compileProtection(settings); e == nil {
		t.Fatal("block mode compiled")
	}
}

func TestClientRiskDecayAndTiers(t *testing.T) {
	half := time.Hour
	at := time.UnixMilli(1700000000000)
	if score := riskDecay(64, at, at.Add(half), half); score != 32 {
		t.Fatal("one half-life must halve the score", score)
	}
	if score := riskDecay(64, at, at.Add(3*half), half); score != 8 {
		t.Fatal("three half-lives must quarter twice", score)
	}
	if score := riskDecay(64, at, at.Add(-time.Minute), half); score != 64 {
		t.Fatal("a backwards clock must leave the score unchanged", score)
	}
	if score := riskDecay(0, at, at.Add(half), half); score != 0 {
		t.Fatal("zero score decayed", score)
	}
	thresholds := [4]int{10, 25, 50, 100}
	for _, row := range []struct {
		score float64
		tier  string
	}{{9.9, "none"}, {10, "log"}, {24.9, "log"}, {25, "challenge"}, {49.9, "challenge"}, {50, "block"}, {99.9, "block"}, {100, "long_block"}} {
		if tier := riskTier(row.score, thresholds); tier != row.tier {
			t.Fatal("wrong tier", row.score, tier)
		}
	}
	if ttl := riskRecordTTL(half); ttl != 10*half {
		t.Fatal("ttl must be ten half-lives", ttl)
	}
	if ttl := riskRecordTTL(time.Second); ttl != riskTTLFloor {
		t.Fatal("ttl below the floor", ttl)
	}
	if ttl := riskRecordTTL(30 * 24 * time.Hour); ttl != riskTTLCeiling {
		t.Fatal("ttl above the ceiling", ttl)
	}
}

func TestClientRiskContributeAccumulatesAndCaps(t *testing.T) {
	a := &App{}
	weights := [riskSignalCount]int{2, 1, 1, 8, 1}
	thresholds := [4]int{10, 25, 50, 100}
	op := func(counts [riskSignalCount]int) riskOperation {
		return riskOperation{site: 1, ip: "198.51.100.5", halfLife: time.Hour, thresholds: thresholds, weights: weights, writes: []riskWrite{{key: "k1", kind: "ip", counts: counts}}}
	}
	var counts [riskSignalCount]int
	counts[riskSignalManagedRuleHits] = 1
	counts[riskSignalScannerPaths] = 2
	result := a.riskScores.contribute(time.UnixMilli(1), op(counts))
	if !result.scored[0] || math.Abs(result.scores[0]-4) > 1e-6 {
		t.Fatal("weighted contributions not accumulated", result)
	}
	counts = [riskSignalCount]int{}
	counts[riskSignalChallengeFailures] = 1
	result = a.riskScores.contribute(time.UnixMilli(1), op(counts))
	if math.Abs(result.scores[0]-12) > 1e-6 {
		t.Fatal("challenge failure not weighted", result)
	}
	view, ok := a.riskScores.record("k1")
	if !ok || view.counts[riskSignalManagedRuleHits] != 1 || view.counts[riskSignalScannerPaths] != 2 || view.counts[riskSignalChallengeFailures] != 1 {
		t.Fatal("per-signal counters not kept", view)
	}
	if view.points[riskSignalManagedRuleHits] != 2 || view.points[riskSignalChallengeFailures] != 8 {
		t.Fatal("per-signal points not kept", view)
	}
	// Lazy decay: the read decays the stored score, and the next contribute
	// continues from the decayed value.
	now := time.UnixMilli(1 + int64(time.Hour/time.Millisecond))
	counts = [riskSignalCount]int{}
	counts[riskSignalRateDenials] = 1
	result = a.riskScores.contribute(now, op(counts))
	if math.Abs(result.scores[0]-7) > 1e-6 { // 12 decayed to 6 plus one rate denial
		t.Fatal("lazy decay not applied before contributing", result)
	}
	// Sites are isolated; a foreign site never sees the record.
	listing := a.riskScores.list(riskListQuery{site: 2, limit: 10})
	if len(listing.views) != 0 {
		t.Fatal("site isolation broken", listing)
	}
	// The 100,000-record cap admits past-cap records unscored with the
	// overflow signal, exactly like the flood layer's capacity discipline.
	full := &App{}
	full.riskScores.records = map[string]*riskRecord{}
	for i := 0; i < riskRecordCap; i++ {
		full.riskScores.records[fmt.Sprintf("f%d", i)] = &riskRecord{site: 1, kind: "ip", halfLife: time.Hour, thresholds: thresholds, at: time.Now(), expires: time.Now().Add(time.Hour)}
	}
	result = full.riskScores.contribute(time.Now(), op([riskSignalCount]int{}))
	if !result.overflow || result.scored[0] {
		t.Fatal("cap overflow not signalled", result)
	}
	// Expired records are evicted on the periodic clean.
	a.riskScores.records["dead"] = &riskRecord{site: 1, kind: "ip", halfLife: time.Hour, thresholds: thresholds, at: time.UnixMilli(0), expires: time.UnixMilli(0)}
	a.riskScores.cleaned = time.UnixMilli(0)
	a.riskScores.contribute(time.Now(), op([riskSignalCount]int{}))
	if _, ok := a.riskScores.records["dead"]; ok {
		t.Fatal("expired record not evicted")
	}
}

func TestClientRiskEvidenceCounts(t *testing.T) {
	e := clientRiskEvidence{path: "/.env", managedRuleHits: 3, challengeFailed: true, status: 404, responseSource: "waf"}
	counts := e.counts()
	if counts[riskSignalManagedRuleHits] != 3 || counts[riskSignalScannerPaths] != 1 || counts[riskSignalChallengeFailures] != 1 {
		t.Fatal("basic contributions not derived", counts)
	}
	if counts[riskSignalUpstream4xx] != 0 {
		t.Fatal("WAF-answered 404 must not score upstream_4xx", counts)
	}
	e = clientRiskEvidence{path: "/x/../.env", status: 404, responseSource: "upstream"}
	counts = e.counts()
	if counts[riskSignalScannerPaths] != 1 || counts[riskSignalUpstream4xx] != 1 {
		t.Fatal("normalized path and upstream 4xx not derived", counts)
	}
	e = clientRiskEvidence{path: "/", status: 429, responseSource: "upstream"}
	if counts = e.counts(); counts[riskSignalUpstream4xx] != 0 {
		t.Fatal("429 must not score upstream_4xx", counts)
	}
	e = clientRiskEvidence{path: "/", status: 402, responseSource: "upstream"}
	if counts = e.counts(); counts[riskSignalUpstream4xx] != 0 {
		t.Fatal("402 must not score upstream_4xx", counts)
	}
	e = clientRiskEvidence{path: "/", signals: []string{"client_rate", "endpoint_rate", "fingerprint_rate", "application_rate"}}
	if counts = e.counts(); counts[riskSignalRateDenials] != 3 {
		t.Fatal("rate denials not counted per denied budget", counts)
	}
}

func TestComposeClientRisk(t *testing.T) {
	off := scopeMember{Spec: policySpec{ClientRisk: nil}}
	member := func(weight, threshold int) scopeMember {
		return scopeMember{Spec: policySpec{ClientRisk: &clientRiskSettings{Mode: "observe", Weights: &clientRiskWeights{ManagedRuleHit: weight}, HalfLifeS: 1800, Thresholds: &clientRiskThresholds{Log: threshold, Challenge: 25, Block: 50, LongBlock: 100}, BlockMinutes: 10, EscalationFactor: 2}}}
	}
	if composed := composeClientRisk([]scopeMember{off, member(2, 10)}); composed == nil || composed.Mode != "observe" || composed.Weights.ManagedRuleHit != 2 {
		t.Fatal("enabling member not composed", composed)
	}
	composed := composeClientRisk([]scopeMember{off, member(2, 10), member(5, 3)})
	if composed.Weights.ManagedRuleHit != 5 || composed.Thresholds.Log != 3 {
		t.Fatal("most protective values not composed", composed)
	}
	if composeClientRisk([]scopeMember{off, {Spec: policySpec{}}}) != nil {
		t.Fatal("all-off stack must stay off")
	}
}

// riskMember builds one stacked-scope member with the given policy mode and
// client risk settings, so the composed mode and budgets can be asserted for
// every combination a stack can hold.
func riskMember(policyMode, riskMode string, weight, blockThreshold int) scopeMember {
	risk := &clientRiskSettings{Mode: riskMode, Weights: &clientRiskWeights{ManagedRuleHit: weight}, HalfLifeS: 1800, Thresholds: &clientRiskThresholds{Log: 10, Challenge: 25, Block: blockThreshold, LongBlock: 100}, BlockMinutes: 10, EscalationFactor: 2}
	if riskMode == "" {
		risk = nil
	}
	return scopeMember{Spec: policySpec{Mode: policyMode, ClientRisk: risk}}
}

// A block member that enforces the tier ladder keeps the stack enforcing
// next to every other member configuration: observe, off and absent client
// risk, in both stacking orders.
func TestComposeClientRiskKeepsBlockMemberEnforcement(t *testing.T) {
	enforcing := riskMember("block", "enforce", 2, 50)
	for _, neighbour := range []scopeMember{
		riskMember("observe", "observe", 5, 50),
		riskMember("observe", "off", 5, 50),
		riskMember("observe", "", 5, 50),
		riskMember("block", "off", 5, 50),
		riskMember("block", "", 5, 50),
	} {
		for _, stack := range [][]scopeMember{{enforcing, neighbour}, {neighbour, enforcing}} {
			composed := composeClientRisk(stack)
			if composed == nil || composed.Mode != "enforce" {
				t.Fatalf("a block member enforcing the ladder must keep the stack enforcing: %v / %+v", stack, composed)
			}
			// An enabling neighbour contributes its budgets whatever its
			// own mode — the higher weight tightens the merged scoring, as
			// docs/policies.md composes risk budgets — while a member with
			// client risk off or absent contributes nothing.
			wantWeight := 2
			if neighbour.Spec.ClientRisk != nil && neighbour.Spec.ClientRisk.Mode != "off" {
				wantWeight = 5
			}
			if composed.Weights.ManagedRuleHit != wantWeight {
				t.Fatalf("composed weight %d, want %d", composed.Weights.ManagedRuleHit, wantWeight)
			}
		}
	}
}

// The merged budgets take the most protective enabling member's values even
// when only one member enforces: a tighter threshold from an observing
// member composes with the enforcing member's ladder.
func TestComposeClientRiskMergesBudgetsAcrossEnablingMembers(t *testing.T) {
	enforcing := riskMember("block", "enforce", 2, 50)
	observing := riskMember("observe", "observe", 9, 5)
	for _, stack := range [][]scopeMember{{enforcing, observing}, {observing, enforcing}} {
		composed := composeClientRisk(stack)
		if composed == nil || composed.Mode != "enforce" {
			t.Fatalf("expected an enforcing composed ladder, got %+v", composed)
		}
		if composed.Weights.ManagedRuleHit != 9 || composed.Thresholds.Block != 5 {
			t.Fatalf("most protective enabling member's budgets must compose, got %+v", composed)
		}
	}
}

// A member that is not itself in Block mode never raises a stack to
// enforcing: its client risk settings merge, but the ladder stays observe
// when no block member enforces it — an Observe policy never blocks.
func TestComposeClientRiskNonBlockMemberStaysObserving(t *testing.T) {
	for _, stack := range [][]scopeMember{
		{riskMember("observe", "enforce", 2, 50), riskMember("observe", "off", 5, 50)},
		{riskMember("observe", "off", 5, 50), riskMember("observe", "enforce", 2, 50)},
		{riskMember("observe", "enforce", 2, 50), riskMember("observe", "observe", 5, 50)},
		{riskMember("off", "enforce", 2, 50), riskMember("block", "observe", 5, 50)},
	} {
		if composed := composeClientRisk(stack); composed == nil || composed.Mode != "observe" {
			t.Fatalf("a non-block member must not raise the stack to enforcing: %v / %+v", stack, composed)
		}
	}
}

func TestClientRiskCursorValidation(t *testing.T) {
	if _, has, e := decodeRiskCursor(""); has || e != nil {
		t.Fatal("empty cursor must mean first page")
	}
	if _, _, e := decodeRiskCursor("!!not-base64!!"); e == nil {
		t.Fatal("malformed cursor accepted")
	}
	if _, _, e := decodeRiskCursor(base64.RawURLEncoding.EncodeToString([]byte("not json"))); e == nil {
		t.Fatal("undecodable cursor accepted")
	}
	score, has, e := decodeRiskCursor(encodeRiskCursor(12.5))
	if !has || e != nil || score != 12.5 {
		t.Fatal("valid cursor rejected", score, e)
	}
}

func clientRiskAdmin(t *testing.T, a *App) testAPI {
	t.Helper()
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "client risk test password 123", "secret": a.cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "client risk test password 123"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	return api
}

func TestClientRiskObserveSignalsAndEndpoints(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	p := defaultProtection()
	// Default log threshold 10 with weight-1 scanner paths: the tenth probe
	// is the boundary-crossing request — design part 4's "acted on, not the
	// next one". The max half-life keeps the boundary deterministic under
	// load; TestClientRiskBoundaryEpsilon pins the tolerance itself at the
	// default half-life and the review's 10ms cadence.
	p.ClientRisk = &clientRiskSettings{Mode: "observe", HalfLifeS: 86400, Thresholds: &clientRiskThresholds{Log: 10, Challenge: 25, Block: 50, LongBlock: 100}}
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Risk app", "hostnames": []string{"risk.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false, "protection": p}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	probe := func(path string) (*httptest.ResponseRecorder, accessEvent) {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), "GET", "https://risk.test"+path, nil)
		r.TLS = &tls.ConnectionState{ServerName: "risk.test"}
		r.RemoteAddr = "198.51.100.7:3000"
		r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Accept-Language", "en")
		w := httptest.NewRecorder()
		a.Public(w, r)
		select {
		case event := <-a.access:
			return w, event
		case <-time.After(time.Second):
			t.Fatal("missing access event")
		}
		return nil, accessEvent{}
	}
	// Nine scanner-path probes stay below the log threshold: Observe mode
	// takes no traffic action and records no risk signal.
	for i := 0; i < 9; i++ {
		w, event := probe("/.env")
		if w.Code != 200 || event.blocked {
			t.Fatalf("observe mode must not affect traffic: %d", w.Code)
		}
		if containsSignal(event.signals, "risk_elevated") {
			t.Fatal("risk_elevated fired below the threshold")
		}
	}
	// The tenth probe crosses the log tier: the access row carries the
	// signal, still with no traffic effect.
	w, event := probe("/.env")
	if w.Code != 200 || event.blocked {
		t.Fatalf("log tier must not affect traffic: %d", w.Code)
	}
	if !containsSignal(event.signals, "risk_elevated") {
		t.Fatal("risk_elevated missing at the log tier", event.signals)
	}
	// List: the site's highest-scoring client, ordered by score.
	var listing struct {
		Clients []riskEvidence `json:"clients"`
		Next    string         `json:"next_cursor"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 || listing.Next != "" {
		t.Fatalf("unexpected listing: %+v", listing)
	}
	client := listing.Clients[0]
	if client.IdentityKind != "ip" || client.ClientIP != "198.51.100.7" || client.Tier != "log" || client.Score != 10 {
		t.Fatalf("unexpected record: %+v", client)
	}
	if client.Contributions["scanner_paths"].Count != 10 || client.Contributions["scanner_paths"].Points != 10 {
		t.Fatalf("scanner contributions not explained: %+v", client.Contributions)
	}
	if client.HalfLifeS != 86400 || client.BlockedUntil != nil {
		t.Fatalf("stage 2 must be observe-only: %+v", client)
	}
	// Explain: the same object by id; a foreign id is a 404 with no
	// existence oracle.
	var explained riskEvidence
	if e := json.Unmarshal(api.call("GET", "/api/client-risk/"+client.ID, nil, 200), &explained); e != nil {
		t.Fatal(e)
	}
	if explained.ID != client.ID || explained.Score != 10 || explained.Tier != "log" {
		t.Fatalf("unexpected explanation: %+v", explained)
	}
	api.call("GET", "/api/client-risk/"+base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("ab", 32))), nil, 404)
	// Strict parameter validation, like the investigation listing.
	api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d&unknown=1", site), nil, 400)
	api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d&limit=0", site), nil, 400)
	api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d&limit=101", site), nil, 400)
	api.call("GET", "/api/client-risk?site_id=0", nil, 400)
	api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d&cursor=%s", site, "!!"), nil, 400)
	api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d&cursor=%s", site, encodeRiskCursor(10)), nil, 200)
	// The record's identity key is the site-scoped HMAC, not the raw IP.
	key, e := base64.RawURLEncoding.DecodeString(client.ID)
	if e != nil || string(key) == "198.51.100.7" || len(key) != 64 {
		t.Fatal("record id must be the keyed HMAC")
	}
}

// TestClientRiskOffByDefault pins the compatibility contract: with no
// client_risk object on the protection spec, no request is scored, no signal
// is recorded and the listing stays empty.
func TestClientRiskOffByDefault(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Plain app", "hostnames": []string{"plain.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 15; i++ {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "https://plain.test/.env", nil)
		r.TLS = &tls.ConnectionState{ServerName: "plain.test"}
		r.RemoteAddr = "198.51.100.9:3000"
		r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Accept-Language", "en")
		w := httptest.NewRecorder()
		a.Public(w, r)
		var event accessEvent
		select {
		case event = <-a.access:
		case <-time.After(time.Second):
			t.Fatal("missing access event")
		}
		if w.Code != 200 || event.blocked {
			t.Fatalf("plain site must be unaffected: %d", w.Code)
		}
		if containsSignal(event.signals, "risk_elevated") {
			t.Fatal("risk signal recorded on an unconfigured site")
		}
	}
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 0 {
		t.Fatal("records scored without the feature enabled")
	}
}

// TestClientRiskBoundaryEpsilon pins design part 4's boundary contract at
// the review's cadence: ten weight-1 contributions 10ms apart at the default
// 1800s half-life land ~1.7e-4 below the threshold set at 10 (every earlier
// contribution of the burst decays while the later ones arrive), and the
// tenth must still cross it — acted on, not the next one. The timestamps are
// synthetic, so the wobble is deterministic: riskEpsilon must stay
// proportionate to real decay noise, not float64 rounding.
func TestClientRiskBoundaryEpsilon(t *testing.T) {
	a := &App{}
	thresholds := [4]int{10, 25, 50, 100}
	weights := [riskSignalCount]int{2, 1, 1, 8, 1}
	at := time.UnixMilli(1700000000000)
	counts := [riskSignalCount]int{}
	counts[riskSignalScannerPaths] = 1
	op := riskOperation{site: 1, ip: "198.51.100.5", halfLife: 1800 * time.Second, thresholds: thresholds, weights: weights, writes: []riskWrite{{key: "boundary", kind: "ip", counts: counts}}}
	for i := 1; i <= 10; i++ {
		result := a.riskScores.contribute(at.Add(time.Duration(i-1)*10*time.Millisecond), op)
		tier := riskTier(result.scores[0], thresholds)
		if i < 10 && tier != "none" {
			t.Fatalf("probe %d fired early at %v: the tolerance must never cross an unearned boundary", i, result.scores[0])
		}
		if i == 10 && tier != "log" {
			t.Fatalf("the boundary-crossing probe 10 did not fire (score %v): the tolerance must absorb real inter-request decay", result.scores[0])
		}
	}
}

// TestClientRiskUnreliableIdentityNotScored pins the identity model's hard
// line (design part 1.1): a request whose identity the trusted-proxy
// configuration cannot resolve is never scored at all. Garbage and overlong
// forwarded chains through a trusted proxy resolve to the PROXY's own
// address with reliableIdentity=false — their contributions must land in no
// record (not the proxy's, not a phantom), while a clean chain through the
// same proxy still scores the real client. The 86400s half-life keeps the
// control's boundary crossing deterministic under load; the epsilon itself
// is pinned by TestClientRiskBoundaryEpsilon.
func TestClientRiskUnreliableIdentityNotScored(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	p := defaultProtection()
	// The transport peer is the trusted proxy; the forwarded chain carries
	// the (unresolvable) client identity.
	p.TrustedProxies = []string{"198.51.100.99/32"}
	p.ClientRisk = &clientRiskSettings{Mode: "observe", HalfLifeS: 86400, Thresholds: &clientRiskThresholds{Log: 3, Challenge: 25, Block: 50, LongBlock: 100}}
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Unreliable", "hostnames": []string{"unreliable.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false, "protection": p}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	probe := func(forwarded string) accessEvent {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), "GET", "https://unreliable.test/.env", nil)
		r.TLS = &tls.ConnectionState{ServerName: "unreliable.test"}
		r.RemoteAddr = "198.51.100.99:4000"
		r.Header.Set("X-Forwarded-For", forwarded)
		r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Accept-Language", "en")
		w := httptest.NewRecorder()
		a.Public(w, r)
		select {
		case event := <-a.access:
			return event
		case <-time.After(time.Second):
			t.Fatal("missing access event")
		}
		return accessEvent{}
	}
	// A garbage chain is unresolvable: the proxy's address comes back with
	// reliableIdentity=false, and no record may receive the contribution —
	// otherwise any client behind the proxy could raise the shared egress's
	// record (the poisoning class the design excludes).
	for i := 0; i < 3; i++ {
		if event := probe("not-an-address"); containsSignal(event.signals, "risk_elevated") {
			t.Fatal("an unresolvable identity was scored into a record", event.signals)
		}
	}
	// An over-long chain (more than 32 entries) is equally unresolvable.
	overlong := strings.Repeat("203.0.113.5,", 32) + "203.0.113.5"
	for i := 0; i < 3; i++ {
		if event := probe(overlong); containsSignal(event.signals, "risk_elevated") {
			t.Fatal("an over-long chain was scored into a record", event.signals)
		}
	}
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 0 {
		t.Fatalf("unreliable identities were scored: %+v", listing.Clients)
	}
	// Control: a clean single-entry chain through the same proxy resolves
	// the real client and scores it — the fix must not suppress scoring
	// wholesale.
	for i := 0; i < 2; i++ {
		if event := probe("203.0.113.50"); containsSignal(event.signals, "risk_elevated") {
			t.Fatal("risk_elevated fired below the threshold")
		}
	}
	if event := probe("203.0.113.50"); !containsSignal(event.signals, "risk_elevated") {
		t.Fatal("the clean-chain control did not cross the log tier", event.signals)
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 || listing.Clients[0].IdentityKind != "ip" || listing.Clients[0].ClientIP != "203.0.113.50" || listing.Clients[0].Score != 3 || listing.Clients[0].Tier != "log" {
		t.Fatalf("unexpected control record: %+v", listing.Clients)
	}
}

// TestClientRiskFingerprintScoresDespiteUnreliableChain pins the other half
// of design part 1.1: the fingerprint record is transport-derived (TLS
// ClientHello, not header-spoofable), so it keeps scoring even when the
// forwarded chain is unresolvable — but the proxy's IP record must not
// appear alongside it.
func TestClientRiskFingerprintScoresDespiteUnreliableChain(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	now := time.Now()
	chain, key := testCertificate(t, []string{"unreliable-fp.test"}, 301, now.Add(-time.Hour), now.Add(24*time.Hour))
	certID := mustID(t, api.call("POST", "/api/certificates", map[string]string{"name": "Unreliable TLS", "chain_pem": chain, "private_key_pem": key}, 200))
	p := defaultProtection()
	p.TrustedProxies = []string{"127.0.0.1/32"}
	p.ClientFingerprinting = true
	p.ClientRisk = &clientRiskSettings{Mode: "observe", HalfLifeS: 86400, Thresholds: &clientRiskThresholds{Log: 3, Challenge: 25, Block: 50, LongBlock: 100}}
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Unreliable FP", "hostnames": []string{"unreliable-fp.test"}, "upstream": up.URL, "certificate_id": certID, "enabled": true, "redirect_https": false, "protection": p}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	server, base := fingerprintTLSServer(t, a)
	t.Cleanup(server.Close)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "unreliable-fp.test"}}, Timeout: 60 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	for i := 0; i < 3; i++ {
		r, e := http.NewRequestWithContext(context.Background(), "GET", base+"/.env", nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Host = "unreliable-fp.test"
		r.Header.Set("X-Forwarded-For", "not-an-address")
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		if e := res.Body.Close(); e != nil {
			t.Fatal(e)
		}
	}
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 {
		t.Fatalf("expected exactly the fingerprint record, got: %+v", listing.Clients)
	}
	record := listing.Clients[0]
	if record.IdentityKind != "fingerprint" || record.Score != 3 || record.Tier != "log" {
		t.Fatalf("fingerprint record not scored through the unresolvable chain: %+v", record)
	}
	if record.Contributions["scanner_paths"].Count != 3 || record.Contributions["scanner_paths"].Points != 3 {
		t.Fatalf("scanner contributions missing from the fingerprint record: %+v", record.Contributions)
	}
}

// TestClientRiskPolicyRoundTrip pins the policy spec path: client_risk saves
// through the policy API, round-trips through the view, and rejects block
// mode at validation.
func TestClientRiskPolicyRoundTrip(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Policy app", "hostnames": []string{"policy.test"}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false}, 200))
	spec := map[string]any{"name": "Risk policy", "mode": "observe", "groups": []any{}, "flood_enabled": true, "requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000, "client_risk": map[string]any{"mode": "observe", "weights": map[string]any{"managed_rule_hit": 3, "scanner_path": 2, "upstream_4xx": 1, "challenge_failure": 8, "rate_denial": 1}, "half_life_s": 3600, "thresholds": map[string]any{"log": 5, "challenge": 25, "block": 50, "long_block": 100}}}
	policy := mustID(t, api.call("POST", "/api/policies", map[string]any{"spec": spec, "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200))
	var listed []struct {
		ID       int64      `json:"id"`
		Revision int64      `json:"revision"`
		Spec     policySpec `json:"spec"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &listed); e != nil {
		t.Fatal(e)
	}
	var view struct {
		Revision int64      `json:"revision"`
		Spec     policySpec `json:"spec"`
	}
	found := false
	for _, row := range listed {
		if row.ID == policy {
			view, found = struct {
				Revision int64      `json:"revision"`
				Spec     policySpec `json:"spec"`
			}{row.Revision, row.Spec}, true
		}
	}
	if !found {
		t.Fatalf("policy %d not listed: %+v", policy, listed)
	}
	if view.Spec.ClientRisk == nil || view.Spec.ClientRisk.Mode != "observe" || view.Spec.ClientRisk.Weights.ManagedRuleHit != 3 || view.Spec.ClientRisk.HalfLifeS != 3600 || view.Spec.ClientRisk.Thresholds.Log != 5 || view.Spec.ClientRisk.Thresholds.Challenge != 25 || view.Spec.ClientRisk.BlockMinutes != 10 || view.Spec.ClientRisk.EscalationFactor != 2 {
		t.Fatalf("client_risk did not round-trip: %+v", view.Spec.ClientRisk)
	}
	// Block mode is a stage 3+ concern: the write is rejected now.
	if risk, ok := spec["client_risk"].(map[string]any); ok {
		risk["mode"] = "block"
	}
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), map[string]any{"spec": spec, "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}, "revision": view.Revision}, 400)
}

// BenchmarkClientRiskContribute measures the Observe-mode scoring cost per
// request in memory mode: one limiter contribution with the default weights
// (docs/benchmarks.md, client risk scoring table).
func BenchmarkClientRiskContribute(b *testing.B) {
	a := &App{}
	a.riskScores.records = map[string]*riskRecord{}
	weights := [riskSignalCount]int{2, 1, 1, 8, 1}
	thresholds := [4]int{10, 25, 50, 100}
	counts := [riskSignalCount]int{}
	counts[riskSignalScannerPaths] = 1
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		o := riskOperation{site: 1, ip: "198.51.100.5", halfLife: 1800 * time.Second, thresholds: thresholds, weights: weights, writes: []riskWrite{{key: "bench", kind: "ip", counts: counts}}}
		a.riskScores.contribute(now.Add(time.Duration(i)*time.Microsecond), o)
	}
}

// BenchmarkClientRiskList measures the listing endpoint's backing scan over
// a populated limiter.
func BenchmarkClientRiskList(b *testing.B) {
	a := &App{}
	a.riskScores.records = map[string]*riskRecord{}
	weights := [riskSignalCount]int{2, 1, 1, 8, 1}
	thresholds := [4]int{10, 25, 50, 100}
	counts := [riskSignalCount]int{}
	counts[riskSignalScannerPaths] = 1
	now := time.Now()
	for i := 0; i < 1000; i++ {
		o := riskOperation{site: 1, ip: fmt.Sprintf("198.51.100.%d", i%254+1), halfLife: 1800 * time.Second, thresholds: thresholds, weights: weights, writes: []riskWrite{{key: fmt.Sprintf("bench-%d", i), kind: "ip", counts: counts}}}
		a.riskScores.contribute(now.Add(time.Duration(i)*time.Microsecond), o)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		result := a.riskScores.list(riskListQuery{site: 1, limit: 50})
		if len(result.views) == 0 {
			b.Fatal("no records")
		}
	}
}
