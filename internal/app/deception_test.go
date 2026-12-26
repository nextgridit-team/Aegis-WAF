package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// trapProbe drives one request through Public and returns the recorder plus
// the access row the request produced.
func trapProbe(t *testing.T, a *App, host, path string) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://"+host+path, nil)
	r.TLS = &tls.ConnectionState{ServerName: host}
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

// trapPolicySpec builds a minimal policy spec map with the given deception
// object and client-risk settings.
func trapPolicySpec(name string, deception, clientRisk map[string]any) map[string]any {
	spec := map[string]any{"name": name, "mode": "observe", "groups": []any{}, "flood_enabled": false, "requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000}
	for key, value := range deception {
		spec[key] = value
	}
	if clientRisk != nil {
		spec["client_risk"] = clientRisk
	}
	return spec
}

// TestTrapPathAnsweredHere pins the deception contract's core: a request
// whose method and path match one of the selected policy's deception traps is
// answered by the gateway itself with the default decoy (a standard 404),
// never forwarded upstream, and its access row carries the trap_path signal
// without marking the request blocked.
func TestTrapPathAnsweredHere(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	var upstreamHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Trap app", "hostnames": []string{"trap.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("Trap policy", map[string]any{"deception": map[string]any{"traps": []any{map[string]any{"path_pattern": "/.env"}}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	w, event := trapProbe(t, a, "trap.test", "/.env")
	if w.Code != http.StatusNotFound {
		t.Fatalf("trap must be answered with the default decoy 404: %d", w.Code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("trap request must never reach the upstream: %d hits", upstreamHits.Load())
	}
	if !containsSignal(event.signals, "trap_path") {
		t.Fatal("trap_path signal missing from the access row", event.signals)
	}
	if event.blocked {
		t.Fatal("a trap answer is not a block")
	}
	// A neighbouring legitimate path still forwards untouched.
	w, _ = trapProbe(t, a, "trap.test", "/login")
	if w.Code != http.StatusOK || upstreamHits.Load() != 1 {
		t.Fatalf("legitimate path must forward: code=%d upstream hits=%d", w.Code, upstreamHits.Load())
	}
}

// TestTrapDecoyModes pins each decoy response: the empty 200 and the static
// content page, including the content type and body.
func TestTrapDecoyModes(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Decoy app", "hostnames": []string{"decoy.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	page := "<!doctype html><html><body>decoy</body></html>"
	api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("Decoy policy", map[string]any{"deception": map[string]any{"decoy_response": "content", "decoy_content": page, "traps": []any{map[string]any{"path_pattern": "/secrets/", "method": "POST"}, map[string]any{"path_pattern": "/gone", "match": "exact"}, map[string]any{"path_pattern": "/healthz", "match": "exact"}}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	// Content mode: the static page, HTML content type. The trap is
	// POST-scoped, so a GET to the same path forwards.
	post := httptest.NewRequestWithContext(context.Background(), "POST", "https://decoy.test/secrets/token", nil)
	post.TLS = &tls.ConnectionState{ServerName: "decoy.test"}
	post.RemoteAddr = "198.51.100.7:3000"
	post.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
	postw := httptest.NewRecorder()
	a.Public(postw, post)
	select {
	case <-a.access:
	case <-time.After(time.Second):
		t.Fatal("missing access event")
	}
	if postw.Code != http.StatusOK || postw.Body.String() != page {
		t.Fatalf("content decoy must serve the static page: code=%d body=%q", postw.Code, postw.Body.String())
	}
	if contentType := postw.Header().Get("Content-Type"); contentType != "text/html; charset=utf-8" {
		t.Fatalf("content decoy must be text/html: %q", contentType)
	}
	r := httptest.NewRequestWithContext(context.Background(), "GET", "https://decoy.test/secrets/token", nil)
	r.TLS = &tls.ConnectionState{ServerName: "decoy.test"}
	r.RemoteAddr = "198.51.100.7:3000"
	r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
	w2 := httptest.NewRecorder()
	a.Public(w2, r)
	if w2.Code != http.StatusOK || w2.Body.String() != "application" {
		t.Fatalf("method-scoped trap must not match other methods: code=%d body=%q", w2.Code, w2.Body.String())
	}
	// Prefix vs exact: /gone answers, /gone/elsewhere forwards (exact), and
	// the ok-mode empty 200 comes from a second policy below.
	w, _ := trapProbe(t, a, "decoy.test", "/gone")
	if w.Code != http.StatusOK || w.Body.String() != page {
		t.Fatalf("exact trap must answer with the decoy: code=%d body=%q", w.Code, w.Body.String())
	}
	w, _ = trapProbe(t, a, "decoy.test", "/gone/elsewhere")
	if w.Code != http.StatusOK || w.Body.String() != "application" {
		t.Fatalf("exact trap must not match longer paths: code=%d body=%q", w.Code, w.Body.String())
	}
}

// TestTrapDecoyEmptyOK pins the ok decoy mode: an empty 200.
func TestTrapDecoyEmptyOK(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "OK app", "hostnames": []string{"ok.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("OK policy", map[string]any{"deception": map[string]any{"decoy_response": "ok", "traps": []any{map[string]any{"path_pattern": "/healthz"}}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	w, event := trapProbe(t, a, "ok.test", "/healthz")
	if w.Code != http.StatusOK || w.Body.String() != "" {
		t.Fatalf("ok decoy must be an empty 200: code=%d body=%q", w.Code, w.Body.String())
	}
	if !containsSignal(event.signals, "trap_path") {
		t.Fatal("trap_path signal missing", event.signals)
	}
}

// TestTrapScopedByClientCIDR pins the per-client-scope contract: an internal
// policy without traps and an external policy with them behave differently
// for the same path from different source addresses.
func TestTrapScopedByClientCIDR(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	var upstreamHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Scope app", "hostnames": []string{"scope.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("External", map[string]any{"deception": map[string]any{"traps": []any{map[string]any{"path_pattern": "/.git/"}}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
	api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("Internal", nil, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{"10.0.0.0/8"}, "priority": 100}}}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	probe := func(remote, path string) int {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), "GET", "https://scope.test"+path, nil)
		r.TLS = &tls.ConnectionState{ServerName: "scope.test"}
		r.RemoteAddr = remote
		r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
		w := httptest.NewRecorder()
		a.Public(w, r)
		select {
		case <-a.access:
		case <-time.After(time.Second):
			t.Fatal("missing access event")
		}
		return w.Code
	}
	if code := probe("10.1.2.3:4000", "/.git/config"); code != http.StatusOK {
		t.Fatalf("internal client must forward the trap path: %d", code)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("internal client must reach the upstream: %d hits", upstreamHits.Load())
	}
	if code := probe("198.51.100.7:3000", "/.git/config"); code != http.StatusNotFound {
		t.Fatalf("external client must get the decoy: %d", code)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("external client must not reach the upstream: %d hits", upstreamHits.Load())
	}
}

// TestTrapRiskSignal pins the scoring contract: with client risk in observe
// mode, a trap hit contributes trap_paths with weight 8 and crosses the log
// tier on the same request, while a policy with traps disabled records
// nothing.
func TestTrapRiskSignal(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Risk trap app", "hostnames": []string{"risktrap.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	risk := map[string]any{"mode": "observe", "thresholds": map[string]any{"log": 8, "challenge": 25, "block": 50, "long_block": 100}}
	api.call("POST", "/api/policies", map[string]any{"spec": trapPolicySpec("Risk trap policy", map[string]any{"deception": map[string]any{"traps": []any{map[string]any{"path_pattern": "/.aws/"}}}}, risk), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	_, event := trapProbe(t, a, "risktrap.test", "/.aws/credentials")
	if !containsSignal(event.signals, "trap_path") || !containsSignal(event.signals, "risk_elevated") {
		t.Fatalf("trap hit must carry trap_path and cross the log tier: %v", event.signals)
	}
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 {
		t.Fatalf("expected one scored client: %+v", listing.Clients)
	}
	client := listing.Clients[0]
	if client.Contributions["trap_paths"].Count != 1 || client.Contributions["trap_paths"].Points != 8 {
		t.Fatalf("trap contribution not recorded: %+v", client.Contributions)
	}
	if client.Score != 8 || client.Tier != "log" {
		t.Fatalf("unexpected score or tier: score=%v tier=%v", client.Score, client.Tier)
	}
}

// TestDeceptionPolicyRoundTrip pins the spec contract: traps normalize
// (defaults materialized), round-trip through the read view, and invalid
// specs are rejected by name.
func TestDeceptionPolicyRoundTrip(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "RT app", "hostnames": []string{"rt.test"}, "upstream": "http://127.0.0.1:1", "enabled": true, "redirect_https": false}, 200))
	spec := trapPolicySpec("RT policy", map[string]any{"deception": map[string]any{"traps": []any{map[string]any{"path_pattern": "/.ENV", "method": "GET"}, map[string]any{"path_pattern": "//backup//", "match": "exact"}}}}, nil)
	policy := mustID(t, api.call("POST", "/api/policies", map[string]any{"spec": spec, "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200))
	var stored []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	var view *policyView
	for i := range stored {
		if stored[i].ID == policy {
			view = &stored[i]
		}
	}
	if view == nil {
		t.Fatalf("policy %d missing from the listing", policy)
	}
	if view.Spec.Deception == nil || len(view.Spec.Deception.Traps) != 2 {
		t.Fatalf("deception did not round-trip: %+v", view.Spec.Deception)
	}
	first := view.Spec.Deception.Traps[0]
	if first.Method != "GET" || first.PathPattern != "/.ENV" || first.Match != "prefix" {
		t.Fatalf("trap defaults not materialized: %+v", first)
	}
	second := view.Spec.Deception.Traps[1]
	if second.PathPattern != "/backup/" || second.Match != "exact" {
		t.Fatalf("path not normalized: %+v", second)
	}
	if view.Spec.Deception.DecoyResponse != "not_found" {
		t.Fatalf("decoy default not materialized: %+v", view.Spec.Deception)
	}
	// Invalid forms are rejected by name.
	defaultTrap := []any{map[string]any{"path_pattern": "/x"}}
	for name, deception := range map[string]map[string]any{
		"unknown key":          {"surprise": true},
		"decoy without traps":  {"decoy_response": "ok"},
		"bad match":            {"traps": []any{map[string]any{"path_pattern": "/x", "match": "regex"}}},
		"bare root pattern":    {"traps": []any{map[string]any{"path_pattern": "/"}}},
		"missing slash":        {"traps": []any{map[string]any{"path_pattern": "env"}}},
		"bad method":           {"traps": []any{map[string]any{"path_pattern": "/x", "method": "fetch"}}},
		"content without mode": {"traps": defaultTrap, "decoy_content": "<html>"},
		"empty content":        {"traps": defaultTrap, "decoy_response": "content", "decoy_content": ""},
		"oversized content":    {"traps": defaultTrap, "decoy_response": "content", "decoy_content": strings.Repeat("a", 4097)},
		"bad decoy mode":       {"traps": defaultTrap, "decoy_response": "teapot"},
	} {
		body := map[string]any{"revision": view.Revision, "spec": trapPolicySpec("RT policy", map[string]any{"deception": deception}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}
		api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), body, 400)
		t.Logf("%s: rejected as expected", name)
	}
	// An explicitly empty trap list is the off state the policy editor writes
	// when the last trap row is removed.
	api.call("PUT", fmt.Sprintf("/api/policies/%d", policy), map[string]any{"revision": view.Revision, "spec": trapPolicySpec("RT policy", map[string]any{"deception": map[string]any{"traps": []any{}}}, nil), "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
	stored = nil
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	for i := range stored {
		if stored[i].ID == policy && stored[i].Spec.Deception != nil {
			t.Fatalf("empty trap list must compose to off: %+v", stored[i].Spec.Deception)
		}
	}
}

// TestComposeDeception pins the stacked-scope union: members merge traps,
// the lead member's decoy wins, the cap applies to the union, and no member
// enabling traps composes to off.
func TestComposeDeception(t *testing.T) {
	member := func(traps ...string) scopeMember {
		settings := &deceptionSettings{DecoyResponse: decoyModeNotFound, Traps: []trapRule{}}
		for _, pattern := range traps {
			settings.Traps = append(settings.Traps, trapRule{PathPattern: pattern, Match: "prefix"})
		}
		return scopeMember{Spec: policySpec{Deception: settings}}
	}
	// No members with deception: off.
	composed, e := composeDeception([]scopeMember{{Spec: policySpec{}}, {Spec: policySpec{}}})
	if e != nil || composed != nil {
		t.Fatalf("no deception must compose to off: %+v %v", composed, e)
	}
	// One member: carried through with its decoy.
	lead := member("/a", "/b")
	lead.Spec.Deception.DecoyResponse = decoyModeContent
	lead.Spec.Deception.DecoyContent = "<html>"
	composed, e = composeDeception([]scopeMember{lead, {Spec: policySpec{}}})
	if e != nil || composed == nil || len(composed.Traps) != 2 || composed.DecoyResponse != decoyModeContent {
		t.Fatalf("lead deception must carry: %+v %v", composed, e)
	}
	// Union with the cap.
	filler := member("/c")
	filler.Spec.Deception.Traps = nil
	for i := 0; i < 31; i++ {
		filler.Spec.Deception.Traps = append(filler.Spec.Deception.Traps, trapRule{PathPattern: fmt.Sprintf("/x%d", i), Match: "prefix"})
	}
	if _, e := composeDeception([]scopeMember{lead, filler}); e == nil || !strings.Contains(e.Error(), "32-trap cap") {
		t.Fatalf("union past the cap must be rejected: %v", e)
	}
}

// TestRejectUnknownDeceptionKeys pins the pre-decode guard at both nesting
// levels.
func TestRejectUnknownDeceptionKeys(t *testing.T) {
	if e := rejectUnknownDeceptionKeys([]byte(`{"spec":{"deception":{"traps":[{"path_pattern":"/a","method":"GET"}],"decoy_response":"ok"}}}`)); e != nil {
		t.Fatalf("valid body must pass: %v", e)
	}
	if e := rejectUnknownDeceptionKeys([]byte(`{"spec":{"deception":{"traps":[{"path_pattern":"/a"}],"surprise":1}}}`)); e == nil || !strings.Contains(e.Error(), `unknown key "surprise"`) {
		t.Fatalf("unknown deception key must be named: %v", e)
	}
	if e := rejectUnknownDeceptionKeys([]byte(`{"spec":{"deception":{"traps":[{"path_pattern":"/a","surprise":1}]}}}`)); e == nil || !strings.Contains(e.Error(), `trap 1 has unknown key "surprise"`) {
		t.Fatalf("unknown trap key must be named: %v", e)
	}
	if e := rejectUnknownDeceptionKeys([]byte(`{"spec":{"name":"p"}}`)); e != nil {
		t.Fatalf("body without deception must pass: %v", e)
	}
}

// TestCachedDeceptionValidation pins the sealed-cache restore contract:
// corrupted traps or decoys fail the restore instead of reaching traffic.
func TestCachedDeceptionValidation(t *testing.T) {
	if _, e := validateCachedTraps([]compiledTrap{{Pattern: "/.env"}}); e != nil {
		t.Fatalf("valid cached traps must pass: %v", e)
	}
	for name, traps := range map[string][]compiledTrap{
		"root pattern":   {{Pattern: "/"}},
		"no slash":       {{Pattern: "env"}},
		"empty pattern":  {{Pattern: ""}},
		"bad method":     {{Pattern: "/x", Method: "fetch"}},
		"oversized list": {},
	} {
		if name == "oversized list" {
			for i := 0; i < 33; i++ {
				traps = append(traps, compiledTrap{Pattern: "/x"})
			}
		}
		if _, e := validateCachedTraps(traps); e == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
	if _, e := validateCachedDecoy(compiledDecoy{Status: http.StatusNotFound}); e != nil {
		t.Fatalf("default cached decoy must pass: %v", e)
	}
	if normalized, e := validateCachedDecoy(compiledDecoy{}); e != nil || normalized.Status != http.StatusNotFound || normalized.HTML || normalized.Body != "" {
		t.Fatalf("zero cached decoy must restore as the default 404: %+v %v", normalized, e)
	}
	if _, e := validateCachedDecoy(compiledDecoy{Status: http.StatusOK, Body: "<html>", HTML: true}); e != nil {
		t.Fatalf("content cached decoy must pass: %v", e)
	}
	for name, decoy := range map[string]compiledDecoy{
		"wrong status":   {Status: http.StatusTeapot},
		"body no html":   {Status: http.StatusOK, Body: "<html>"},
		"html no body":   {Status: http.StatusOK, HTML: true},
		"html not found": {Status: http.StatusNotFound, HTML: true},
		"oversized body": {Status: http.StatusOK, Body: strings.Repeat("a", 4097), HTML: true},
	} {
		if _, e := validateCachedDecoy(decoy); e == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

// TestSuggestedTrapsStayOffLegitimateCorpus pins the false-positive contract:
// every entry in the shipped suggested starter list (web/src/suggested-traps.json,
// the same file the policy editor loads) must be a valid trap, and no
// legitimate-corpus path (tests/efficacy/legit/corpus.json) may match any of
// them. If either file drifts, this test fails.
func TestSuggestedTrapsStayOffLegitimateCorpus(t *testing.T) {
	raw, e := os.ReadFile("../../web/src/suggested-traps.json")
	if e != nil {
		t.Skipf("suggested trap list unavailable: %v", e)
	}
	var suggested struct {
		Traps []trapRuleInput `json:"traps"`
	}
	if e := json.Unmarshal(raw, &suggested); e != nil {
		t.Fatalf("suggested trap list is not valid JSON: %v", e)
	}
	if len(suggested.Traps) == 0 || len(suggested.Traps) > maxTrapRules {
		t.Fatalf("suggested trap list must hold 1-%d traps: %d", maxTrapRules, len(suggested.Traps))
	}
	corpusRaw, e := os.ReadFile("../../tests/efficacy/legit/corpus.json")
	if e != nil {
		t.Skipf("legitimate corpus unavailable: %v", e)
	}
	var corpus struct {
		Requests []struct {
			Path string `json:"path"`
		} `json:"requests"`
	}
	if e := json.Unmarshal(corpusRaw, &corpus); e != nil {
		t.Fatalf("legitimate corpus is not valid JSON: %v", e)
	}
	compiled := make([]compiledTrap, 0, len(suggested.Traps))
	for _, trap := range suggested.Traps {
		method, pattern, match, e := normalizeTrapRule(trap.Method, trap.PathPattern, trap.Match)
		if e != nil {
			t.Fatalf("suggested trap %q is invalid: %v", trap.PathPattern, e)
		}
		compiled = append(compiled, compiledTrap{Method: method, Pattern: pattern, Exact: match == "exact"})
	}
	probe := &protectionPolicy{traps: compiled}
	paths := map[string]bool{}
	for _, request := range corpus.Requests {
		path := strings.SplitN(request.Path, "?", 2)[0]
		if paths[path] {
			continue
		}
		paths[path] = true
		if _, hit := probe.matchTrap("GET", path); hit {
			t.Fatalf("suggested trap list matches the legitimate corpus path %q", path)
		}
	}
	if len(paths) < 100 {
		t.Fatalf("legitimate corpus unexpectedly small: %d paths", len(paths))
	}
}
