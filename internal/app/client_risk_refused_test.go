package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Risk scoring of refused requests (issue #1175): enforce mode used to skip
// every request an earlier stage refused, so a client sending refused attacks
// never accumulated a score. These tests pin the deferred request-time
// contributions, the block tier they reach, the single-false-positive bound,
// observe/enforce parity and the standing-block exclusions.

const riskRefusedUpstreamBody = "application"

type riskRefusedSiteOptions struct {
	host       string
	riskMode   string
	thresholds *clientRiskThresholds
	mutate     func(*policySpecInput)
}

func riskRefusedUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, riskRefusedUpstreamBody); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	return up
}

func createRiskRefusedSite(t *testing.T, api testAPI, up *httptest.Server, opts riskRefusedSiteOptions) int64 {
	t.Helper()
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Risk refused " + opts.host, "hostnames": []string{opts.host}, "upstream": up.URL, "enabled": true, "redirect_https": false, "protection": defaultProtection()}, 200))
	spec := policySpecInput{Name: "Risk refused " + opts.host, Mode: "block", FloodEnabled: true, RequestsPerSecond: 10000, Burst: 10000, SiteRequestsPerSecond: 100000, SiteBurst: 100000, Groups: []policyGroupInput{}, ClientRisk: &clientRiskSettings{Mode: opts.riskMode, HalfLifeS: 86400, Thresholds: opts.thresholds}}
	if opts.mutate != nil {
		opts.mutate(&spec)
	}
	mustID(t, api.call("POST", "/api/policies", policyInput{Spec: spec, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}, 200))
	return site
}

// riskRefusedCaller bundles the test and replica so a request helper stays
// within the argument limit while each test keeps its own replica.
type riskRefusedCaller struct {
	t *testing.T
	a *App
}

func (c riskRefusedCaller) request(method, host, path, remote string) (*httptest.ResponseRecorder, accessEvent) {
	c.t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, "https://"+host+path, nil)
	r.TLS = &tls.ConnectionState{ServerName: host}
	r.RemoteAddr = remote
	r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/144")
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	c.a.Public(w, r)
	select {
	case event := <-c.a.access:
		return w, event
	case <-time.After(time.Second):
		c.t.Fatal("missing access event")
	}
	return nil, accessEvent{}
}

func fetchRiskEvidence(t *testing.T, api testAPI, site int64, ip string) (riskEvidence, bool) {
	t.Helper()
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	for _, client := range listing.Clients {
		if client.ClientIP == ip {
			return client, true
		}
	}
	return riskEvidence{}, false
}

func riskManagedBlockSpec(t *testing.T) func(*policySpecInput) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	return func(spec *policySpecInput) {
		spec.ManagedSignatures = managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, Exclusions: []int{}}
	}
}

// TestClientRiskRequestCountsIncludesRequestSignals pins the request-time
// subset the deferred enforce update reuses: managed hits (counted per rule),
// the scanner path, rate denials, trap/robots signals and canary trips, while
// application-wide rate and response-only signals stay out.
func TestClientRiskRequestCountsIncludesRequestSignals(t *testing.T) {
	counts := clientRiskRequestCounts("/.env", 2, []string{"client_rate", "endpoint_rate", "fingerprint_rate", "application_rate", "trap_path", "robots_ignored", "canary_trip:7", "canary_trip:8"})
	if counts[riskSignalManagedRuleHits] != 2 || counts[riskSignalScannerPaths] != 1 || counts[riskSignalRateDenials] != 3 || counts[riskSignalTrapPaths] != 1 || counts[riskSignalRobotsIgnored] != 1 || counts[riskSignalCanaryTrips] != 2 {
		t.Fatalf("request-time contribution subset wrong: %v", counts)
	}
	if counts[riskSignalUpstream4xx] != 0 || counts[riskSignalChallengeFailures] != 0 {
		t.Fatalf("response-time signals must stay out of the request subset: %v", counts)
	}
}

// TestClientRiskEnforceCountsRefusedManagedAttacks drives the issue's main
// scenario: repeated requests refused by managed signatures build the client's
// score to the block tier, then an ordinary request from that client receives
// 429 with Retry-After while another client is unaffected. Every refused
// attack must keep its original 403 refusal.
func TestClientRiskEnforceCountsRefusedManagedAttacks(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	caller := riskRefusedCaller{t: t, a: a}
	up := riskRefusedUpstream(t)
	site := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-refused.test", riskMode: "enforce", mutate: riskManagedBlockSpec(t)})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	const attacker = "198.51.100.20:3000"
	const other = "198.51.100.21:3000"
	attack := "/search?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	hits := 0
	for i := 0; i < 60 && hits*2 < 50; i++ {
		w, event := caller.request("GET", "risk-refused.test", attack, attacker)
		if w.Code != http.StatusForbidden {
			t.Fatalf("refused attack %d must keep its 403 refusal, got %d", i+1, w.Code)
		}
		if len(event.managed.RuleIDs) == 0 {
			t.Fatalf("attack %d was refused without managed attribution: %+v", i+1, event.managed)
		}
		hits += len(event.managed.RuleIDs)
	}
	if hits*2 < 50 {
		t.Fatalf("refused attacks accumulated only %d managed hits, below the default block threshold", hits)
	}
	evidence, found := fetchRiskEvidence(t, api, site, "198.51.100.20")
	if !found || evidence.Score < 50 {
		t.Fatalf("refused attacks must build the client score to the block tier, got: %+v found=%v", evidence, found)
	}
	if evidence.Contributions["managed_rule_hits"].Count != hits {
		t.Fatalf("managed hits not counted once per refused request: got %+v want %d", evidence.Contributions, hits)
	}
	w, event := caller.request("GET", "risk-refused.test", "/", attacker)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("the ordinary request after the refusals must be blocked with 429, got %d", w.Code)
	}
	if !signalIn(event.signals, "risk_block") {
		t.Fatalf("blocked ordinary request must signal risk_block, got: %v", event.signals)
	}
	retry, e := time.ParseDuration(w.Header().Get("Retry-After") + "s")
	if e != nil || retry <= 0 || retry > 10*time.Minute {
		t.Fatalf("Retry-After must carry the block's remaining seconds, got %q (%v)", w.Header().Get("Retry-After"), e)
	}
	w, event = caller.request("GET", "risk-refused.test", "/", other)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), riskRefusedUpstreamBody) {
		t.Fatalf("a different client must not be affected, got %d", w.Code)
	}
	if signalIn(event.signals, "risk_block") {
		t.Fatalf("a different client must not carry the attacker's block: %v", event.signals)
	}
}

// TestClientRiskEnforceSingleFalsePositiveDoesNotBlock pins the default
// calibration: one refused request (a single false positive by managed
// signatures) stays well below the default block threshold, so the client's
// next ordinary request passes.
func TestClientRiskEnforceSingleFalsePositiveDoesNotBlock(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	caller := riskRefusedCaller{t: t, a: a}
	up := riskRefusedUpstream(t)
	site := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-fp.test", riskMode: "enforce", mutate: riskManagedBlockSpec(t)})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	const client = "198.51.100.30:3000"
	attack := "/search?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	if w, _ := caller.request("GET", "risk-fp.test", attack, client); w.Code != http.StatusForbidden {
		t.Fatalf("the false-positive request must be refused by the managed rule, got %d", w.Code)
	}
	evidence, found := fetchRiskEvidence(t, api, site, "198.51.100.30")
	if !found || evidence.Score >= 50 || evidence.Tier == "block" || evidence.Tier == "long_block" {
		t.Fatalf("one refused request must not reach the default block tier: %+v found=%v", evidence, found)
	}
	if w, _ := caller.request("GET", "risk-fp.test", "/", client); w.Code != http.StatusOK {
		t.Fatalf("the next ordinary request after one false positive must pass, got %d", w.Code)
	}
}

// TestClientRiskObserveAndEnforceScoresMatch pins the parity contract: the
// same refused managed attacks plus a scanner path give observe and enforce
// the same score and contribution counts.
func TestClientRiskObserveAndEnforceScoresMatch(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	caller := riskRefusedCaller{t: t, a: a}
	up := riskRefusedUpstream(t)
	observeSite := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-parity-observe.test", riskMode: "observe", mutate: riskManagedBlockSpec(t)})
	enforceSite := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-parity-enforce.test", riskMode: "enforce", mutate: riskManagedBlockSpec(t)})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	attack := "/.env?q=" + url.QueryEscape("1' UNION SELECT password FROM users --")
	for i, target := range []struct {
		host string
		ip   string
	}{{"risk-parity-observe.test", "198.51.100.40"}, {"risk-parity-enforce.test", "198.51.100.41"}} {
		for n := 0; n < 2; n++ {
			w, _ := caller.request("GET", target.host, attack, target.ip+":3000")
			if w.Code != http.StatusForbidden {
				t.Fatalf("site %d refused attack %d must answer 403, got %d", i, n+1, w.Code)
			}
		}
	}
	observed, observeFound := fetchRiskEvidence(t, api, observeSite, "198.51.100.40")
	enforced, enforceFound := fetchRiskEvidence(t, api, enforceSite, "198.51.100.41")
	if !observeFound || !enforceFound {
		t.Fatalf("both modes must record the refused client: observe=%v enforce=%v", observeFound, enforceFound)
	}
	if observed.Score != enforced.Score || observed.Score == 0 {
		t.Fatalf("observe and enforce scores must match for the same refused traffic: observe=%d enforce=%d", observed.Score, enforced.Score)
	}
	for _, name := range []string{"managed_rule_hits", "scanner_paths"} {
		if observed.Contributions[name] != enforced.Contributions[name] {
			t.Fatalf("%s contributions must match: observe=%+v enforce=%+v", name, observed.Contributions[name], enforced.Contributions[name])
		}
	}
	if observed.Contributions["scanner_paths"].Count == 0 || observed.Contributions["managed_rule_hits"].Count == 0 {
		t.Fatalf("the refused path must carry both scanner and managed contributions: %+v", observed.Contributions)
	}
}

// TestClientRiskEnforceCountsRefusedRateDenials pins the rate-denial
// contribution on refused requests: the endpoint budget refuses the probes,
// their deferred updates build the score, and an unthrottled path then hits
// the risk block tier.
func TestClientRiskEnforceCountsRefusedRateDenials(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	caller := riskRefusedCaller{t: t, a: a}
	up := riskRefusedUpstream(t)
	site := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-rate.test", riskMode: "enforce", mutate: func(spec *policySpecInput) {
		spec.EndpointRates = []endpointRateRuleInput{{PathPattern: "/limited", Match: "exact", RequestsPerSecond: 1, Burst: 1, Scope: "per-client"}}
	}})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	const client = "198.51.100.50:3000"
	if w, _ := caller.request("GET", "risk-rate.test", "/limited", client); w.Code != http.StatusOK {
		t.Fatalf("the first request consumes the endpoint token and must pass, got %d", w.Code)
	}
	for i := 0; i < 50; i++ {
		w, event := caller.request("GET", "risk-rate.test", "/limited", client)
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("rate-denied request %d must answer 429, got %d", i+1, w.Code)
		}
		if !signalIn(event.signals, "endpoint_rate") {
			t.Fatalf("rate-denied request %d must signal endpoint_rate, got: %v", i+1, event.signals)
		}
	}
	evidence, found := fetchRiskEvidence(t, api, site, "198.51.100.50")
	if !found || evidence.Score < 50 || evidence.Contributions["rate_denials"].Count != 50 {
		t.Fatalf("refused rate denials must build the score to the block tier: %+v found=%v", evidence, found)
	}
	w, event := caller.request("GET", "risk-rate.test", "/ordinary", client)
	if w.Code != http.StatusTooManyRequests || !signalIn(event.signals, "risk_block") {
		t.Fatalf("the next unthrottled request must hit the risk block tier, got %d signals=%v", w.Code, event.signals)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("risk block must carry Retry-After")
	}
}

// TestClientRiskEnforceCountsRefusedScannerPaths pins the scanner-path
// contribution on requests refused by the native method allowlist: ten refused
// GETs for a sensitive path reach the lowered block tier, then the allowed
// method hits it.
func TestClientRiskEnforceCountsRefusedScannerPaths(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	caller := riskRefusedCaller{t: t, a: a}
	up := riskRefusedUpstream(t)
	thresholds := &clientRiskThresholds{Log: 5, Challenge: 6, Block: 10, LongBlock: 100}
	site := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-scanner.test", riskMode: "enforce", thresholds: thresholds, mutate: func(spec *policySpecInput) {
		spec.ManagedSignatures = managedSignatureOptions{AllowedMethods: []string{"POST"}}
	}})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	const client = "198.51.100.60:3000"
	for i := 0; i < 10; i++ {
		w, event := caller.request("GET", "risk-scanner.test", "/.env", client)
		if w.Code != http.StatusForbidden || !signalIn(event.signals, "method_not_allowed") {
			t.Fatalf("refused scanner probe %d must be a method refusal, got %d signals=%v", i+1, w.Code, event.signals)
		}
	}
	evidence, found := fetchRiskEvidence(t, api, site, "198.51.100.60")
	if !found || evidence.Score < 10 || evidence.Contributions["scanner_paths"].Count != 10 {
		t.Fatalf("refused scanner paths must build the score to the block tier: %+v found=%v", evidence, found)
	}
	w, event := caller.request("POST", "risk-scanner.test", "/", client)
	if w.Code != http.StatusTooManyRequests || !signalIn(event.signals, "risk_block") {
		t.Fatalf("the allowed request after the refused probes must hit the risk block tier, got %d signals=%v", w.Code, event.signals)
	}
}

// TestClientRiskExcludesStandingBlockRefusals pins the exclusion: requests
// refused by an address-list block or the temporary-block overlay contribute
// nothing in either mode, so a standing block cannot feed itself.
func TestClientRiskExcludesStandingBlockRefusals(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	caller := riskRefusedCaller{t: t, a: a}
	up := riskRefusedUpstream(t)
	networkEnforce := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-net-enforce.test", riskMode: "enforce", mutate: func(spec *policySpecInput) {
		spec.NetworkAccess = networkAccessSettings{BlockCIDRs: []string{"198.51.100.80/32"}}
	}})
	networkObserve := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-net-observe.test", riskMode: "observe", mutate: func(spec *policySpecInput) {
		spec.NetworkAccess = networkAccessSettings{BlockCIDRs: []string{"198.51.100.81/32"}}
	}})
	tempSite := createRiskRefusedSite(t, api, up, riskRefusedSiteOptions{host: "risk-temp.test", riskMode: "enforce"})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	mustID(t, api.call("POST", "/api/temporary-blocks", map[string]any{"site_id": tempSite, "path_prefix": "/.env", "ttl_seconds": 600, "reason": "standing test block"}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	for _, target := range []struct {
		host, ip string
		site     int64
	}{
		{"risk-net-enforce.test", "198.51.100.80", networkEnforce},
		{"risk-net-observe.test", "198.51.100.81", networkObserve},
		{"risk-temp.test", "198.51.100.82", tempSite},
	} {
		for i := 0; i < 3; i++ {
			w, _ := caller.request("GET", target.host, "/.env", target.ip+":3000")
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s request %d must be refused by the standing block, got %d", target.host, i+1, w.Code)
			}
		}
		if evidence, found := fetchRiskEvidence(t, api, target.site, target.ip); found && (evidence.Score != 0 || evidence.Contributions["scanner_paths"].Count != 0) {
			t.Fatalf("%s standing-block refusal must not be scored: %+v", target.host, evidence)
		}
	}
}
