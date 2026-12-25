package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Stage 3 enforcement (issue #210, design part 4): the tier ladder on the
// request path. Weight-1 scanner paths make the probe index the score: probe
// 10 crosses the log tier, 25 the challenge tier, 50 the block tier, each
// acted on by the request that crosses it.

// riskEnforceSiteSpec carries what one enforcement test site varies; the
// default boundaries are pinned by TestClientRiskEnforceBlocksAtThreshold,
// and the TLS-backed tests run against lowered thresholds to keep the
// parallel suite's load bounded (weight-1 scanner probes: probe n scores n).
type riskEnforceSiteSpec struct {
	host       string
	mode       string
	challenge  bool
	certID     int64
	thresholds clientRiskThresholds
}

func riskEnforceSite(t *testing.T, api testAPI, up *httptest.Server, spec riskEnforceSiteSpec) {
	t.Helper()
	p := defaultProtection()
	p.ClientRisk = &clientRiskSettings{Mode: spec.mode, HalfLifeS: 86400, Thresholds: &spec.thresholds}
	if spec.challenge {
		p.BotChallenge = botChallengeSettings{Enabled: true, Threshold: 100, ClearanceMinutes: 30, RequestsPerSecond: 10, Burst: 20}
		p.BotMode = "block"
	}
	body := map[string]any{"initial_policy_id": 0, "name": "Risk enforce " + spec.host, "hostnames": []string{spec.host}, "upstream": up.URL, "enabled": true, "redirect_https": false, "protection": p}
	if spec.certID > 0 {
		body["certificate_id"] = spec.certID
	}
	mustID(t, api.call("POST", "/api/sites", body, 200))
}

func TestClientRiskEnforceBlocksAtThreshold(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	riskEnforceSite(t, api, up, riskEnforceSiteSpec{host: "enforce.test", mode: "enforce", thresholds: clientRiskThresholds{Log: 10, Challenge: 25, Block: 50, LongBlock: 100}})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	probe := func(path string) (*httptest.ResponseRecorder, accessEvent) {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), "GET", "https://enforce.test"+path, nil)
		r.TLS = &tls.ConnectionState{ServerName: "enforce.test"}
		r.RemoteAddr = "198.51.100.7:3000"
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
	// Below the log tier: forwarded, no risk signal.
	for i := 0; i < 9; i++ {
		w, _ := probe("/.env")
		if w.Code != 200 || !strings.Contains(w.Body.String(), "application") {
			t.Fatalf("probe %d must forward, got %d", i+1, w.Code)
		}
	}
	// The tenth probe crosses the log tier: still forwarded (no traffic
	// effect), risk_elevated on the row.
	w, event := probe("/.env")
	if w.Code != 200 {
		t.Fatalf("log tier must not affect traffic, got %d", w.Code)
	}
	if !signalIn(event.signals, "risk_elevated") {
		t.Fatalf("log tier must signal risk_elevated, got: %v", event.signals)
	}
	// Probes 11-24: below the challenge tier, forwarded with the log signal.
	for i := 0; i < 14; i++ {
		w, _ = probe("/.env")
		if w.Code != 200 {
			t.Fatalf("below the challenge tier must forward, got %d at probe %d", w.Code, 11+i)
		}
	}
	// The twenty-fifth probe crosses the challenge tier: challenges are off
	// for this site, so the tier degrades to the log behavior — forwarded,
	// risk_challenge on the row.
	w, event = probe("/.env")
	if w.Code != 200 {
		t.Fatalf("challenge tier with challenges off must degrade to log, got %d", w.Code)
	}
	if !signalIn(event.signals, "risk_challenge") {
		t.Fatalf("challenge tier must signal risk_challenge, got: %v", event.signals)
	}
	// Probes 26-49: forwarded (the challenge tier never blocks).
	for i := 0; i < 24; i++ {
		w, _ = probe("/.env")
		if w.Code != 200 {
			t.Fatalf("the challenge tier must never block, got %d at probe %d", w.Code, 26+i)
		}
	}
	// The fiftieth probe crosses the block tier: 429 with the remaining
	// seconds, risk_block on the row.
	w, event = probe("/.env")
	if w.Code != 429 {
		t.Fatalf("block tier must answer 429, got %d", w.Code)
	}
	if !signalIn(event.signals, "risk_block") {
		t.Fatalf("block tier must signal risk_block, got: %v", event.signals)
	}
	retry, e := time.ParseDuration(w.Header().Get("Retry-After") + "s")
	if e != nil || retry <= 0 || retry > 10*time.Minute {
		t.Fatalf("Retry-After must carry the block's remaining seconds, got %q (%v)", w.Header().Get("Retry-After"), e)
	}
	// The standing block serves the next request too.
	w, _ = probe("/legit")
	if w.Code != 429 {
		t.Fatalf("a standing block must hold, got %d", w.Code)
	}
	// The memory backend's evidence carries the block's end (the record's
	// view, not just the shared backend's hash).
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", mustSiteID(t, api, "Risk enforce enforce.test")), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) == 0 || listing.Clients[0].BlockedUntil == nil {
		t.Fatalf("the evidence object must carry blocked_until, got: %+v", listing.Clients)
	}
}

func TestClientRiskEnforceChallengeRoutesThroughBotFlow(t *testing.T) {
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
	chain, key := testCertificate(t, []string{"enforce-ch.test"}, 301, now.Add(-time.Hour), now.Add(24*time.Hour))
	certID := mustID(t, api.call("POST", "/api/certificates", map[string]string{"name": "Enforce TLS", "chain_pem": chain, "private_key_pem": key}, 200))
	riskEnforceSite(t, api, up, riskEnforceSiteSpec{host: "enforce-ch.test", mode: "enforce", challenge: true, certID: certID, thresholds: clientRiskThresholds{Log: 2, Challenge: 3, Block: 8, LongBlock: 100}})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	server, base := fingerprintTLSServer(t, a)
	t.Cleanup(server.Close)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "enforce-ch.test"}}, Timeout: 60 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	// get closes the response inside the helper and reports the status with
	// whether the challenge set its pending cookie.
	get := func(path string) (int, bool) {
		t.Helper()
		r, e := http.NewRequestWithContext(context.Background(), "GET", base+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Host = "enforce-ch.test"
		r.Header.Set("Accept", "text/html")
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		challenged := res.Header.Get("Set-Cookie") != ""
		if e := res.Body.Close(); e != nil {
			t.Fatal(e)
		}
		return res.StatusCode, challenged
	}
	for i := 0; i < 2; i++ {
		status, _ := get("/.env")
		if status != 200 {
			t.Fatalf("probe %d must forward below the challenge tier, got %d", i+1, status)
		}
	}
	// The third probe crosses the challenge tier and routes through the
	// bot-challenge flow: the same interstitial (a pending cookie is set),
	// never a block.
	status, challenged := get("/.env")
	if status != 403 {
		t.Fatalf("challenge tier must serve the challenge, got %d", status)
	}
	if !challenged {
		t.Fatal("the challenge must set its pending cookie (the standard bot flow)")
	}
	// The challenge tier never blocks outright: sustained scanning stays at
	// the interstitial until the record itself crosses the block tier. This
	// loop's client carries no pending cookie, so it pins the weight-1
	// escalation alone; the failed-challenge reissue's weight-8 contribution
	// is pinned separately by TestClientRiskEnforceChallengeFailureBlocks.
	// Every answer before the block is the challenge (403), never a plain
	// block.
	blocked := false
	for i := 0; i < 20 && !blocked; i++ {
		status, _ = get("/.env")
		switch status {
		case 403:
			continue
		case 429:
			blocked = true
		default:
			t.Fatalf("probe %d: the challenge tier must keep serving the challenge, got %d", 4+i, status)
		}
	}
	if !blocked {
		t.Fatal("sustained scanning must reach the block tier")
	}
}

// The challenge-failure contribution (weight 8) must land in enforce mode
// too: the block threshold below is reachable only through it — three scanner
// probes stand the record at 3, the failed-challenge reissue's deferred
// update carries it to 12, and the next request acts on the raised record.
// Weight-1 contributions alone would need eleven probes to block.
func TestClientRiskEnforceChallengeFailureBlocks(t *testing.T) {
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
	chain, key := testCertificate(t, []string{"enforce-cf.test"}, 301, now.Add(-time.Hour), now.Add(24*time.Hour))
	certID := mustID(t, api.call("POST", "/api/certificates", map[string]string{"name": "Enforce CF TLS", "chain_pem": chain, "private_key_pem": key}, 200))
	riskEnforceSite(t, api, up, riskEnforceSiteSpec{host: "enforce-cf.test", mode: "enforce", challenge: true, certID: certID, thresholds: clientRiskThresholds{Log: 2, Challenge: 3, Block: 11, LongBlock: 100}})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	server, base := fingerprintTLSServer(t, a)
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	// A browser-like client: it carries the pending cookie back on the
	// reissue, which is what attributes the dead challenge to the record.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "enforce-cf.test"}}, Timeout: 60 * time.Second, Jar: jar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	get := func(path string) (int, bool) {
		t.Helper()
		r, e := http.NewRequestWithContext(context.Background(), "GET", base+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Host = "enforce-cf.test"
		r.Header.Set("Accept", "text/html")
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		challenged := res.Header.Get("Set-Cookie") != ""
		if e := res.Body.Close(); e != nil {
			t.Fatal(e)
		}
		return res.StatusCode, challenged
	}
	for i := 0; i < 2; i++ {
		if status, _ := get("/.env"); status != 200 {
			t.Fatalf("probe %d must forward below the challenge tier, got %d", i+1, status)
		}
	}
	// The third probe crosses the challenge tier: the interstitial, with the
	// pending cookie in the jar.
	status, challenged := get("/.env")
	if status != 403 || !challenged {
		t.Fatalf("challenge tier must serve the challenge and set its cookie, got %d challenged=%v", status, challenged)
	}
	// Kill the challenge the cookie names — the natural death (expired
	// unused), so the reissue carries a validly signed cookie whose
	// challenge row is gone.
	if _, e := a.db.Exec(context.Background(), "UPDATE bot_challenges SET expires_at = now() - interval '1 second'"); e != nil {
		t.Fatal(e)
	}
	// The reissue: request-time the record reads 3+1=4, below the block
	// threshold, so the challenge is re-served (403, a fresh cookie) — the
	// deferred update then attributes the failed challenge (weight 8) and
	// the record stands at 12.
	if status, _ = get("/.env"); status != 403 {
		t.Fatalf("the failed-challenge reissue must re-serve the challenge, got %d", status)
	}
	// The next request acts on the raised record: 12+1 crosses the block
	// threshold (11) — only reachable through the weight-8 contribution.
	if status, _ = get("/.env"); status != 429 {
		t.Fatalf("the failed-challenge contribution must carry the record to the block tier, got %d", status)
	}
}

func TestClientRiskEnforceFailClosed503(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(up.Close)
	riskEnforceSite(t, api, up, riskEnforceSiteSpec{host: "enforce-dead.test", mode: "enforce", thresholds: clientRiskThresholds{Log: 10, Challenge: 25, Block: 50, LongBlock: 100}})
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	// A shared backend that cannot be reached: the tier cannot be evaluated,
	// so the request fails closed (503), mirroring the bot layer's
	// state-unavailable precedent.
	dead := &sharedRateState{stored: storedRateState{Settings: rateStateSettings{Backend: "redis", Address: "127.0.0.1:1", TimeoutMS: 50}}}
	r := httptest.NewRequestWithContext(context.WithValue(context.Background(), rateStateKey{}, dead), "GET", "https://enforce-dead.test/.env", nil)
	r.TLS = &tls.ConnectionState{ServerName: "enforce-dead.test"}
	r.RemoteAddr = "198.51.100.7:3000"
	w := httptest.NewRecorder()
	a.Public(w, r)
	if w.Code != 503 {
		t.Fatalf("an unevaluable risk state must fail closed, got %d", w.Code)
	}
}

func TestClientRiskEnforceNATSeparation(t *testing.T) {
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
	chain, key := testCertificate(t, []string{"enforce-nat.test"}, 301, now.Add(-time.Hour), now.Add(24*time.Hour))
	certID := mustID(t, api.call("POST", "/api/certificates", map[string]string{"name": "NAT TLS", "chain_pem": chain, "private_key_pem": key}, 200))
	p := defaultProtection()
	p.ClientFingerprinting = true
	p.ClientRisk = &clientRiskSettings{Mode: "enforce", HalfLifeS: 86400, Thresholds: &clientRiskThresholds{Log: 2, Challenge: 3, Block: 5, LongBlock: 100}}
	mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "NAT", "hostnames": []string{"enforce-nat.test"}, "upstream": up.URL, "certificate_id": certID, "enabled": true, "redirect_https": false, "protection": p}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	server, base := fingerprintTLSServer(t, a)
	t.Cleanup(server.Close)
	// Two clients behind the same egress (the TLS server sees one address):
	// their ClientHellos fingerprint differently, so the scanner's record is
	// not the benign client's.
	scanner := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "enforce-nat.test", MaxVersion: tls.VersionTLS12}}, Timeout: 60 * time.Second}
	benign := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "enforce-nat.test", MinVersion: tls.VersionTLS13}}, Timeout: 60 * time.Second}
	t.Cleanup(scanner.CloseIdleConnections)
	t.Cleanup(benign.CloseIdleConnections)
	scannerProbe := func() int {
		r, e := http.NewRequestWithContext(context.Background(), "GET", base+"/.env", nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Host = "enforce-nat.test"
		res, e := scanner.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		if e := res.Body.Close(); e != nil {
			t.Fatal(e)
		}
		return res.StatusCode
	}
	benignGet := func() int {
		r, e := http.NewRequestWithContext(context.Background(), "GET", base+"/index.html", nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Host = "enforce-nat.test"
		res, e := benign.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		if e := res.Body.Close(); e != nil {
			t.Fatal(e)
		}
		return res.StatusCode
	}
	if code := benignGet(); code != 200 {
		t.Fatalf("the benign client must start forwarded, got %d", code)
	}
	for i := 0; i < 5; i++ {
		code := scannerProbe()
		if i >= 4 && code != 429 {
			t.Fatalf("the scanner must reach the block tier, got %d at probe %d", code, i+1)
		}
	}
	if code := scannerProbe(); code != 429 {
		t.Fatalf("the scanner must stay blocked, got %d", code)
	}
	// The benign fingerprint behind the same egress is untouched.
	for i := 0; i < 3; i++ {
		if code := benignGet(); code != 200 {
			t.Fatalf("the benign fingerprint must not inherit the scanner's tier, got %d", code)
		}
	}
	// The shared egress's IP record exists alongside (observed at score 50,
	// enforced at the block tier when evaluated — but the benign requests
	// above evaluated their own fingerprint records, never the IP's).
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", mustSiteID(t, api, "NAT")), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	kinds := map[string]int{}
	for _, record := range listing.Clients {
		kinds[record.IdentityKind]++
	}
	if kinds["fingerprint"] < 2 {
		t.Fatalf("expected both fingerprints scored, got: %+v", listing.Clients)
	}
}

func signalIn(signals []string, want string) bool {
	for _, signal := range signals {
		if signal == want {
			return true
		}
	}
	return false
}

func mustSiteID(t *testing.T, api testAPI, name string) int64 {
	t.Helper()
	var sites []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/sites", nil, 200), &sites); e != nil {
		t.Fatal(e)
	}
	for _, site := range sites {
		if site.Name == name {
			return site.ID
		}
	}
	t.Fatalf("site %q not found", name)
	return 0
}
