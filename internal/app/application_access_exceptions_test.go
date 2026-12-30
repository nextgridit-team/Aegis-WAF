package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestApplicationAccessExceptionValidation(t *testing.T) {
	t.Parallel()
	base := applicationAccessSettings{Enabled: true, ProviderID: 1, PublicOrigin: "https://app.example.test", AllowedGroups: []string{"finance"}}
	got, e := normalizeApplicationAccess(base)
	if e != nil || got.Exceptions == nil || len(got.Exceptions) != 0 {
		t.Fatalf("default exceptions not empty: %+v %v", got.Exceptions, e)
	}
	valid := base
	valid.Exceptions = []applicationAccessException{
		{Match: "prefix", Path: "/public", Methods: []string{"GET", "POST"}},
		{Match: "exact", Path: "/healthz", Methods: []string{"GET", "HEAD"}, Sources: addressSelection{ObjectIDs: []int64{1}}},
	}
	if _, e := normalizeApplicationAccess(valid); e != nil {
		t.Fatalf("valid exceptions refused: %v", e)
	}
	for _, bad := range []applicationAccessException{
		{Match: "glob", Path: "/public", Methods: []string{"GET"}},
		{Match: "prefix", Path: "", Methods: []string{"GET"}},
		{Match: "exact", Path: "/", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/public/", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/public//hook", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/public/../private", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/public.", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/public;x=y", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/public%2fhook", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/__aegis/auth/login", Methods: []string{"GET"}},
		{Match: "prefix", Path: "/__AEGIS/auth/login", Methods: []string{"GET"}},
		{Match: "prefix", Path: "public", Methods: []string{"GET"}},
		{Match: "prefix", Path: `/pub\lic`, Methods: []string{"GET"}},
		{Match: "prefix", Path: "/public", Methods: []string{}},
		{Match: "prefix", Path: "/public", Methods: []string{"get"}},
		{Match: "prefix", Path: "/public", Methods: []string{"GET", "GET"}},
		{Match: "prefix", Path: "/public", Methods: []string{"G E T"}},
		{Match: "prefix", Path: "/public", Methods: []string{"GET"}, Sources: addressSelection{ObjectIDs: []int64{0}}},
		{Match: "prefix", Path: "/public", Methods: []string{"GET"}, Sources: addressSelection{ObjectIDs: []int64{1, 1}}},
	} {
		settings := base
		settings.Exceptions = []applicationAccessException{bad}
		if _, e := normalizeApplicationAccess(settings); e == nil {
			t.Errorf("accepted invalid exception %+v", bad)
		}
	}
	many := base
	many.Exceptions = make([]applicationAccessException, maxApplicationAccessExceptions+1)
	for i := range many.Exceptions {
		many.Exceptions[i] = applicationAccessException{Match: "exact", Path: fmt.Sprintf("/health%d", i), Methods: []string{"GET"}}
	}
	if _, e := normalizeApplicationAccess(many); e == nil {
		t.Fatal("accepted too many exceptions")
	}
	prefix := compiledApplicationAccessException{Prefix: true, Path: "/public"}
	if !applicationExceptionPathOpens(prefix, "/public") || !applicationExceptionPathOpens(prefix, "/public/hook") {
		t.Fatal("prefix did not open its own path")
	}
	if applicationExceptionPathOpens(prefix, "/publicity") || applicationExceptionPathOpens(prefix, "/publicity/x") {
		t.Fatal("prefix opened a neighbouring path")
	}
	exact := compiledApplicationAccessException{Path: "/healthz"}
	if applicationExceptionPathOpens(exact, "/healthz/x") || !applicationExceptionPathOpens(exact, "/healthz") {
		t.Fatal("exact matching wrong")
	}
}

func TestApplicationAccessExceptionAgentBoundary(t *testing.T) {
	t.Parallel()
	if agentScopeFor("PUT /api/application-access/{id}") != "enforce" {
		t.Fatal("application access write no longer requires the enforce scope")
	}
	if !requiresRuleSimulation("PUT /api/application-access/{id}") {
		t.Fatal("application access write no longer requires a simulation receipt")
	}
	r := httptest.NewRequestWithContext(context.Background(), "PUT", "/api/application-access/1", nil)
	r.Pattern = "PUT /api/application-access/{id}"
	e := (&App{}).authorizeAgentInvocation(context.Background(), r, agentPrincipal{ID: 1, TightenOnly: true})
	var refusal agentRefusedError
	if !errors.As(e, &refusal) || refusal.action != "agent.tighten_refused" {
		t.Fatalf("tighten-only key could reach application access write: %v", e)
	}
}

type accessExceptionUpstream struct {
	mu     sync.Mutex
	header http.Header
	count  *atomic.Int64
}

func (u *accessExceptionUpstream) handler(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.header = r.Header.Clone()
	u.mu.Unlock()
	u.count.Add(1)
	w.WriteHeader(http.StatusOK)
	// The upstream routes on the literal path it received, the way an
	// application that does not rewrite dot segments does: only a canonical
	// open path gets the open response; any other spelling falls through to
	// its protected handler.
	body := "open path response"
	if r.URL.Path != matchPath(r.URL.Path) || r.URL.Path == "/private" {
		body = "protected content"
	}
	if _, e := io.WriteString(w, body); e != nil {
		return
	}
}

func (u *accessExceptionUpstream) lastHeader() http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.header.Clone()
}

type exceptionProbeRequest struct {
	Method, Host, Path, IP, UA string
	Headers                    map[string]string
	Cookies                    []*http.Cookie
}

func accessExceptionProbe(t *testing.T, a *App, request exceptionProbeRequest) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), request.Method, "https://"+request.Host+request.Path, nil)
	r.Host = request.Host
	r.TLS = &tls.ConnectionState{ServerName: request.Host}
	r.RemoteAddr = request.IP + ":3000"
	if request.UA == "" {
		request.UA = "Mozilla/5.0 Chrome/144"
	}
	r.Header.Set("User-Agent", request.UA)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Language", "en")
	for k, v := range request.Headers {
		r.Header.Set(k, v)
	}
	for _, cookie := range request.Cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return w, event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
	}
	return nil, accessEvent{}
}
func hasApplicationAccessExceptionSignal(event accessEvent) bool {
	for _, value := range event.signals {
		if value == "application_access_exception" {
			return true
		}
	}
	return false
}

func TestApplicationAccessExceptionsLiveAndSimulation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a, b, api, botSite, botForwarded := captchaFixture(t)
	upstreamCount := &atomic.Int64{}
	upstream := &accessExceptionUpstream{count: upstreamCount}
	upstreamServer := httptest.NewServer(http.HandlerFunc(upstream.handler))
	t.Cleanup(upstreamServer.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "Open paths app", "hostnames": []string{"open.test"}, "upstream": upstreamServer.URL,
		"enabled": true, "redirect_https": false,
	}, 200))
	literalSite := mustID(t, api.call("POST", "/api/sites", map[string]any{
		"initial_policy_id": 0, "name": "Literal paths app", "hostnames": []string{"literal.test"}, "upstream": upstreamServer.URL,
		"enabled": true, "redirect_https": false,
	}, 200))
	provider := mustID(t, api.call("POST", "/api/identity-providers", identityProviderInput{identityProviderSettings: identityProviderSettings{
		Name: "Open paths login", Type: "oidc", Enabled: true,
		OIDC: &oidcSettings{Issuer: "https://identity.example.test", ClientID: "aegis"},
	}}, 200))
	sourceObject := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Webhook sender", "value": "198.51.100.5"}, 200))
	sourceObject2 := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Webhook sender two", "value": "198.51.100.8"}, 200))
	sourceObject3 := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Webhook sender three", "value": "198.51.100.9"}, 200))
	sourceObject4 := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Metrics scraper", "value": "198.51.100.10"}, 200))
	sourceGroup := mustID(t, api.call("POST", "/api/address-groups", map[string]any{"name": "Webhook senders", "object_ids": []int64{sourceObject, sourceObject2, sourceObject3}}, 200))
	agentObject := mustID(t, api.call("POST", "/api/address-objects", map[string]string{"name": "Simulation agent", "value": "198.51.100.200"}, 200))
	p := defaultProtection()
	p.Mode, p.RequestsPerSecond, p.Burst = "block", 1, 1
	api.call("PUT", fmt.Sprintf("/api/protection-settings/%d", site), p, 200)
	rule := probeRule("query", "q", "contains", "attack")
	rule.Name = "Block attack query"
	rule.Scope.SiteID = site
	ruleID := mustID(t, api.call("POST", "/api/rules", rule, 200))
	api.call("POST", fmt.Sprintf("/api/rules/%d/activate", ruleID), map[string]any{"action": "block", "ttl_seconds": 300}, 200)
	access := applicationAccessInput{applicationAccessSettings: applicationAccessSettings{
		Enabled: true, ProviderID: provider, PublicOrigin: "https://open.test", AllowedGroups: []string{"finance"}, SessionMinutes: 30,
		Exceptions: []applicationAccessException{
			{Match: "prefix", Path: "/public", Methods: []string{"GET"}},
			{Match: "exact", Path: "/healthz", Methods: []string{"GET", "HEAD"}},
			{Match: "prefix", Path: "/webhooks", Methods: []string{"POST"}, Sources: addressSelection{GroupIDs: []int64{sourceGroup}}},
			{Match: "exact", Path: "/metrics", Methods: []string{"GET"}, Sources: addressSelection{ObjectIDs: []int64{sourceObject4}}},
		},
	}}
	api.call("PUT", fmt.Sprintf("/api/application-access/%d", site), access, 200)
	botAccess := applicationAccessInput{applicationAccessSettings: applicationAccessSettings{
		Enabled: true, ProviderID: provider, PublicOrigin: "https://bot.test", AllowedGroups: []string{"finance"}, SessionMinutes: 30,
		Exceptions: []applicationAccessException{{Match: "prefix", Path: "/public", Methods: []string{"GET"}}},
	}}
	api.call("PUT", fmt.Sprintf("/api/application-access/%d", botSite), botAccess, 200)
	literalAccess := applicationAccessInput{applicationAccessSettings: applicationAccessSettings{
		Enabled: true, ProviderID: provider, PublicOrigin: "https://literal.test", AllowedGroups: []string{"finance"}, SessionMinutes: 30,
		Exceptions: []applicationAccessException{{Match: "prefix", Path: "/public", Methods: []string{"GET"}}},
	}}
	api.call("PUT", fmt.Sprintf("/api/application-access/%d", literalSite), literalAccess, 200)
	for _, replica := range []*App{a, b} {
		if e := replica.refresh(ctx); e != nil {
			t.Fatal(e)
		}
	}

	// An open path skips only the login, logs the mark and strips identity material.
	stored, se := readApplicationAccess(ctx, a.db, site)
	if se != nil || !stored.Settings.Enabled || len(stored.Settings.Exceptions) != 4 {
		t.Fatalf("stored access wrong: %+v %v", stored, se)
	}
	route := a.active.Load().routes["open.test"]
	if route == nil || !route.site.AccessRequired {
		t.Fatalf("route access requirement not loaded: %+v", route)
	}
	w, event := accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "open.test", Path: "/public/page", IP: "198.51.100.20", UA: "", Headers: map[string]string{"X-Aegis-Identity-User": "spoofed"}, Cookies: []*http.Cookie{{Name: "app", Value: "keep"}, {Name: applicationSessionCookie, Value: "stale"}}})
	if w.Code != 200 || w.Body.String() != "open path response" || !hasApplicationAccessExceptionSignal(event) || event.responseSource == "application_auth" {
		t.Fatalf("open path did not pass with mark: %d %s signals=%v source=%s", w.Code, w.Body.String(), event.signals, event.responseSource)
	}
	header := upstream.lastHeader()
	if len(header.Values("X-Aegis-Identity-User")) != 0 || strings.Contains(header.Get("Cookie"), applicationSessionCookie) || !strings.Contains(header.Get("Cookie"), "app=keep") {
		t.Fatalf("open path forwarded identity material: %v", header)
	}
	if upstreamCount.Load() != 1 {
		t.Fatalf("open path upstream count %d", upstreamCount.Load())
	}

	// Flood limits remain active on an open path.
	for _, path := range []string{"/public/rate-one", "/public/rate-two"} {
		w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "open.test", Path: path, IP: "198.51.100.21", UA: ""})
		if path == "/public/rate-one" && w.Code != 200 {
			t.Fatalf("first open request rate limited: %d", w.Code)
		}
		if path == "/public/rate-two" && w.Code != http.StatusTooManyRequests {
			t.Fatalf("open path skipped flood limit: %d", w.Code)
		}
	}

	// Custom rules still inspect open-path requests.
	before := upstreamCount.Load()
	w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "open.test", Path: "/public/page?q=attack", IP: "198.51.100.22", UA: ""})
	if w.Code != http.StatusForbidden || upstreamCount.Load() != before {
		t.Fatalf("open path skipped rule inspection: %d", w.Code)
	}

	// Source-restricted exceptions and exact/prefix boundaries.
	w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "POST", Host: "open.test", Path: "/webhooks/hook", IP: "198.51.100.5", UA: ""})
	if w.Code != 200 {
		t.Fatalf("source-restricted open path denied: %d", w.Code)
	}
	if w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "POST", Host: "open.test", Path: "/webhooks/hook", IP: "198.51.100.6", UA: ""}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong source opened path: %d", w.Code)
	}
	if w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "open.test", Path: "/webhooks/hook", IP: "198.51.100.5", UA: ""}); w.Code != http.StatusFound {
		t.Fatalf("wrong method opened path: %d", w.Code)
	}
	if w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "open.test", Path: "/healthz", IP: "198.51.100.23", UA: ""}); w.Code != 200 {
		t.Fatalf("exact open path denied: %d", w.Code)
	}
	if w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "open.test", Path: "/healthz/x", IP: "198.51.100.24", UA: ""}); w.Code != http.StatusFound {
		t.Fatalf("exact path opened child: %d", w.Code)
	}
	if w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "open.test", Path: "/metrics", IP: "198.51.100.10", UA: ""}); w.Code != 200 {
		t.Fatalf("object-restricted open path denied: %d", w.Code)
	}
	if w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "open.test", Path: "/metrics", IP: "198.51.100.11", UA: ""}); w.Code != http.StatusFound {
		t.Fatalf("object source restriction ignored: %d", w.Code)
	}

	// Bot checks still challenge headless clients on an open path.
	before = botForwarded.Load()
	w, _ = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "bot.test", Path: "/public/page", IP: "198.51.100.25", UA: "HeadlessChrome/144"})
	if w.Code != http.StatusForbidden || botForwarded.Load() != before {
		t.Fatalf("open path skipped bot challenge: %d", w.Code)
	}
	w, event = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "bot.test", Path: "/public/page", IP: "198.51.100.26", UA: ""})
	if w.Code != 200 || botForwarded.Load() != before+1 || !hasApplicationAccessExceptionSignal(event) {
		t.Fatalf("bot app open path did not pass: %d %v", w.Code, event.signals)
	}

	// A WebSocket on a protected path still needs the login.
	before = botForwarded.Load()
	w, event = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "bot.test", Path: "/private", IP: "198.51.100.27", UA: "", Headers: map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}})
	if w.Code != http.StatusFound || botForwarded.Load() != before || hasApplicationAccessExceptionSignal(event) {
		t.Fatalf("websocket bypassed login: %d forwarded=%d", w.Code, botForwarded.Load()-before)
	}

	// Generated path spellings must never reach a protected neighbour through an exception.
	spellings := []string{
		"/private", "/private/", "/private.", "/private..", "/Private", "/%70rivate", "/private%20",
		"/private;x=y", "/./private", "//private", "/public/../private", "/public/%2e%2e/private",
		"/public/..%2fprivate", "/public%2F..%2Fprivate", "/public/%2E%2E/private", "/public/./../private",
		"/x/../private", "/publicity", "/publicity/x", "/public/../publicity", "/PUBLIC/../private",
		"/public;/../private", "/public/..", "/public/../private.", "/healthz/../private", "//publicity",
	}
	for index, spelling := range spellings {
		before = botForwarded.Load()
		ip := fmt.Sprintf("198.51.100.%d", 100+index)
		w, event = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "bot.test", Path: spelling, IP: ip, UA: ""})
		if w.Code == 200 || botForwarded.Load() != before || hasApplicationAccessExceptionSignal(event) {
			t.Fatalf("spelling %q reached protected path: status=%d forwarded=%d signals=%v", spelling, w.Code, botForwarded.Load()-before, event.signals)
		}
	}
	// Spellings whose normalized form falls inside an open path still keep the
	// login: the upstream routes on the literal path it receives, so only a
	// path already in that form may open. Before the gate checked the literal
	// path, each of these was forwarded and the upstream answered with its
	// protected content.
	openSpellings := []string{
		"/public/.", "/public/./page", "/public/page/.", "/public//page", "/public//",
		"//public/page", "//public//page", "/./public/page", "/x/../public/page",
		"/public/page/../page", "/public/page/..", "/public/./page/",
	}
	for index, spelling := range openSpellings {
		before = upstreamCount.Load()
		ip := fmt.Sprintf("198.51.190.%d", index+1)
		w, event = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "literal.test", Path: spelling, IP: ip, UA: ""})
		if w.Code == 200 || strings.Contains(w.Body.String(), "protected content") || upstreamCount.Load() != before || hasApplicationAccessExceptionSignal(event) {
			t.Fatalf("normalized-into-open spelling %q reached the literal upstream: status=%d body=%q forwarded=%d signals=%v", spelling, w.Code, w.Body.String(), upstreamCount.Load()-before, event.signals)
		}
	}
	for index, spelling := range []string{"/public/page", "/public/"} {
		before = upstreamCount.Load()
		ip := fmt.Sprintf("198.51.191.%d", index+1)
		w, event = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "literal.test", Path: spelling, IP: ip, UA: ""})
		if w.Code != 200 || w.Body.String() != "open path response" || upstreamCount.Load() != before+1 || !hasApplicationAccessExceptionSignal(event) {
			t.Fatalf("canonical open path %q did not pass: status=%d body=%q", spelling, w.Code, w.Body.String())
		}
	}

	// Override headers keep the login.
	for index, headers := range []map[string]string{
		{"X-Original-URL": "/private"},
		{"X-Rewrite-URL": "/private"},
		{"X-Original-URI": "/private"},
		{"X-HTTP-Method-Override": "POST"},
		{"X-Method-Override": "POST"},
	} {
		before = botForwarded.Load()
		w, event = accessExceptionProbe(t, a, exceptionProbeRequest{Method: "GET", Host: "bot.test", Path: "/public/page", IP: fmt.Sprintf("198.51.200.%d", index+1), UA: "", Headers: headers})
		if w.Code != http.StatusFound || botForwarded.Load() != before || hasApplicationAccessExceptionSignal(event) {
			t.Fatalf("override header %v opened exception: %d signals=%v", headers, w.Code, event.signals)
		}
	}

	// Simulation uses the same matcher as the live gate.
	var key struct {
		ID int64 `json:"id"`
	}
	api.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	if e := json.Unmarshal(api.call("POST", "/api/agent-keys", map[string]any{"name": "Exception simulator", "allowed_addresses": addressSelection{ObjectIDs: []int64{agentObject}}, "scopes": []string{"read", "enforce", "configuration"}}, 201), &key); e != nil {
		t.Fatal(e)
	}
	current, e := readApplicationAccess(ctx, a.db, site)
	if e != nil {
		t.Fatal(e)
	}
	candidate := applicationAccessInput{Revision: current.Revision, applicationAccessSettings: current.Settings}
	rawInput, e := json.Marshal(candidate)
	if e != nil {
		t.Fatal(e)
	}
	simulatePath := fmt.Sprintf("/api/application-access/%d", site)
	tests := []simulationPayload{
		{Host: "open.test", Method: "GET", Path: "/public/page", ClientIP: "198.51.100.60", Expected: "allow"},
		{Host: "open.test", Method: "GET", Path: "/publicity", ClientIP: "198.51.100.61", Expected: "block"},
		{Host: "open.test", Method: "GET", Path: "/public/../private", ClientIP: "198.51.100.62", Expected: "block"},
		{Host: "open.test", Method: "GET", Path: "/private", ClientIP: "198.51.100.63", Expected: "block"},
		{Host: "open.test", Method: "POST", Path: "/webhooks/hook", ClientIP: "198.51.100.8", Expected: "allow"},
		{Host: "open.test", Method: "POST", Path: "/webhooks/hook", ClientIP: "198.51.100.6", Expected: "block"},
		{Host: "open.test", Method: "POST", Path: "/webhooks/hook", ClientIP: "198.51.100.9", Headers: map[string]string{"X-Original-URL": "/private"}, Expected: "block"},
		{Host: "open.test", Method: "GET", Path: "/public/page", ClientIP: "198.51.100.64", Headers: map[string]string{"X-HTTP-Method-Override": "POST"}, Expected: "block"},
		{Host: "open.test", Method: "GET", Path: "/healthz/x", ClientIP: "198.51.100.65", Expected: "block"},
		{Host: "open.test", Method: "GET", Path: "/public/./page", ClientIP: "198.51.100.66", Expected: "block"},
		{Host: "open.test", Method: "GET", Path: "/x/../public/page", ClientIP: "198.51.100.67", Expected: "block"},
	}
	mux := http.NewServeMux()
	for _, register := range routeRegistrars {
		register(a, mux)
	}
	summary, e := a.simulateRuleImpact(ctx, agentPrincipal{ID: key.ID, Scopes: []string{"read", "enforce", "configuration"}}, mux, simulationInput{Method: "PUT", Path: simulatePath, Input: rawInput, TestPayloads: tests})
	if e != nil || !summary.Eligible {
		t.Fatalf("simulation failed: %v %+v", e, summary)
	}
	if len(summary.Harness) != len(tests) {
		t.Fatalf("simulation harness count %d", len(summary.Harness))
	}
	for index, result := range summary.Harness {
		if !result.Passed || result.Outcome != tests[index].Expected {
			t.Fatalf("simulation payload %d (%s %s): outcome=%s expected=%s passed=%v", index, tests[index].Method, tests[index].Path, result.Outcome, tests[index].Expected, result.Passed)
		}
		before := upstreamCount.Load()
		live, _ := accessExceptionProbe(t, a, exceptionProbeRequest{Method: tests[index].Method, Host: "open.test", Path: tests[index].Path, IP: tests[index].ClientIP, UA: "", Headers: tests[index].Headers})
		allowed := live.Code == 200 && upstreamCount.Load() == before+1
		if allowed != (result.Outcome == "allow") {
			t.Fatalf("payload %d live/simulation disagree: live=%d allowed=%v simulation=%s", index, live.Code, allowed, result.Outcome)
		}
	}
}
