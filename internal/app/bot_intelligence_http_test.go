package app

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The stage 2 bot intelligence signals (#366) run through the real request
// path here: the deferred access closure computes them, joins them to the
// access row and feeds the client risk score. The test runs against a real
// PostgreSQL database like the other request-path suites.

type botIntelSiteProbe struct {
	app    *App
	client string
}

func createBotIntelSite(t *testing.T, api testAPI, up *httptest.Server) int64 {
	t.Helper()
	p := defaultProtection()
	p.BotIntelligence = &botIntelligenceSettings{SessionBehaviour: "signal", EndpointSequences: "signal", Reputation: "signal"}
	p.ClientRisk = &clientRiskSettings{Mode: "observe", Weights: defaultClientRiskWeights(), HalfLifeS: 86400, Thresholds: defaultClientRiskThresholds(), BlockMinutes: 10, EscalationFactor: 2}
	body := map[string]any{"initial_policy_id": 0, "name": "Bot intelligence", "hostnames": []string{"botintel.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false, "protection": p}
	return mustID(t, api.call("POST", "/api/sites", body, 200))
}

func (p botIntelSiteProbe) send(t *testing.T, method, path, form string) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	var body io.Reader
	if form != "" {
		body = strings.NewReader(form)
	}
	r := httptest.NewRequestWithContext(context.Background(), method, "https://botintel.test"+path, body)
	r.TLS = &tls.ConnectionState{ServerName: "botintel.test"}
	r.RemoteAddr = p.client
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36")
	if form != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	p.app.Public(w, r)
	select {
	case event := <-p.app.access:
		return w, event
	case <-time.After(2 * time.Second):
		t.Fatal("missing access event")
	}
	return nil, accessEvent{}
}

func botSignalPresent(signals []string, want string) bool {
	for _, signal := range signals {
		if signal == want {
			return true
		}
	}
	return false
}

func TestBotIntelligenceSessionSignalsFeedClientRisk(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := createBotIntelSite(t, api, up)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	probe := botIntelSiteProbe{app: a, client: "198.51.100.7:3000"}
	w, event := probe.send(t, "POST", "/login", "user=alice&password=wrong")
	if w.Code != 200 {
		t.Fatalf("a browser-like form POST must forward, got %d", w.Code)
	}
	if !botSignalPresent(event.signals, "bot_mutation_before_read") || !botSignalPresent(event.signals, "bot_form_submit_without_load") {
		t.Fatalf("session order signals missing from the access row: %v", event.signals)
	}
	record, ok := a.riskScores.record(a.riskMAC(site, "ip", "198.51.100.7"))
	if !ok {
		t.Fatal("the client risk record is missing")
	}
	if record.counts[riskSignalSessionBehaviour] != 2 || record.points[riskSignalSessionBehaviour] != 2*botIntelSessionWeight {
		t.Fatalf("session behaviour contribution wrong: count=%d points=%d", record.counts[riskSignalSessionBehaviour], record.points[riskSignalSessionBehaviour])
	}
	// The signals fire once per session: the second POST adds nothing new.
	_, second := probe.send(t, "POST", "/login", "user=alice&password=wrong")
	if botSignalPresent(second.signals, "bot_form_submit_without_load") || botSignalPresent(second.signals, "bot_mutation_before_read") {
		t.Fatalf("session signals repeated on the second request: %v", second.signals)
	}
}

func TestBotIntelligenceEnumerationWalkSignal(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	createBotIntelSite(t, api, up)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	probe := botIntelSiteProbe{app: a, client: "198.51.100.8:3000"}
	var last accessEvent
	for i := 0; i < 8; i++ {
		path := "/orders/" + strconv.Itoa(100+i)
		_, last = probe.send(t, "GET", path, "")
		if i < 7 && botSignalPresent(last.signals, "bot_enumeration_walk") {
			t.Fatalf("the walk tripped early at step %d: %v", i+1, last.signals)
		}
	}
	if !botSignalPresent(last.signals, "bot_enumeration_walk") {
		t.Fatalf("the eighth incrementing request must report the walk: %v", last.signals)
	}
}

func TestBotIntelligenceAssetRatioNeedsSiteAssetProfile(t *testing.T) {
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	api := clientRiskAdmin(t, a)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing.css" {
			http.NotFound(w, r)
			return
		}
		if _, e := io.WriteString(w, "application"); e != nil {
			t.Errorf("upstream write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	createBotIntelSite(t, api, up)
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	pages := []string{"/", "/pricing", "/about", "/docs", "/contact"}
	// An all-inline application: a browser reading its pages records no ratio
	// signal because the application has never served a static asset.
	inline := botIntelSiteProbe{app: a, client: "198.51.100.9:3000"}
	for _, path := range pages {
		if _, event := inline.send(t, "GET", path, ""); botSignalPresent(event.signals, "bot_asset_ratio") {
			t.Fatalf("an all-inline site must not record the ratio signal on %s: %v", path, event.signals)
		}
	}
	// A stylesheet path the upstream answers 404 is not evidence the site
	// serves static assets: the profile stays unarmed and the pages still
	// record nothing.
	missing := botIntelSiteProbe{app: a, client: "198.51.100.12:3000"}
	if w, event := missing.send(t, "GET", "/missing.css", ""); w.Code != 404 || len(event.signals) != 0 {
		t.Fatalf("the missing stylesheet must forward its 404 without a signal: %d %v", w.Code, event.signals)
	}
	stillInline := botIntelSiteProbe{app: a, client: "198.51.100.13:3000"}
	for _, path := range pages {
		if _, event := stillInline.send(t, "GET", path, ""); botSignalPresent(event.signals, "bot_asset_ratio") {
			t.Fatalf("a 404 asset answer must not arm the profile on %s: %v", path, event.signals)
		}
	}
	// A stylesheet fetched by another client shows the application serves
	// static assets; a fresh browser session reading five pages trips it.
	asset := botIntelSiteProbe{app: a, client: "198.51.100.10:3000"}
	if w, event := asset.send(t, "GET", "/static/site.css", ""); w.Code != 200 || len(event.signals) != 0 {
		t.Fatalf("the stylesheet request must forward without a signal: %d %v", w.Code, event.signals)
	}
	next := botIntelSiteProbe{app: a, client: "198.51.100.11:3000"}
	var last accessEvent
	for _, path := range pages {
		_, last = next.send(t, "GET", path, "")
	}
	if !botSignalPresent(last.signals, "bot_asset_ratio") {
		t.Fatalf("the fifth page read on an asset-serving site must report the ratio: %v", last.signals)
	}
}
