package app

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestClientRiskForgiveMemoryBackend pins the memory-backend delete: the
// audit-facing view is the decayed score the operator just saw, the record is
// gone after the first forgive, and a repeat forgive finds nothing.
func TestClientRiskForgiveMemoryBackend(t *testing.T) {
	t.Parallel()
	a := &App{}
	thresholds := [4]int{10, 25, 50, 100}
	weights := [riskSignalCount]int{2, 1, 1, 8, 1}
	var counts [riskSignalCount]int
	counts[riskSignalScannerPaths] = 12
	now := time.Now()
	a.riskScores.contribute(now, riskOperation{site: 1, ip: "198.51.100.5", halfLife: time.Hour, thresholds: thresholds, weights: weights, writes: []riskWrite{{key: "k1", kind: "ip", counts: counts}}})
	view, ok := a.riskScores.forgive("k1")
	if !ok {
		t.Fatal("forgive of a live record must succeed")
	}
	if view.counts[riskSignalScannerPaths] != 12 || view.points[riskSignalScannerPaths] != 12 {
		t.Fatal("forgiven view must explain its contributions", view)
	}
	if _, ok = a.riskScores.record("k1"); ok {
		t.Fatal("forgive must delete the record")
	}
	if listing := a.riskScores.list(riskListQuery{site: 1, limit: 10}); len(listing.views) != 0 {
		t.Fatal("forgiven record must leave the listing", listing)
	}
	if _, ok = a.riskScores.forgive("k1"); ok {
		t.Fatal("repeat forgive must find nothing")
	}
	if _, ok = a.riskScores.forgive("missing"); ok {
		t.Fatal("unknown key must not forgive")
	}
}

// TestClientRiskForgiveAPI drives the stage 4 operator route end to end:
// the prior score and tier return with the response, the record is zeroed,
// the audit trail names the actor and the forgiven state, and forgiving is
// not exemption — the client re-accumulates from zero.
func TestClientRiskForgiveAPI(t *testing.T) {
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
	p.ClientRisk = &clientRiskSettings{Mode: "observe", HalfLifeS: 86400, Thresholds: &clientRiskThresholds{Log: 10, Challenge: 25, Block: 50, LongBlock: 100}}
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": "Forgive app", "hostnames": []string{"forgive.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false, "protection": p}, 200))
	if e := a.refresh(context.Background()); e != nil {
		t.Fatal(e)
	}
	probe := func(path string) (*httptest.ResponseRecorder, accessEvent) {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), "GET", "https://forgive.test"+path, nil)
		r.TLS = &tls.ConnectionState{ServerName: "forgive.test"}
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
	// Ten scanner-path probes reach the log tier, exactly like the stage 2
	// observation test.
	for i := 0; i < 10; i++ {
		if w, _ := probe("/.env"); w.Code != 200 {
			t.Fatalf("observe mode must not affect traffic: %d", w.Code)
		}
	}
	var listing struct {
		Clients []riskEvidence `json:"clients"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 || listing.Clients[0].Score != 10 || listing.Clients[0].Tier != "log" {
		t.Fatalf("unexpected record before forgive: %+v", listing.Clients)
	}
	client := listing.Clients[0]
	// Malformed and foreign ids are 404s with no existence oracle.
	api.call("POST", "/api/client-risk/!!/forgive", nil, 404)
	api.call("POST", "/api/client-risk/"+base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("ab", 32)))+"/forgive", nil, 404)
	// The forgive returns the prior state for the operator's receipt.
	var forgiven struct {
		Forgiven   bool   `json:"forgiven"`
		PriorScore int    `json:"prior_score"`
		PriorTier  string `json:"prior_tier"`
	}
	if e := json.Unmarshal(api.call("POST", "/api/client-risk/"+client.ID+"/forgive", nil, 200), &forgiven); e != nil {
		t.Fatal(e)
	}
	if !forgiven.Forgiven || forgiven.PriorScore != 10 || forgiven.PriorTier != "log" {
		t.Fatalf("unexpected forgive response: %+v", forgiven)
	}
	// The record is zeroed: the listing is empty and explain is a 404.
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 0 {
		t.Fatalf("forgiven record must leave the listing: %+v", listing.Clients)
	}
	api.call("GET", "/api/client-risk/"+client.ID, nil, 404)
	// A repeat forgive finds nothing and audits nothing further.
	api.call("POST", "/api/client-risk/"+client.ID+"/forgive", nil, 404)
	// The audit trail names the actor, the record and the prior state.
	var auditPage struct {
		Rows []map[string]any `json:"rows"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/audit?action=risk.client_forgiven", nil, 200), &auditPage); e != nil {
		t.Fatal(e)
	}
	if len(auditPage.Rows) != 1 {
		t.Fatalf("expected exactly one forgive audit row: %+v", auditPage.Rows)
	}
	row := auditPage.Rows[0]
	if row["actor"] != "admin" || row["action"] != "risk.client_forgiven" {
		t.Fatalf("unexpected audit row: %+v", row)
	}
	resource := fmt.Sprintf("%v", row["resource"])
	if !strings.Contains(resource, client.ID) || !strings.Contains(resource, "prior_score=10") || !strings.Contains(resource, "prior_tier=log") {
		t.Fatalf("audit row must carry the record id and prior state: %q", resource)
	}
	// Forgiving is not exemption: the client re-accumulates from zero, and
	// one more probe stays below the tier.
	w, event := probe("/.env")
	if w.Code != 200 || containsSignal(event.signals, "risk_elevated") {
		t.Fatalf("re-accumulation must start from zero: %d %v", w.Code, event.signals)
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/client-risk?site_id=%d", site), nil, 200), &listing); e != nil {
		t.Fatal(e)
	}
	if len(listing.Clients) != 1 || listing.Clients[0].Score != 1 || listing.Clients[0].Tier != "none" {
		t.Fatalf("re-accumulation must restart at one point: %+v", listing.Clients)
	}
}
