package app

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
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
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"name": "Trap app", "hostnames": []string{"trap.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false}, 200))
	spec := map[string]any{"name": "Trap policy", "mode": "observe", "groups": []any{}, "flood_enabled": false, "requests_per_second": 20, "burst": 60, "site_requests_per_second": 1000, "site_burst": 2000, "deception": map[string]any{"traps": []any{map[string]any{"path_pattern": "/.env"}}}}
	api.call("POST", "/api/policies", map[string]any{"spec": spec, "applications": []any{map[string]any{"site_id": site, "source_cidrs": []any{}, "priority": 1000}}}, 200)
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
