package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLiveSourceNetworkClassification(t *testing.T) {
	for _, test := range []struct {
		name, peer, locationSource, want string
	}{
		{"private ipv4", "10.1.2.3", "", liveSourceLAN},
		{"private 172 network", "172.16.5.4", "", liveSourceLAN},
		{"private 192 network", "192.168.1.9", "", liveSourceLAN},
		{"ipv4 mapped private", "::ffff:192.168.1.9", "", liveSourceLAN},
		{"ipv6 unique local", "fd12:3456:789a::1", "", liveSourceLAN},
		{"ipv4 loopback", "127.0.0.1", "", liveSourceLAN},
		{"ipv6 loopback", "::1", "", liveSourceLAN},
		{"ipv4 link-local", "169.254.10.2", "", liveSourceLAN},
		{"ipv6 link-local", "fe80::1", "", liveSourceLAN},
		{"public ipv4", "198.51.100.24", "", liveSourceInternet},
		{"public ipv6", "2001:db8::1", "", liveSourceInternet},
		{"marked public network reference", "198.51.100.24", "local_reference", liveSourceLAN},
		{"marked public network unlocated", "198.51.100.24", "local_unlocated", liveSourceLAN},
		{"observed public network", "198.51.100.24", "", liveSourceInternet},
		{"missing address", "", "", liveSourceInternet},
		{"malformed address", "not-an-address", "", liveSourceInternet},
		{"missing address marked local", "", "local_reference", liveSourceLAN},
	} {
		if got := liveSourceNetwork(test.peer, test.locationSource); got != test.want {
			t.Errorf("%s: liveSourceNetwork(%q, %q) = %q, want %q", test.name, test.peer, test.locationSource, got, test.want)
		}
	}
}

func TestLiveClientNetworksAnnotatesSources(t *testing.T) {
	raw := []byte(`[
		{"id":1,"peer":"10.0.0.7","location_source":""},
		{"id":2,"peer":"198.51.100.24","location_source":"local_reference"},
		{"id":3,"peer":"203.0.113.9","location_source":""},
		{"id":4,"peer":"","location_source":""}
	]`)
	encoded, shared, e := liveClientNetworks(raw)
	if e != nil {
		t.Fatal(e)
	}
	var events []struct {
		ID      int              `json:"id"`
		Network string           `json:"source_network"`
		Peer    json.RawMessage  `json:"peer"`
		Extra   *json.RawMessage `json:"location_source"`
	}
	if e = json.Unmarshal(encoded, &events); e != nil {
		t.Fatal(e)
	}
	want := map[int]string{1: liveSourceLAN, 2: liveSourceLAN, 3: liveSourceInternet, 4: liveSourceInternet}
	if len(events) != len(want) {
		t.Fatalf("annotated %d events, want %d: %s", len(events), len(want), encoded)
	}
	for _, event := range events {
		if event.Network != want[event.ID] {
			t.Errorf("event %d source_network = %q, want %q", event.ID, event.Network, want[event.ID])
		}
	}
	if shared != "" {
		t.Errorf("mixed sample reported shared private client %q", shared)
	}
	if e = json.Unmarshal(encoded, &[]map[string]json.RawMessage{}); e != nil {
		t.Fatalf("annotated events are not valid JSON objects: %v", e)
	}
}

func TestLiveClientNetworksSharedPrivateClient(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  string
		want string
	}{
		{"one private address repeated", `[{"peer":"172.17.0.1"},{"peer":"172.17.0.1"},{"peer":"::ffff:172.17.0.1"}]`, "172.17.0.1"},
		{"one loopback address repeated", `[{"peer":"127.0.0.1"},{"peer":"127.0.0.1"}]`, "127.0.0.1"},
		{"two private addresses", `[{"peer":"10.0.0.7"},{"peer":"10.0.0.8"}]`, ""},
		{"private and public", `[{"peer":"10.0.0.7"},{"peer":"198.51.100.24"}]`, ""},
		{"one public address repeated", `[{"peer":"198.51.100.24"},{"peer":"198.51.100.24"}]`, ""},
		{"marked public address repeated", `[{"peer":"198.51.100.24","location_source":"local_reference"},{"peer":"198.51.100.24","location_source":"local_reference"}]`, ""},
		{"missing addresses", `[{"peer":""},{"peer":""}]`, ""},
		{"empty sample", `[]`, ""},
	} {
		encoded, shared, e := liveClientNetworks([]byte(test.raw))
		if e != nil {
			t.Fatalf("%s: %v", test.name, e)
		}
		if shared != test.want {
			t.Errorf("%s: shared private client = %q, want %q", test.name, shared, test.want)
		}
		if string(encoded) == "null" || encoded[0] != '[' {
			t.Errorf("%s: annotated events are not a JSON array: %s", test.name, encoded)
		}
	}
}

// liveTrafficAPI starts a management listener, sets up and logs in an
// administrator, and returns the authenticated test client.
func liveTrafficAPI(t *testing.T, a *App, cfg Config, password string) testAPI {
	t.Helper()
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	c := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": password, "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e = json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": password}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	return c
}

func TestLiveTrafficSourceIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live traffic source integration password")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer upstream.Close()
	protection := defaultProtection()
	protection.Mode = "block"
	protection.TrustedProxies = []string{"10.0.0.1"}
	body := map[string]any{"name": "Source app", "hostnames": []string{"source.example.test"}, "upstream": upstream.URL, "enabled": true, "protection": protection}
	site := mustID(t, c.call("POST", "/api/sites", body, 200))
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	request := func(remote, forwarded string) accessEvent {
		r := httptest.NewRequestWithContext(ctx, "GET", "http://source.example.test/", nil)
		r.RemoteAddr = remote
		if forwarded != "" {
			r.Header.Set("X-Forwarded-For", forwarded)
		}
		w := httptest.NewRecorder()
		a.Public(w, r)
		if w.Code != 200 {
			t.Fatalf("proxy response %d", w.Code)
		}
		return <-a.access
	}
	// The socket peer is the trusted proxy; the resolved client is public Internet.
	proxied := request("10.0.0.1:1234", "198.51.100.5")
	// A direct private client is LAN.
	direct := request("192.168.1.20:1234", "")
	if proxied.peer != "198.51.100.5" || direct.peer != "192.168.1.20" {
		t.Fatalf("resolved peers: proxied=%q direct=%q", proxied.peer, direct.peer)
	}
	marked := accessEvent{site: site, method: "GET", status: 200, at: time.Now(), peer: "198.51.100.24", locationSource: "local_reference"}
	if e := a.storeAccessBatch(ctx, []accessEvent{proxied, direct, marked}); e != nil {
		t.Fatal(e)
	}
	var live struct {
		Events []struct {
			Peer          string `json:"peer"`
			SourceNetwork string `json:"source_network"`
		} `json:"events"`
		SharedPrivateClient string `json:"shared_private_client"`
	}
	if e := json.Unmarshal(c.call("GET", "/api/live-traffic", nil, 200), &live); e != nil {
		t.Fatal(e)
	}
	networks := map[string]string{}
	for _, event := range live.Events {
		networks[event.Peer] = event.SourceNetwork
	}
	want := map[string]string{"198.51.100.5": liveSourceInternet, "192.168.1.20": liveSourceLAN, "198.51.100.24": liveSourceLAN}
	for peer, network := range want {
		if networks[peer] != network {
			t.Errorf("live event from %s has source_network %q, want %q", peer, networks[peer], network)
		}
	}
	if live.SharedPrivateClient != "" {
		t.Errorf("mixed sample reported shared private client %q", live.SharedPrivateClient)
	}
	var filtered struct {
		Events []struct {
			Peer string `json:"peer"`
		} `json:"events"`
	}
	if e := json.Unmarshal(c.call("GET", "/api/live-traffic?exclude_local=true", nil, 200), &filtered); e != nil {
		t.Fatal(e)
	}
	if len(filtered.Events) != 1 || filtered.Events[0].Peer != "198.51.100.5" {
		t.Fatalf("Hide LAN traffic must keep only internet traffic: %+v", filtered)
	}
}

func TestLiveTrafficSharedPrivateClientIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "shared private client integration password")
	now := time.Now()
	batch := []accessEvent{
		{method: "GET", status: 200, at: now, peer: "172.17.0.1"},
		{method: "GET", status: 403, at: now, peer: "172.17.0.1", blocked: true},
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	var live struct {
		Events []struct {
			SourceNetwork string `json:"source_network"`
		} `json:"events"`
		SharedPrivateClient string `json:"shared_private_client"`
	}
	if e := json.Unmarshal(c.call("GET", "/api/live-traffic", nil, 200), &live); e != nil {
		t.Fatal(e)
	}
	if live.SharedPrivateClient != "172.17.0.1" || len(live.Events) != 2 {
		t.Fatalf("shared private client: %+v", live)
	}
	for _, event := range live.Events {
		if event.SourceNetwork != liveSourceLAN {
			t.Errorf("shared private address source_network = %q, want %q", event.SourceNetwork, liveSourceLAN)
		}
	}
	var external struct {
		Events []struct {
			Peer string `json:"peer"`
		} `json:"events"`
		SharedPrivateClient string `json:"shared_private_client"`
	}
	if e := json.Unmarshal(c.call("GET", "/api/live-traffic?exclude_local=true", nil, 200), &external); e != nil {
		t.Fatal(e)
	}
	if len(external.Events) != 0 || external.SharedPrivateClient != "" {
		t.Fatalf("Hide LAN traffic must remove the shared private client too: %+v", external)
	}
}
