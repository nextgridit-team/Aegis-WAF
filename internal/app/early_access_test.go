package app

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// earlyFixtureWithoutLocation builds a replica with one routed application and
// no location data.
func earlyFixtureWithoutLocation(t *testing.T, upstreamURL string, accessCap int) *App {
	t.Helper()
	return earlyFixture(t, nil, upstreamURL, accessCap)
}

// earlyFixtureApp builds a replica with one routed application, the bundled
// City test database, its region cache and a local network reference.
func earlyFixtureApp(t *testing.T, upstreamURL string, accessCap int) *App {
	t.Helper()
	raw, e := os.ReadFile("testdata/geolocation/GeoIP2-City-Test.mmdb")
	if e != nil {
		t.Fatal(e)
	}
	db, e := maxminddb.OpenBytes(raw)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := db.Close(); e != nil {
			t.Errorf("close geolocation database: %v", e)
		}
	})
	return earlyFixture(t, db, upstreamURL, accessCap)
}

// earlyFixture builds the routed test replica, attaching db when it is not
// nil. No database is needed.
func earlyFixture(t *testing.T, db *maxminddb.Reader, upstreamURL string, accessCap int) *App {
	t.Helper()
	if upstreamURL == "" {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
		t.Cleanup(upstream.Close)
		upstreamURL = upstream.URL
	}
	target, e := url.Parse(upstreamURL)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	s := &snapshot{version: 1,
		routes:     map[string]*route{"known.test": {site: Site{ID: 1, Name: "Known"}, proxy: newProxy(target, true)}},
		protection: map[int64]*protectionPolicy{1: policy},
		rules:      map[int64][]compiledRule{},
		capture:    map[int64]*capturePolicy{},
	}
	a := &App{access: make(chan accessEvent, accessCap), replicaID: "early-test"}
	if db != nil {
		s.geo = db
		s.localGeo = &localGeoPolicy{PublicIP: "216.160.83.56", Prefixes: map[netip.Prefix]bool{
			netip.MustParsePrefix("10.0.0.0/8"): true,
		}, reader: db}
		a.regions.Store(&regionCache{db: db, at: time.Now()})
	}
	a.active.Store(s)
	return a
}

func earlyRow(t *testing.T, a *App, kind, remote string) (int, accessEvent) {
	t.Helper()
	var r *http.Request
	switch kind {
	case "unknown_hostname":
		r = httptest.NewRequestWithContext(context.Background(), "GET", "http://unknown.test/", nil)
	case "sni_host_mismatch":
		r = httptest.NewRequestWithContext(context.Background(), "GET", "https://known.test/", nil)
		r.TLS = &tls.ConnectionState{ServerName: "other.test"}
	case "acme":
		r = httptest.NewRequestWithContext(context.Background(), "POST", "http://known.test/.well-known/acme-challenge/token", nil)
	default:
		t.Fatalf("unknown early row kind %q", kind)
	}
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-a.access:
		return w.Code, event
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: missing access event", kind)
		return 0, accessEvent{}
	}
}

func TestEarlyAccessLocationMatrix(t *testing.T) {
	for _, withLocation := range []bool{true, false} {
		name := "without location database"
		if withLocation {
			name = "with location database"
		}
		t.Run(name, func(t *testing.T) {
			var a *App
			if withLocation {
				a = earlyFixtureApp(t, "", 64)
			} else {
				a = earlyFixtureWithoutLocation(t, "", 64)
			}
			cases := []struct {
				kind, remote, peer, country, region, source, reference string
			}{
				{"unknown_hostname", "216.160.83.56:1234", "216.160.83.56", "US", "WA", "", ""},
				{"sni_host_mismatch", "216.160.83.56:1234", "216.160.83.56", "US", "WA", "", ""},
				{"acme", "216.160.83.56:1234", "216.160.83.56", "US", "WA", "", ""},
				{"unknown_hostname", "10.2.3.4:4321", "10.2.3.4", "US", "WA", "local_reference", "216.160.83.56"},
				{"sni_host_mismatch", "10.2.3.4:4321", "10.2.3.4", "US", "WA", "local_reference", "216.160.83.56"},
				{"acme", "10.2.3.4:4321", "10.2.3.4", "US", "WA", "local_reference", "216.160.83.56"},
				{"unknown_hostname", "192.168.1.5:4321", "192.168.1.5", "", "", "", ""},
				{"sni_host_mismatch", "192.168.1.5:4321", "192.168.1.5", "", "", "", ""},
				{"acme", "192.168.1.5:4321", "192.168.1.5", "", "", "", ""},
				{"unknown_hostname", "not-an-ip:4321", "not-an-ip", "", "", "", ""},
				{"sni_host_mismatch", "not-an-ip:4321", "not-an-ip", "", "", "", ""},
				{"acme", "not-an-ip:4321", "not-an-ip", "", "", "", ""},
			}
			for _, test := range cases {
				status, event := earlyRow(t, a, test.kind, test.remote)
				wantStatus, wantSource, wantSignal := 421, "gateway_error", test.kind
				if test.kind == "acme" {
					wantStatus, wantSource, wantSignal = 405, "acme", ""
				}
				wantHost := map[string]string{"acme": "known.test", "sni_host_mismatch": "known.test", "unknown_hostname": "unknown.test"}[test.kind]
				if status != wantStatus || event.status != wantStatus || event.responseSource != wantSource || event.site != 0 || event.host != wantHost {
					t.Fatalf("%s/%s: status/response/site/host wrong: code=%d event=%+v", test.kind, test.remote, status, event)
				}
				if event.blocked != (wantSignal != "") || (wantSignal != "" && (len(event.signals) != 1 || event.signals[0] != wantSignal)) || (wantSignal == "" && len(event.signals) != 0) {
					t.Fatalf("%s/%s: blocked/signal changed: %+v", test.kind, test.remote, event)
				}
				if event.peer != test.peer {
					t.Fatalf("%s/%s: peer=%q want %q", test.kind, test.remote, event.peer, test.peer)
				}
				// The lookup runs in the log worker, not on the request path.
				if event.country != "" || event.regionCode != "" || event.locationSource != "" {
					t.Fatalf("%s/%s: location looked up on request path: %+v", test.kind, test.remote, event)
				}
				if withLocation && (event.geo == nil || event.regions == nil || event.localGeo == nil) {
					t.Fatalf("%s/%s: location readers not carried to the worker: %+v", test.kind, test.remote, event)
				}
				if !withLocation && (event.geo != nil || event.regions != nil || event.localGeo != nil) {
					t.Fatalf("%s/%s: invented location readers: %+v", test.kind, test.remote, event)
				}
				event.enrich()
				wantCountry, wantRegion, wantSourceLocation, wantReference := "", "", "", ""
				if withLocation {
					wantCountry, wantRegion, wantSourceLocation, wantReference = test.country, test.region, test.source, test.reference
				}
				if event.country != wantCountry || event.regionCode != wantRegion || event.locationSource != wantSourceLocation || event.locationReferenceIP != wantReference {
					t.Fatalf("%s/%s: enriched location=%q/%q/%q/%q want %q/%q/%q/%q", test.kind, test.remote,
						event.country, event.regionCode, event.locationSource, event.locationReferenceIP,
						wantCountry, wantRegion, wantSourceLocation, wantReference)
				}
				if event.geo != nil || event.regions != nil || event.localGeo != nil {
					t.Fatalf("%s/%s: location readers held after enrichment: %+v", test.kind, test.remote, event)
				}
			}
		})
	}
}

func TestEarlyAccessWithoutConfiguration(t *testing.T) {
	raw, e := os.ReadFile("testdata/geolocation/GeoIP2-City-Test.mmdb")
	if e != nil {
		t.Fatal(e)
	}
	db, e := maxminddb.OpenBytes(raw)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := db.Close(); e != nil {
			t.Errorf("close geolocation database: %v", e)
		}
	})
	a := &App{access: make(chan accessEvent, 32), replicaID: "no-config"}
	// The region cache may still be loaded; without active configuration no
	// early row may use it.
	a.regions.Store(&regionCache{db: db, at: time.Now()})
	for _, remote := range []string{"216.160.83.56:1234", "10.2.3.4:4321", "not-an-ip:4321"} {
		for _, kind := range []string{"unknown_hostname", "acme"} {
			status, event := earlyRow(t, a, kind, remote)
			wantStatus, wantSource, wantSignal := 503, "gateway_error", "configuration_unavailable"
			if kind == "acme" {
				// ACME answers before route resolution, so it still logs its own row.
				wantStatus, wantSource, wantSignal = 405, "acme", ""
			}
			if status != wantStatus || event.status != wantStatus || event.responseSource != wantSource || event.blocked != (wantSignal != "") {
				t.Fatalf("%s/%s: status=%d event=%+v want %d/%s", kind, remote, status, event, wantStatus, wantSource)
			}
			if wantSignal != "" && (len(event.signals) != 1 || event.signals[0] != wantSignal) {
				t.Fatalf("%s/%s: signal=%v want %s", kind, remote, event.signals, wantSignal)
			}
			if event.geo != nil || event.regions != nil || event.localGeo != nil {
				t.Fatalf("%s/%s: early row took location readers without configuration: %+v", kind, remote, event)
			}
			event.enrich()
			if event.country != "" || event.regionCode != "" || event.regionName != "" || event.locationSource != "" || event.locationReferenceIP != "" {
				t.Fatalf("%s/%s: location written without configuration: %+v", kind, remote, event)
			}
		}
	}
}

func TestEarlyAccessLocationReadersReleasedAfterWrite(t *testing.T) {
	a := earlyFixtureApp(t, "", 8)
	// A matching local address and a non-matching one must both release the
	// local location policy and every reader after enrichment.
	for _, remote := range []string{"10.2.3.4:4321", "192.168.1.5:4321"} {
		_, event := earlyRow(t, a, "unknown_hostname", remote)
		if event.geo == nil || event.regions == nil || event.localGeo == nil {
			t.Fatalf("%s: readers missing before enrichment: %+v", remote, event)
		}
		event.enrich()
		if event.geo != nil || event.regions != nil || event.localGeo != nil {
			t.Fatalf("%s: location readers held after row written: %+v", remote, event)
		}
	}
}

func TestEarlyAccessLoggerReleasesLocationReaders(t *testing.T) {
	a := earlyFixtureApp(t, "", 8)
	ctx, cancel := context.WithCancel(context.Background())
	stored := make(chan accessEvent, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runAccessLogger(ctx, func(_ context.Context, batch []accessEvent) error {
			for _, event := range batch {
				if event.host == "unknown.test" {
					stored <- event
				}
			}
			return nil
		})
	}()
	r := httptest.NewRequestWithContext(ctx, "GET", "http://unknown.test/", nil)
	r.RemoteAddr = "10.2.3.4:4321"
	w := httptest.NewRecorder()
	a.Public(w, r)
	select {
	case event := <-stored:
		if event.country != "US" || event.locationSource != "local_reference" {
			t.Fatalf("written row lost its location: %+v", event)
		}
		if event.geo != nil || event.regions != nil || event.localGeo != nil {
			t.Fatalf("written row holds location readers: %+v", event)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("early row was not written by the log worker")
	}
	cancel()
	<-done
}

func TestUnknownHostnameFloodDoesNotBlockKnownTraffic(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	t.Cleanup(upstream.Close)
	a := earlyFixtureApp(t, upstream.URL, 4)
	for i := 0; i < cap(a.access); i++ {
		a.access <- accessEvent{}
	}
	result := make(chan string, 1)
	go func() {
		for i := 0; i < 1000; i++ {
			r := httptest.NewRequestWithContext(context.Background(), "GET", "http://unknown.test/", nil)
			r.RemoteAddr = "216.160.83.56:1234"
			w := httptest.NewRecorder()
			a.Public(w, r)
			if w.Code != 421 {
				result <- "unknown hostname answered " + http.StatusText(w.Code)
				return
			}
		}
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://known.test/", nil)
		r.RemoteAddr = "198.51.100.7:1234"
		w := httptest.NewRecorder()
		a.Public(w, r)
		if w.Code != 200 {
			result <- "known application answered " + http.StatusText(w.Code)
			return
		}
		result <- ""
	}()
	select {
	case failure := <-result:
		if failure != "" {
			t.Fatal(failure)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("unknown hostname flood blocked traffic to a known application")
	}
	if loss := a.loss.snapshot(); loss.QueueFull == 0 || loss.Total == 0 {
		t.Fatalf("dropped early rows not counted: %+v", loss)
	}
}
