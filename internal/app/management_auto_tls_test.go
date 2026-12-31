package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseManagementTLS(t *testing.T) {
	cases := []struct {
		value string
		want  ManagementTLSMode
		fail  bool
	}{
		{"", ManagementTLSOff, false},
		{"false", ManagementTLSOff, false},
		{"FALSE", ManagementTLSOff, false},
		{"0", ManagementTLSOff, false},
		{"true", ManagementTLSStored, false},
		{"TRUE", ManagementTLSStored, false},
		{"1", ManagementTLSStored, false},
		{"auto", ManagementTLSAuto, false},
		{" AUTO ", ManagementTLSAuto, false},
		{"sometimes", ManagementTLSOff, true},
	}
	for _, tc := range cases {
		got, err := ParseManagementTLS(tc.value)
		if tc.fail {
			if err == nil {
				t.Fatalf("ParseManagementTLS(%q) accepted invalid value", tc.value)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("ParseManagementTLS(%q) = %v, %v; want %v", tc.value, got, err, tc.want)
		}
	}
	if ManagementTLSAuto.String() != "auto" || ManagementTLSStored.String() != "true" || ManagementTLSOff.String() != "false" {
		t.Fatalf("unexpected mode names: %q %q %q", ManagementTLSAuto, ManagementTLSStored, ManagementTLSOff)
	}
}

func startManagementAutoListener(t *testing.T, a *App) string {
	t.Helper()
	var lc net.ListenConfig
	base, e := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listener, srv := NewServerListener(base, a, ServerListenerConfig{
		Role:           RoleManagement,
		Addr:           base.Addr().String(),
		ManagementTLS:  ManagementTLSAuto,
		MaxHeaderBytes: 1 << 20,
	})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	t.Cleanup(func() {
		if closeErr := srv.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
			t.Errorf("close management test server: %v", closeErr)
		}
		select {
		case serveErr := <-done:
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				t.Errorf("serve management listener: %v", serveErr)
			}
		case <-time.After(2 * time.Second):
			t.Error("management test server did not stop")
		}
	})
	return base.Addr().String()
}

func managementHTTPSClient(jar http.CookieJar) *http.Client {
	return &http.Client{
		Jar:           jar,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}, //nolint:gosec // test client accepts the generated self-signed certificate
		},
	}
}

func managementTLSClientForName(addr, serverName string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, ServerName: serverName}, //nolint:gosec // test client accepts the generated self-signed certificate
		},
	}
}

func setupManagementAPI(t *testing.T, a *App, cfg Config) *testAPI {
	t.Helper()
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := &testAPI{t, &http.Client{Jar: jar, Timeout: 10 * time.Second}, server.URL, ""}
	credentials := map[string]string{"username": "auto-admin", "password": "strong automatic management password", "secret": cfg.BootstrapSecret}
	api.call("POST", "/api/setup", credentials, 201)
	var login map[string]string
	if e := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": credentials["username"], "password": credentials["password"]}, 200), &login); e != nil {
		t.Fatal(e)
	}
	api.csrf = login["csrf"]
	return api
}

func uploadTestCertificate(t *testing.T, api *testAPI, name string, hosts []string, serial int64) *x509.Certificate {
	t.Helper()
	now := time.Now()
	chain, key := testCertificate(t, hosts, serial, now.Add(-time.Hour), now.Add(time.Hour))
	api.call("POST", "/api/certificates", map[string]string{"name": name, "chain_pem": chain, "private_key_pem": key}, 200)
	leaf, e := pemLeaf(chain)
	if e != nil {
		t.Fatal(e)
	}
	return leaf
}

func getPeerCertificate(t *testing.T, client *http.Client, url string) *x509.Certificate {
	t.Helper()
	client.CloseIdleConnections()
	req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(res.Body)
	if closeErr := res.Body.Close(); closeErr != nil {
		t.Errorf("close response: %v", closeErr)
	}
	if e != nil {
		t.Fatal(e)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d: %s", url, res.StatusCode, body)
	}
	if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 {
		t.Fatalf("GET %s: no TLS peer certificate", url)
	}
	return res.TLS.PeerCertificates[0]
}

func managementAutoLeaf(t *testing.T, a *App) *x509.Certificate {
	t.Helper()
	cert, e := a.ensureManagementAutoCertificate()
	if e != nil || cert == nil || cert.Leaf == nil {
		t.Fatalf("automatic management certificate unavailable: %v", e)
	}
	return cert.Leaf
}

func loginOverHTTPS(t *testing.T, client *http.Client, addr string) (int, string) {
	t.Helper()
	body, e := json.Marshal(map[string]string{"username": "ip-admin", "password": "strong automatic management password"})
	if e != nil {
		t.Fatal(e)
	}
	req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+addr+"/api/login", bytes.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "aegis-waf")
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.Copy(io.Discard, res.Body); e != nil {
		t.Fatalf("read login response: %v", e)
	}
	if e = res.Body.Close(); e != nil {
		t.Errorf("close login response: %v", e)
	}
	return res.StatusCode, res.Header.Get("Set-Cookie")
}

func assertPlaintextRedirects(t *testing.T, addr string) {
	t.Helper()
	plain := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, target := range []string{"/", "/api/setup"} {
		req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+target, nil)
		if e != nil {
			t.Fatal(e)
		}
		res, err := plain.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(res.Body)
		if closeErr := res.Body.Close(); closeErr != nil {
			t.Errorf("close plain response: %v", closeErr)
		}
		if readErr != nil {
			t.Fatal(readErr)
		}
		if res.StatusCode != http.StatusPermanentRedirect {
			t.Fatalf("plain %s: status %d: %s", target, res.StatusCode, body)
		}
		if got := res.Header.Get("Location"); got != "https://"+addr+target {
			t.Fatalf("plain %s redirect location = %q", target, got)
		}
		if !strings.Contains(string(body), "This port serves HTTPS") {
			t.Fatalf("plain %s body lacks the HTTPS message: %s", target, body)
		}
	}
}

func assertPlaintextLoginRefused(t *testing.T, a *App, addr string) {
	t.Helper()
	plain := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var before int
	if e := a.db.QueryRow(t.Context(), "SELECT count(*) FROM sessions").Scan(&before); e != nil {
		t.Fatal(e)
	}
	req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+addr+"/api/login", strings.NewReader(`{"username":"ip-admin","password":"strong automatic management password"}`))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := plain.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	_, e = io.Copy(io.Discard, res.Body)
	if closeErr := res.Body.Close(); closeErr != nil {
		t.Errorf("close plain login response: %v", closeErr)
	}
	if e != nil {
		t.Fatal(e)
	}
	if res.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("plaintext login status %d", res.StatusCode)
	}
	if setCookie := res.Header.Get("Set-Cookie"); setCookie != "" {
		t.Fatalf("plaintext login set a cookie: %q", setCookie)
	}
	var after int
	if e := a.db.QueryRow(t.Context(), "SELECT count(*) FROM sessions").Scan(&after); e != nil {
		t.Fatal(e)
	}
	if after != before {
		t.Fatalf("plaintext login created a session: %d -> %d", before, after)
	}
}

func TestManagementAutoTLSAccessByIP(t *testing.T) {
	cfg := testDB(t)
	cfg.ManagementTLS = ManagementTLSAuto
	cfg.ManagementAddr = ":9090"
	a := newTestReplica(t, cfg)
	if a.cfg.ManagementPlaintextNonLoopback() {
		t.Fatal("automatic management TLS still reports the plaintext warning")
	}
	addr := startManagementAutoListener(t, a)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	byIP := managementHTTPSClient(jar)
	ipPeer := getPeerCertificate(t, byIP, "https://"+addr+"/livez")
	generated := managementAutoLeaf(t, a)
	if generated.Subject.CommonName != "Aegis WAF management" {
		t.Fatalf("generated self-signed certificate has unexpected subject %q", generated.Subject.CommonName)
	}
	if !bytes.Equal(ipPeer.Raw, generated.Raw) {
		t.Fatal("IP address access did not use the in-memory self-signed certificate")
	}
	api := &testAPI{t, byIP, "https://" + addr, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "ip-admin", "password": "strong automatic management password", "secret": cfg.BootstrapSecret}, 201)
	status, setCookie := loginOverHTTPS(t, byIP, addr)
	if status != http.StatusOK {
		t.Fatalf("IP login status %d", status)
	}
	if !strings.Contains(setCookie, "Secure") || !strings.Contains(setCookie, "HttpOnly") {
		t.Fatalf("TLS IP login cookie lost its security attributes: %q", setCookie)
	}
	byName := managementTLSClientForName(addr, "manage.example.test")
	namedPeer := getPeerCertificate(t, byName, "https://manage.example.test/livez")
	if !bytes.Equal(namedPeer.Raw, generated.Raw) {
		t.Fatal("name access without a covering stored certificate did not use the self-signed certificate")
	}
	assertPlaintextRedirects(t, addr)
	assertPlaintextLoginRefused(t, a, addr)
}

func TestManagementAutoTLSStoredCertificateTakesOver(t *testing.T) {
	ctx := context.Background()
	cfg := testDB(t)
	cfg.ManagementTLS = ManagementTLSAuto
	a := newTestReplica(t, cfg)
	addr := startManagementAutoListener(t, a)
	byName := managementTLSClientForName(addr, "manage.example.test")
	before := getPeerCertificate(t, byName, "https://manage.example.test/livez")
	generated := managementAutoLeaf(t, a)
	if !bytes.Equal(before.Raw, generated.Raw) {
		t.Fatal("management name did not start on the self-signed certificate")
	}
	api := setupManagementAPI(t, a, cfg)
	uploadTestCertificate(t, api, "Unrelated management", []string{"other.example.test"}, 8)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	unrelated := getPeerCertificate(t, byName, "https://manage.example.test/livez")
	if !bytes.Equal(unrelated.Raw, generated.Raw) {
		t.Fatal("a stored certificate for another name was accepted for the management name")
	}
	realLeaf := uploadTestCertificate(t, api, "Management", []string{"manage.example.test"}, 9)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	after := getPeerCertificate(t, byName, "https://manage.example.test/livez")
	if !bytes.Equal(after.Raw, realLeaf.Raw) {
		t.Fatal("stored matching management certificate did not take over without a restart")
	}
	byIP := managementHTTPSClient(nil)
	ipPeer := getPeerCertificate(t, byIP, "https://"+addr+"/livez")
	if !bytes.Equal(ipPeer.Raw, generated.Raw) {
		t.Fatal("IP access lost the self-signed fallback after a stored certificate was added")
	}
}

func TestManagementAutoTLSCertificateStaysInProcess(t *testing.T) {
	cfg := Config{ManagementTLS: ManagementTLSAuto}
	first := &App{cfg: cfg}
	second := &App{cfg: cfg}
	one, e := first.ensureManagementAutoCertificate()
	if e != nil || one == nil {
		t.Fatalf("first automatic certificate unavailable: %v", e)
	}
	again, e := first.managementAutoCertificate()
	if e != nil || again == nil || !bytes.Equal(again.Leaf.Raw, one.Leaf.Raw) {
		t.Fatal("a second handshake did not reuse the cached certificate")
	}
	other, e := second.ensureManagementAutoCertificate()
	if e != nil || other == nil {
		t.Fatalf("second automatic certificate unavailable: %v", e)
	}
	if bytes.Equal(one.Leaf.Raw, other.Leaf.Raw) {
		t.Fatal("a fresh process did not generate its own certificate")
	}
	if fingerprint := managementCertFingerprintSHA256(one.Leaf); len(fingerprint) != 95 || strings.Count(fingerprint, ":") != 31 {
		t.Fatalf("unexpected certificate fingerprint format %q", fingerprint)
	}
	off := &App{cfg: Config{ManagementTLS: ManagementTLSOff}}
	if cert, e := off.ensureManagementAutoCertificate(); e != nil || cert != nil {
		t.Fatal("automatic certificate generated while the mode is off")
	}
}

func TestManagementAutoTLSCertificateRenewsBeforeExpiry(t *testing.T) {
	a := &App{cfg: Config{ManagementTLS: ManagementTLSAuto}}
	now := time.Now()
	short, e := generateManagementAutoCert(now, 10*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	a.autoTLS.cert.Store(short)
	renewed, e := a.ensureManagementAutoCertificate()
	if e != nil {
		t.Fatal(e)
	}
	if renewed.Leaf.SerialNumber.Cmp(short.Leaf.SerialNumber) == 0 {
		t.Fatal("certificate due for renewal kept its old serial")
	}
	if !renewed.Leaf.NotAfter.After(now.Add(80 * 24 * time.Hour)) {
		t.Fatalf("renewed certificate not_after = %v, want a full lifetime", renewed.Leaf.NotAfter)
	}
	healthy, e := generateManagementAutoCert(now, 60*24*time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	a.autoTLS.cert.Store(healthy)
	kept, e := a.ensureManagementAutoCertificate()
	if e != nil {
		t.Fatal(e)
	}
	if kept.Leaf.SerialNumber.Cmp(healthy.Leaf.SerialNumber) != 0 {
		t.Fatal("certificate outside the renewal window was replaced")
	}
}
