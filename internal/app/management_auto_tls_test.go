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
	"sync"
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

func readStoredManagementAutoCert(t *testing.T, a *App) (string, []byte, string, time.Time) {
	t.Helper()
	var chain, kid string
	var cipher []byte
	var updated time.Time
	if e := a.db.QueryRow(t.Context(), "SELECT chain_pem,key_cipher,key_id,updated_at FROM management_auto_certificate WHERE id").Scan(&chain, &cipher, &kid, &updated); e != nil {
		t.Fatal(e)
	}
	return chain, cipher, kid, updated
}

func storedManagementAutoLeaf(t *testing.T, a *App) *x509.Certificate {
	t.Helper()
	chain, _, _, _ := readStoredManagementAutoCert(t, a)
	leaf, e := pemLeaf(chain)
	if e != nil {
		t.Fatal(e)
	}
	return leaf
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

func TestManagementAutoTLSAccessByIPAndName(t *testing.T) {
	ctx := context.Background()
	cfg := testDB(t)
	cfg.ManagementTLS = ManagementTLSAuto
	cfg.ManagementAddr = ":9090"
	a := newTestReplica(t, cfg)
	if a.cfg.ManagementPlaintextNonLoopback() {
		t.Fatal("automatic management TLS still reports the plaintext warning")
	}
	addr := startManagementAutoListener(t, a)
	// Access by IP address: the browser sends no SNI; the self-signed
	// certificate stored encrypted in PostgreSQL answers the handshake.
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	byIP := managementHTTPSClient(jar)
	ipPeer := getPeerCertificate(t, byIP, "https://"+addr+"/livez")
	stored := storedManagementAutoLeaf(t, a)
	if stored.Subject.CommonName != "Aegis WAF management" {
		t.Fatalf("stored self-signed certificate has unexpected subject %q", stored.Subject.CommonName)
	}
	if !bytes.Equal(ipPeer.Raw, stored.Raw) {
		t.Fatal("IP address access did not use the stored self-signed certificate")
	}
	api := &testAPI{t, byIP, "https://" + addr, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "ip-admin", "password": "strong automatic management password", "secret": cfg.BootstrapSecret}, 201)
	loginBody, e := json.Marshal(map[string]string{"username": "ip-admin", "password": "strong automatic management password"})
	if e != nil {
		t.Fatal(e)
	}
	loginReq, e := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/api/login", bytes.NewReader(loginBody))
	if e != nil {
		t.Fatal(e)
	}
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Requested-With", "aegis-waf")
	loginRes, e := byIP.Do(loginReq)
	if e != nil {
		t.Fatal(e)
	}
	loginData, e := io.ReadAll(loginRes.Body)
	if closeErr := loginRes.Body.Close(); closeErr != nil {
		t.Errorf("close login response: %v", closeErr)
	}
	if e != nil {
		t.Fatal(e)
	}
	if loginRes.StatusCode != http.StatusOK {
		t.Fatalf("IP login status %d: %s", loginRes.StatusCode, loginData)
	}
	if setCookie := loginRes.Header.Get("Set-Cookie"); !strings.Contains(setCookie, "Secure") || !strings.Contains(setCookie, "HttpOnly") {
		t.Fatalf("TLS IP login cookie lost its security attributes: %q", setCookie)
	}
	// Access by name without a stored certificate covering it also falls back
	// to the same self-signed certificate.
	byName := managementTLSClientForName(addr, "manage.example.test")
	namedPeer := getPeerCertificate(t, byName, "https://manage.example.test/livez")
	if !bytes.Equal(namedPeer.Raw, stored.Raw) {
		t.Fatal("name access without a covering stored certificate did not use the self-signed certificate")
	}
	// Plain HTTP on the same port redirects to HTTPS on the same host and
	// port without serving the dashboard or accepting a password.
	plain := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var sessionsBefore int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&sessionsBefore); e != nil {
		t.Fatal(e)
	}
	for _, target := range []string{"/", "/api/setup"} {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+target, nil)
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
	plainLogin, e := http.NewRequestWithContext(ctx, "POST", "http://"+addr+"/api/login", bytes.NewReader(loginBody))
	if e != nil {
		t.Fatal(e)
	}
	plainLogin.Header.Set("Content-Type", "application/json")
	plainLoginRes, e := plain.Do(plainLogin)
	if e != nil {
		t.Fatal(e)
	}
	_, e = io.Copy(io.Discard, plainLoginRes.Body)
	if closeErr := plainLoginRes.Body.Close(); closeErr != nil {
		t.Errorf("close plain login response: %v", closeErr)
	}
	if e != nil {
		t.Fatal(e)
	}
	if plainLoginRes.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("plaintext login status %d", plainLoginRes.StatusCode)
	}
	if setCookie := plainLoginRes.Header.Get("Set-Cookie"); setCookie != "" {
		t.Fatalf("plaintext login set a cookie: %q", setCookie)
	}
	var sessionsAfter int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&sessionsAfter); e != nil {
		t.Fatal(e)
	}
	if sessionsAfter != sessionsBefore {
		t.Fatalf("plaintext login created a session: %d -> %d", sessionsBefore, sessionsAfter)
	}
}

func TestManagementAutoTLSStoredCertificateTakesOver(t *testing.T) {
	ctx := context.Background()
	cfg := testDB(t)
	cfg.ManagementTLS = ManagementTLSAuto
	a := newTestReplica(t, cfg)
	addr := startManagementAutoListener(t, a)
	byName := managementTLSClientForName(addr, "manage.example.test")
	before := getPeerCertificate(t, byName, "https://manage.example.test/livez")
	stored := storedManagementAutoLeaf(t, a)
	if !bytes.Equal(before.Raw, stored.Raw) {
		t.Fatal("management name did not start on the self-signed certificate")
	}
	api := setupManagementAPI(t, a, cfg)
	uploadTestCertificate(t, api, "Unrelated management", []string{"other.example.test"}, 8)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	unrelated := getPeerCertificate(t, byName, "https://manage.example.test/livez")
	if !bytes.Equal(unrelated.Raw, stored.Raw) {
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
	if !bytes.Equal(ipPeer.Raw, stored.Raw) {
		t.Fatal("IP access lost the self-signed fallback after a stored certificate was added")
	}
}

func TestManagementAutoTLSStoredEncryptedAndSharedAcrossRestart(t *testing.T) {
	ctx := context.Background()
	cfg := testDB(t)
	cfg.ManagementTLS = ManagementTLSAuto
	a := newTestReplica(t, cfg)
	cert, e := a.ensureManagementAutoCertificate(ctx)
	if e != nil {
		t.Fatal(e)
	}
	chain, cipher, kid, updated := readStoredManagementAutoCert(t, a)
	if kid != cfg.KeyID || len(cipher) == 0 {
		t.Fatalf("stored self-signed key metadata: key_id=%q cipher_bytes=%d", kid, len(cipher))
	}
	if strings.Contains(string(cipher), "PRIVATE KEY") || strings.Contains(chain, "PRIVATE KEY") {
		t.Fatal("stored self-signed material contains plaintext key bytes")
	}
	wrongKey := bytes.Repeat([]byte{2}, 32)
	if _, e := open(wrongKey, kid+managementAutoCertAAD, cipher); e == nil {
		t.Fatal("stored self-signed private key opened with the wrong encryption key")
	}
	// A fresh replica (the same path a process restart takes) loads the same
	// certificate instead of generating another one.
	restarted := newTestReplica(t, cfg)
	again, e := restarted.ensureManagementAutoCertificate(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(cert.Certificate[0], again.Certificate[0]) {
		t.Fatal("restart generated a different self-signed certificate")
	}
	_, _, _, updatedAgain := readStoredManagementAutoCert(t, restarted)
	if !updated.Equal(updatedAgain) {
		t.Fatal("restart rewrote the stored self-signed certificate row")
	}
	var count int
	if e := restarted.db.QueryRow(ctx, "SELECT count(*) FROM management_auto_certificate").Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count != 1 {
		t.Fatalf("stored self-signed certificate rows = %d, want 1", count)
	}
}

func TestManagementAutoTLSReplicasStartingTogether(t *testing.T) {
	ctx := context.Background()
	cfg := testDB(t)
	cfg.ManagementTLS = ManagementTLSAuto
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	type result struct {
		cert *tls.Certificate
		err  error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for _, replica := range []*App{a, b} {
		wg.Add(1)
		go func(replica *App) {
			defer wg.Done()
			<-start
			cert, err := replica.ManagementTLSConfig().GetCertificate(&tls.ClientHelloInfo{})
			results <- result{cert, err}
		}(replica)
	}
	close(start)
	wg.Wait()
	close(results)
	var certs []*tls.Certificate
	for out := range results {
		if out.err != nil {
			t.Fatal(out.err)
		}
		certs = append(certs, out.cert)
	}
	if len(certs) != 2 || !bytes.Equal(certs[0].Certificate[0], certs[1].Certificate[0]) {
		t.Fatal("two replicas starting together generated different self-signed certificates")
	}
	var count int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM management_auto_certificate").Scan(&count); e != nil {
		t.Fatal(e)
	}
	if count != 1 {
		t.Fatalf("two replicas stored %d self-signed certificate rows, want 1", count)
	}
}

func seedManagementAutoCert(t *testing.T, a *App, now time.Time, lifetime time.Duration) *x509.Certificate {
	t.Helper()
	cert, chain, keyPEM, e := generateManagementAutoCert(now, lifetime)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(keyPEM)
	enc, e := seal(a.cfg.Key, a.cfg.KeyID+managementAutoCertAAD, keyPEM)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(t.Context(), `INSERT INTO management_auto_certificate(id,chain_pem,key_cipher,key_id,not_before,not_after,updated_at)
VALUES(true,$1,$2,$3,$4,$5,now())
ON CONFLICT (id) DO UPDATE SET chain_pem=EXCLUDED.chain_pem,key_cipher=EXCLUDED.key_cipher,key_id=EXCLUDED.key_id,not_before=EXCLUDED.not_before,not_after=EXCLUDED.not_after,updated_at=now()`,
		string(chain), enc, a.cfg.KeyID, cert.Leaf.NotBefore, cert.Leaf.NotAfter); e != nil {
		t.Fatal(e)
	}
	return cert.Leaf
}

func TestManagementAutoTLSCertificateRenewsBeforeExpiry(t *testing.T) {
	ctx := context.Background()
	cfg := testDB(t)
	cfg.ManagementTLS = ManagementTLSAuto
	a := newTestReplica(t, cfg)
	now := time.Now()
	short := seedManagementAutoCert(t, a, now, 10*time.Minute)
	renewed, e := a.ensureManagementAutoCertificate(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if renewed.Leaf.SerialNumber.Cmp(short.SerialNumber) == 0 {
		t.Fatal("certificate due for renewal kept its old serial")
	}
	if !renewed.Leaf.NotAfter.After(now.Add(80 * 24 * time.Hour)) {
		t.Fatalf("renewed certificate not_after = %v, want a full lifetime", renewed.Leaf.NotAfter)
	}
	if stored := storedManagementAutoLeaf(t, a); !bytes.Equal(stored.Raw, renewed.Leaf.Raw) {
		t.Fatal("renewed certificate was not stored")
	}
	// A certificate comfortably outside the renewal window is reused.
	a.autoTLS.cert.Store(nil)
	healthy := seedManagementAutoCert(t, a, now, 60*24*time.Hour)
	kept, e := a.ensureManagementAutoCertificate(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if kept.Leaf.SerialNumber.Cmp(healthy.SerialNumber) != 0 {
		t.Fatal("certificate outside the renewal window was replaced")
	}
}
