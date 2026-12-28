package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testCookieJar(t *testing.T) *cookiejar.Jar {
	t.Helper()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	return jar
}

func testJSONBody(t *testing.T, value any) []byte {
	t.Helper()
	body, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	return body
}

func testHTTPGet(t *testing.T, client *http.Client, url string) *http.Response {
	t.Helper()
	req, e := http.NewRequestWithContext(context.Background(), "GET", url, nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	return res
}

func managementTLSConfigForTest(t *testing.T, raw string) (Config, error) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://configured")
	t.Setenv("BOOTSTRAP_SECRET", "bootstrap-secret-of-at-least-32-chars")
	t.Setenv("ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	t.Setenv("MANAGEMENT_TLS", raw)
	return LoadConfig()
}

func TestManagementTLSConfigParsing(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		tls, auto bool
		wantErr   bool
		plaintext bool
	}{
		{name: "unset is off", raw: "", plaintext: true},
		{name: "false is off", raw: "false", plaintext: true},
		{name: "true keeps stored-certificate TLS", raw: "true", tls: true},
		{name: "auto enables self-signed fallback", raw: "auto", auto: true},
		{name: "auto is case insensitive", raw: "AUTO", auto: true},
		{name: "invalid is refused", raw: "sometimes", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, e := managementTLSConfigForTest(t, tc.raw)
			if tc.wantErr {
				if e == nil || !strings.Contains(e.Error(), "MANAGEMENT_TLS") {
					t.Fatalf("invalid MANAGEMENT_TLS accepted: %v", e)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if cfg.ManagementTLS != tc.tls || cfg.ManagementTLSAuto != tc.auto {
				t.Fatalf("MANAGEMENT_TLS=%q parsed to tls=%v auto=%v", tc.raw, cfg.ManagementTLS, cfg.ManagementTLSAuto)
			}
			cfg.ManagementAddr = ":9090"
			if got := cfg.ManagementPlaintextNonLoopback(); got != tc.plaintext {
				t.Fatalf("MANAGEMENT_TLS=%q wildcard plaintext warning = %v want %v", tc.raw, got, tc.plaintext)
			}
		})
	}
}

func TestManagementAutoCertificateFirstStartAndRestart(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.ManagementTLSAuto = true
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	if e := a.ensureManagementAutoCertificate(ctx); e != nil {
		t.Fatal(e)
	}
	pair := a.autoManagementCert.Load()
	if pair == nil || pair.Leaf == nil {
		t.Fatal("auto management certificate was not created")
	}
	leaf := pair.Leaf
	for _, name := range []string{"127.0.0.1", "::1", "localhost"} {
		if e := leaf.VerifyHostname(name); e != nil {
			t.Fatalf("self-signed certificate does not cover %s: %v", name, e)
		}
	}
	if e := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); e != nil || !bytes.Equal(leaf.RawSubject, leaf.RawIssuer) {
		t.Fatal("auto management certificate is not self-signed")
	}
	if !time.Now().Add(300 * 24 * time.Hour).Before(leaf.NotAfter) {
		t.Fatalf("self-signed certificate lifetime too short, expires %v", leaf.NotAfter)
	}
	var chain, kid string
	var enc []byte
	if e := a.db.QueryRow(ctx, "SELECT chain_pem,key_cipher,key_id FROM management_auto_certificate WHERE id").Scan(&chain, &enc, &kid); e != nil {
		t.Fatal(e)
	}
	if kid != cfg.KeyID {
		t.Fatalf("sealed key id = %q want %q", kid, cfg.KeyID)
	}
	if strings.Contains(string(enc), "PRIVATE KEY") {
		t.Fatal("self-signed private key is stored unencrypted")
	}
	sealingKey, e := cfg.keyFor(kid)
	if e != nil {
		t.Fatal(e)
	}
	keyPEM, e := open(sealingKey, kid+":management-auto-cert", enc)
	if e != nil {
		t.Fatalf("sealed private key does not open with the configured key: %v", e)
	}
	if _, e = tls.X509KeyPair([]byte(chain), keyPEM); e != nil {
		t.Fatalf("stored self-signed certificate and key do not pair: %v", e)
	}
	clear(keyPEM)
	if _, e = a.ManagementTLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"}); e == nil {
		t.Fatal("MANAGEMENT_TLS=true served the self-signed certificate")
	}
	// A restart loads the stored certificate instead of issuing another.
	b := newTestReplica(t, cfg)
	if e = b.ensureManagementAutoCertificate(ctx); e != nil {
		t.Fatal(e)
	}
	restarted := b.autoManagementCert.Load()
	if restarted == nil || restarted.Leaf == nil || !bytes.Equal(restarted.Leaf.Raw, leaf.Raw) {
		t.Fatal("restart did not reuse the stored self-signed certificate")
	}
}

func TestManagementAutoCertificateConcurrentReplicas(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.ManagementTLSAuto = true
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	ctx := context.Background()
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, replica := range []*App{a, b} {
		go func(r *App) {
			<-start
			errs <- r.ensureManagementAutoCertificate(ctx)
		}(replica)
	}
	close(start)
	for i := 0; i < 2; i++ {
		if e := <-errs; e != nil {
			t.Fatal(e)
		}
	}
	one, two := a.autoManagementCert.Load(), b.autoManagementCert.Load()
	if one == nil || two == nil || one.Leaf == nil || two.Leaf == nil || !bytes.Equal(one.Leaf.Raw, two.Leaf.Raw) {
		t.Fatal("two replicas starting together did not share one self-signed certificate")
	}
	var rows int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM management_auto_certificate").Scan(&rows); e != nil || rows != 1 {
		t.Fatalf("management_auto_certificate rows = %d err=%v, want 1", rows, e)
	}
}

func TestManagementAutoCertificateRenewsBeforeExpiry(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.ManagementTLSAuto = true
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	if e := a.ensureManagementAutoCertificate(ctx); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	// A 12-hour certificate with 2 hours left is inside the one-third renewal
	// window (4 hours), so the next replica to look must replace it.
	chain, key := testCertificate(t, []string{"localhost"}, 77, now.Add(-10*time.Hour), now.Add(2*time.Hour))
	enc, e := seal(cfg.Key, cfg.KeyID+":management-auto-cert", []byte(key))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.db.Exec(ctx, "UPDATE management_auto_certificate SET chain_pem=$1,key_cipher=$2,key_id=$3,not_before=$4,not_after=$5,updated_at=now()", chain, enc, cfg.KeyID, now.Add(-10*time.Hour), now.Add(2*time.Hour)); e != nil {
		t.Fatal(e)
	}
	b := newTestReplica(t, cfg)
	if e = b.ensureManagementAutoCertificate(ctx); e != nil {
		t.Fatal(e)
	}
	renewed := b.autoManagementCert.Load()
	if renewed == nil || renewed.Leaf == nil || renewed.Leaf.SerialNumber.Int64() == 77 {
		t.Fatal("due self-signed certificate was not renewed")
	}
	if !now.Add(300 * 24 * time.Hour).Before(renewed.Leaf.NotAfter) {
		t.Fatalf("renewed certificate expires too soon: %v", renewed.Leaf.NotAfter)
	}
	var notAfter time.Time
	if e = a.db.QueryRow(ctx, "SELECT not_after FROM management_auto_certificate WHERE id").Scan(&notAfter); e != nil {
		t.Fatal(e)
	}
	if !notAfter.Equal(renewed.Leaf.NotAfter) {
		t.Fatalf("stored not_after %v does not match renewed certificate %v", notAfter, renewed.Leaf.NotAfter)
	}
}

func TestManagementAutoCertificateRealCertificateTakesOver(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.ManagementTLSAuto = true
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	if e := a.ensureManagementAutoCertificate(ctx); e != nil {
		t.Fatal(e)
	}
	autoPair := a.autoManagementCert.Load()
	bootstrap := httptest.NewServer(a.Management())
	defer bootstrap.Close()
	login := setupManagementTestAdmin(t, bootstrap.URL, cfg.BootstrapSecret)
	now := time.Now()
	chain, key := testCertificate(t, []string{"*.example.test"}, 7, now.Add(-time.Hour), now.Add(time.Hour))
	login.call("POST", "/api/certificates", map[string]string{"name": "Management wildcard", "chain_pem": chain, "private_key_pem": key}, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	selectCert := a.ManagementAutoTLSConfig().GetCertificate
	stored, e := selectCert(&tls.ClientHelloInfo{ServerName: "manage.example.test"})
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Equal(stored.Leaf.Raw, autoPair.Leaf.Raw) || stored.Leaf.SerialNumber.Int64() != 7 {
		t.Fatal("matching stored certificate did not take over from the self-signed certificate")
	}
	nameless, e := selectCert(&tls.ClientHelloInfo{ServerName: ""})
	if e != nil || !bytes.Equal(nameless.Leaf.Raw, autoPair.Leaf.Raw) {
		t.Fatalf("IP-address visit did not keep the self-signed certificate: %v", e)
	}
	fallback, e := selectCert(&tls.ClientHelloInfo{ServerName: "other.invalid"})
	if e != nil || !bytes.Equal(fallback.Leaf.Raw, autoPair.Leaf.Raw) {
		t.Fatalf("uncovered name did not fall back to the self-signed certificate: %v", e)
	}
	newer, newerKey := testCertificate(t, []string{"manage.example.test"}, 8, now.Add(-time.Hour), now.Add(2*time.Hour))
	login.call("POST", "/api/certificates", map[string]string{"name": "Management exact", "chain_pem": newer, "private_key_pem": newerKey}, 200)
	if e := a.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	latest, e := selectCert(&tls.ClientHelloInfo{ServerName: "manage.example.test"})
	if e != nil || latest.Leaf.SerialNumber.Int64() != 8 {
		t.Fatalf("newer stored certificate was not selected after refresh: %v", e)
	}
}

func setupManagementTestAdmin(t *testing.T, base, bootstrapSecret string) testAPI {
	t.Helper()
	jar := testCookieJar(t)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	c := testAPI{t, client, base, ""}
	credentials := map[string]string{"username": "auto-admin", "password": "strong auto tls management password", "secret": bootstrapSecret}
	c.call("POST", "/api/setup", credentials, 201)
	var login map[string]any
	c.call("POST", "/api/login", map[string]string{"username": credentials["username"], "password": credentials["password"]}, 200)
	if e := json.Unmarshal(c.call("GET", "/api/me", nil, 200), &login); e != nil {
		t.Fatal(e)
	}
	csrf, ok := login["csrf"].(string)
	if !ok || csrf == "" {
		t.Fatalf("login response carries no csrf token: %v", login)
	}
	c.csrf = csrf
	return c
}

func TestManagementAutoTLSListener(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.ManagementTLSAuto = true
	cfg.ManagementAddr = ":9090"
	a := newTestReplica(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if e := a.ensureManagementAutoCertificate(ctx); e != nil {
		t.Fatal(e)
	}
	autoPair := a.autoManagementCert.Load()
	bootstrap := httptest.NewServer(a.Management())
	defer bootstrap.Close()
	setupManagementTestAdmin(t, bootstrap.URL, cfg.BootstrapSecret)
	var sessionsBefore int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&sessionsBefore); e != nil {
		t.Fatal(e)
	}
	addr := startAutoManagementListener(t, a)
	t.Run("plaintext redirect never serves sign-in", func(t *testing.T) {
		response := writePlaintextRequest(ctx, t, addr, "GET /login HTTP/1.1\r\nHost: "+addr+"\r\n\r\n")
		if !strings.HasPrefix(response, "HTTP/1.1 308") || !strings.Contains(response, "Location: https://"+addr+"/login\r\n") {
			t.Fatalf("plaintext visit was not redirected to the same host and port: %s", response)
		}
		if strings.Contains(response, "Set-Cookie") {
			t.Fatal("plaintext visit received a session cookie")
		}
	})
	t.Run("plaintext login is refused and creates no session", func(t *testing.T) {
		body := testJSONBody(t, map[string]string{"username": "auto-admin", "password": "strong auto tls management password"})
		request := "POST /api/login HTTP/1.1\r\nHost: " + addr + "\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + string(body)
		response := writePlaintextRequest(ctx, t, addr, request)
		if !strings.HasPrefix(response, "HTTP/1.1 308") || strings.Contains(response, "Set-Cookie") {
			t.Fatalf("plaintext login was not refused cleanly: %s", response)
		}
		var sessionsAfter int
		if e := a.db.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&sessionsAfter); e != nil {
			t.Fatal(e)
		}
		if sessionsAfter != sessionsBefore {
			t.Fatalf("plaintext login created a session: %d -> %d", sessionsBefore, sessionsAfter)
		}
	})
	t.Run("malformed plaintext gets a clear refusal", func(t *testing.T) {
		response := writePlaintextRequest(ctx, t, addr, "GET / HTTP/1.1\r\nHost: evil@host\r\n\r\n")
		if !strings.HasPrefix(response, "HTTP/1.1 400") || !strings.Contains(response, "serves HTTPS on this port") {
			t.Fatalf("malformed plaintext request did not get the clear message: %s", response)
		}
	})
	t.Run("TLS by IP address presents the self-signed certificate", func(t *testing.T) {
		ipa := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // self-signed certificate under test
		res := testHTTPGet(t, ipa, "https://"+addr+"/api/setup")
		defer res.Body.Close()
		if res.StatusCode != 200 || res.TLS == nil || len(res.TLS.PeerCertificates) == 0 {
			t.Fatalf("HTTPS by IP address failed: status %d", res.StatusCode)
		}
		if !bytes.Equal(res.TLS.PeerCertificates[0].Raw, autoPair.Leaf.Raw) {
			t.Fatal("IP-address TLS visit did not receive the self-signed certificate")
		}
		if e := res.TLS.PeerCertificates[0].VerifyHostname("127.0.0.1"); e != nil {
			t.Fatalf("self-signed certificate does not cover 127.0.0.1: %v", e)
		}
	})
	t.Run("TLS by name verifies against the self-signed certificate", func(t *testing.T) {
		roots := x509.NewCertPool()
		roots.AddCert(autoPair.Leaf)
		named := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		}}
		res := testHTTPGet(t, named, "https://localhost/livez")
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("HTTPS by name status %d, want 200", res.StatusCode)
		}
	})
	t.Run("login over TLS keeps a Secure session cookie", func(t *testing.T) {
		jar := testCookieJar(t)
		client := &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // self-signed certificate under test
		body := testJSONBody(t, map[string]string{"username": "auto-admin", "password": "strong auto tls management password"})
		req, e := http.NewRequestWithContext(context.Background(), "POST", "https://"+addr+"/api/login", bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "aegis-waf")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("login over TLS status %d", res.StatusCode)
		}
		found := false
		for _, cookie := range res.Cookies() {
			if cookie.Name == "aegis_waf_session" {
				found = true
				if !cookie.Secure || !cookie.HttpOnly {
					t.Fatalf("session cookie over TLS is not Secure or HttpOnly: %+v", cookie)
				}
			}
		}
		if !found {
			t.Fatal("login over TLS returned no session cookie")
		}
		me := testHTTPGet(t, client, "https://"+addr+"/api/me")
		me.Body.Close()
		if me.StatusCode != 200 {
			t.Fatalf("session from login over TLS was not accepted: %d", me.StatusCode)
		}
	})
	t.Run("health check reaches readyz over HTTPS", func(t *testing.T) {
		hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // health check client skips verification
		res := testHTTPGet(t, hc, "https://"+addr+"/readyz")
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("readyz over auto TLS status %d, want 200", res.StatusCode)
		}
	})
}

func writePlaintextRequest(ctx context.Context, t *testing.T, addr, request string) string {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, e := dialer.DialContext(ctx, "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if _, e = io.WriteString(conn, request); e != nil {
		t.Fatal(e)
	}
	if e = conn.SetReadDeadline(time.Now().Add(5 * time.Second)); e != nil {
		t.Fatal(e)
	}
	response, e := io.ReadAll(conn)
	if e != nil && !errors.Is(e, io.EOF) {
		t.Fatalf("read plaintext response: %v", e)
	}
	return string(response)
}

func startAutoManagementListener(t *testing.T, a *App) string {
	t.Helper()
	base := listenChain(t)
	listener, srv := NewServerListener(base, a, ServerListenerConfig{Role: RoleManagement, ManagementTLSAuto: true, MaxHeaderBytes: 1 << 20})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	t.Cleanup(func() {
		if e := srv.Close(); e != nil && !errors.Is(e, http.ErrServerClosed) {
			t.Errorf("close auto management server: %v", e)
		}
		select {
		case e := <-done:
			if e != nil && !errors.Is(e, http.ErrServerClosed) {
				t.Errorf("serve auto management: %v", e)
			}
		case <-time.After(2 * time.Second):
			t.Error("auto management server did not stop")
		}
	})
	return base.Addr().String()
}
