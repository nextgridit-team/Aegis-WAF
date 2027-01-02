package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

type managementLocalAddressConn struct {
	net.Conn
	local net.Addr
}

func (c managementLocalAddressConn) LocalAddr() net.Addr { return c.local }

func managementNoServerNameCertificate(t *testing.T, dnsNames []string, ips []net.IP, serial int64, notAfter time.Time) *tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	commonName := ""
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	} else if len(ips) > 0 {
		commonName = ips[0].String()
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, _, e := parseCertificate(string(chain), string(keyPEM), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	return &pair
}

func managementHelloForLocalAddress(local string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{Conn: managementLocalAddressConn{local: &net.TCPAddr{IP: net.ParseIP(local), Port: 9090}}}
}

func startManagementStoredListener(t *testing.T, a *App) string {
	t.Helper()
	var lc net.ListenConfig
	base, e := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listener, srv := NewServerListener(base, a, ServerListenerConfig{
		Role:           RoleManagement,
		Addr:           base.Addr().String(),
		ManagementTLS:  ManagementTLSStored,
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

func TestManagementStoredTLSNoServerNameUsesManagementCertificate(t *testing.T) {
	now := time.Now()
	management := managementNoServerNameCertificate(t, []string{"manage.example.test"}, []net.IP{net.ParseIP("127.0.0.1")}, 21, now.Add(48*time.Hour))
	site := managementNoServerNameCertificate(t, []string{"site.example.test"}, nil, 22, now.Add(90*24*time.Hour))
	a := &App{}
	a.cfg.ManagementTLS = ManagementTLSStored
	a.active.Store(&snapshot{routes: map[string]*route{}, certificates: map[int64]*tls.Certificate{1: management, 2: site}})
	selectCert := a.ManagementTLSConfig().GetCertificate
	for name, hello := range map[string]*tls.ClientHelloInfo{
		"loopback local address":   managementHelloForLocalAddress("127.0.0.1"),
		"uncovered bridge address": managementHelloForLocalAddress("172.18.0.5"),
		"missing connection info":  {},
	} {
		got, e := selectCert(hello)
		if e != nil {
			t.Fatalf("%s: %v", name, e)
		}
		if got != management {
			t.Fatalf("%s: selected an unrelated certificate instead of the management certificate", name)
		}
	}
	if got, e := selectCert(&tls.ClientHelloInfo{ServerName: "site.example.test"}); e != nil || got != site {
		t.Fatal("server name selection no longer selects the site certificate", e)
	}
}

func TestManagementStoredTLSNoServerNamePrefersLocalAddressCertificate(t *testing.T) {
	now := time.Now()
	local := managementNoServerNameCertificate(t, []string{"local.example.test"}, []net.IP{net.ParseIP("172.18.0.5")}, 31, now.Add(24*time.Hour))
	loopback := managementNoServerNameCertificate(t, []string{"loopback.example.test"}, []net.IP{net.ParseIP("127.0.0.1")}, 32, now.Add(90*24*time.Hour))
	a := &App{}
	a.cfg.ManagementTLS = ManagementTLSStored
	a.active.Store(&snapshot{routes: map[string]*route{}, certificates: map[int64]*tls.Certificate{1: local, 2: loopback}})
	got, e := a.ManagementTLSConfig().GetCertificate(managementHelloForLocalAddress("172.18.0.5"))
	if e != nil {
		t.Fatal(e)
	}
	if got != local {
		t.Fatal("a loopback certificate was selected over the certificate covering the connection's local address")
	}
}

func TestManagementStoredTLSNoServerNameFallsBackWithoutCoveringCertificate(t *testing.T) {
	now := time.Now()
	hostName := managementNoServerNameCertificate(t, []string{"manage.example.test"}, nil, 41, now.Add(48*time.Hour))
	expired := managementNoServerNameCertificate(t, []string{"expired.example.test"}, nil, 42, now.Add(48*time.Hour))
	expired.Leaf.NotAfter = now.Add(-time.Minute)
	certs := &snapshot{routes: map[string]*route{}, certificates: map[int64]*tls.Certificate{1: hostName, 2: expired}}
	a := &App{}
	a.cfg.ManagementTLS = ManagementTLSStored
	a.active.Store(certs)
	selectCert := a.ManagementTLSConfig().GetCertificate
	for name, hello := range map[string]*tls.ClientHelloInfo{
		"loopback local address":   managementHelloForLocalAddress("127.0.0.1"),
		"uncovered bridge address": managementHelloForLocalAddress("172.18.0.5"),
		"missing connection info":  {},
	} {
		got, e := selectCert(hello)
		if e != nil {
			t.Fatalf("%s: %v", name, e)
		}
		if got != hostName {
			t.Fatalf("%s: selected a different certificate than the newest valid stored certificate", name)
		}
	}
	if _, e := selectCert(&tls.ClientHelloInfo{ServerName: "uncovered.example.test"}); e == nil {
		t.Fatal("an uncovered server name was accepted")
	}
	auto := &App{}
	auto.cfg.ManagementTLS = ManagementTLSAuto
	auto.active.Store(certs)
	autoCert := managementNoServerNameCertificate(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 43, now.Add(90*24*time.Hour))
	auto.autoTLS.cert.Store(autoCert)
	got, e := auto.ManagementTLSConfig().GetCertificate(managementHelloForLocalAddress("172.18.0.5"))
	if e != nil {
		t.Fatal(e)
	}
	if got != autoCert {
		t.Fatal("auto mode did not keep the self-signed certificate for an uncovered address")
	}
}

func TestManagementStoredTLSHealthcheckPassesWithHostNameCertificate(t *testing.T) {
	now := time.Now()
	hostName := managementNoServerNameCertificate(t, []string{"manage.example.test"}, nil, 51, now.Add(48*time.Hour))
	a := &App{}
	a.cfg.ManagementTLS = ManagementTLSStored
	a.active.Store(&snapshot{routes: map[string]*route{}, certificates: map[int64]*tls.Certificate{1: hostName}})
	addr := startManagementStoredListener(t, a)
	req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/readyz", nil)
	if e != nil {
		t.Fatal(e)
	}
	res, e := managementHTTPSClient(nil).Do(req)
	if e != nil {
		t.Fatalf("healthcheck request failed: %v", e)
	}
	if closeErr := res.Body.Close(); closeErr != nil {
		t.Errorf("close healthcheck response: %v", closeErr)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("healthcheck status = %d, want 200", res.StatusCode)
	}
	if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || !bytes.Equal(res.TLS.PeerCertificates[0].Raw, hostName.Leaf.Raw) {
		t.Fatal("healthcheck did not receive the stored host name certificate")
	}
}
