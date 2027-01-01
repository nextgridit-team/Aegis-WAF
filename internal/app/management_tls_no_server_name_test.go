package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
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

func TestManagementStoredTLSNoServerNameRefusesUnrelatedSiteCertificate(t *testing.T) {
	now := time.Now()
	site := managementNoServerNameCertificate(t, []string{"site.example.test"}, nil, 41, now.Add(90*24*time.Hour))
	a := &App{}
	a.cfg.ManagementTLS = ManagementTLSStored
	a.active.Store(&snapshot{routes: map[string]*route{}, certificates: map[int64]*tls.Certificate{1: site}})
	if _, e := a.ManagementTLSConfig().GetCertificate(managementHelloForLocalAddress("172.18.0.5")); e == nil {
		t.Fatal("a connection without a server name selected a certificate for an unrelated site hostname")
	}
}
