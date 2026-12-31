package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// managementAutoCertLifetime is how long a generated self-signed
	// management certificate stays valid.
	managementAutoCertLifetime = 90 * 24 * time.Hour
	// managementAutoCertRenewBefore is the remaining lifetime at which the
	// certificate is replaced before it can expire.
	managementAutoCertRenewBefore = 30 * 24 * time.Hour
)

// managementAutoTLS holds the current in-memory self-signed management
// certificate. This release keeps the v1.0 database schema unchanged, so the
// certificate is not persisted: a restart or another replica generates its own
// certificate and an operator replaces it with a stored certificate to keep one
// stable.
type managementAutoTLS struct {
	mu     sync.Mutex
	cert   atomic.Pointer[tls.Certificate]
	logged string
}

// managementAutoCertNeedsRenewal reports whether the certificate is absent,
// expired, or close enough to expiry that it must be replaced before use.
func managementAutoCertNeedsRenewal(leaf *x509.Certificate, now time.Time) bool {
	if leaf == nil {
		return true
	}
	return !now.Before(leaf.NotAfter.Add(-managementAutoCertRenewBefore))
}

// ensureManagementAutoCertificate loads the in-memory self-signed management
// certificate, generating or renewing it when needed. It is a no-op unless
// MANAGEMENT_TLS=auto.
func (a *App) ensureManagementAutoCertificate() (*tls.Certificate, error) {
	if a.cfg.ManagementTLS != ManagementTLSAuto {
		return nil, nil
	}
	a.autoTLS.mu.Lock()
	defer a.autoTLS.mu.Unlock()
	now := time.Now()
	if current := a.autoTLS.cert.Load(); current != nil && current.Leaf != nil && !managementAutoCertNeedsRenewal(current.Leaf, now) {
		return current, nil
	}
	cert, e := generateManagementAutoCert(now, managementAutoCertLifetime)
	if e != nil {
		return nil, e
	}
	a.autoTLS.cert.Store(cert)
	a.logManagementAutoCert(cert)
	return cert, nil
}

// managementAutoCertificate returns the cached certificate, generating one
// when the cache is empty or the certificate is due for renewal.
func (a *App) managementAutoCertificate() (*tls.Certificate, error) {
	now := time.Now()
	current := a.autoTLS.cert.Load()
	if current != nil && current.Leaf != nil && !managementAutoCertNeedsRenewal(current.Leaf, now) {
		return current, nil
	}
	cert, e := a.ensureManagementAutoCertificate()
	if e == nil && cert != nil {
		return cert, nil
	}
	if e == nil {
		e = errors.New("automatic management certificate is unavailable")
	}
	return nil, e
}

func (a *App) logManagementAutoCert(cert *tls.Certificate) {
	fingerprint := managementCertFingerprintSHA256(cert.Leaf)
	if fingerprint == a.autoTLS.logged {
		return
	}
	a.autoTLS.logged = fingerprint
	slog.Info("generated self-signed management TLS certificate", "sha256_fingerprint", fingerprint, "not_after", cert.Leaf.NotAfter)
}

// managementCertFingerprintSHA256 formats a certificate's SHA-256 fingerprint
// the way openssl x509 prints it, so an operator can compare the two.
func managementCertFingerprintSHA256(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	parts := make([]string, 0, len(sum))
	for _, b := range sum {
		parts = append(parts, fmt.Sprintf("%02X", b))
	}
	return strings.Join(parts, ":")
}

// generateManagementAutoCert creates a self-signed management certificate for
// localhost, 127.0.0.1 and ::1. It is used when no stored certificate covers
// the requested management hostname.
func generateManagementAutoCert(now time.Time, lifetime time.Duration) (*tls.Certificate, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, e
	}
	serial.Add(serial, big.NewInt(1))
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Aegis WAF management"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		return nil, e
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		return nil, e
	}
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, e
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	pair, e := tls.X509KeyPair(chainPEM, keyPEM)
	if e != nil {
		return nil, e
	}
	pair.Leaf = leaf
	return &pair, nil
}
