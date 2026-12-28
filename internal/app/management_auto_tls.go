package app

import (
	"context"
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

	"github.com/jackc/pgx/v5"
)

const (
	// managementAutoCertLifetime is how long a generated self-signed
	// management certificate stays valid.
	managementAutoCertLifetime = 90 * 24 * time.Hour
	// managementAutoCertRenewBefore is the remaining lifetime at which the
	// certificate is replaced before it can expire.
	managementAutoCertRenewBefore = 30 * 24 * time.Hour
	// managementAutoCertAAD is the AAD suffix used to seal the private key.
	managementAutoCertAAD = ":management-tls"
	// managementAutoCertLock serializes generation and renewal across
	// replicas sharing one database.
	managementAutoCertLock = int64(700043)
)

// managementAutoTLS holds the current self-signed management certificate. The
// certificate is persisted encrypted in PostgreSQL so restarts and replicas
// share the same one; the pointer is only a cache of the stored row.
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

// ensureManagementAutoCertificate loads the stored self-signed management
// certificate, creating or renewing it when needed. It is a no-op unless
// MANAGEMENT_TLS=auto.
func (a *App) ensureManagementAutoCertificate(ctx context.Context) (*tls.Certificate, error) {
	if a.cfg.ManagementTLS != ManagementTLSAuto {
		return nil, nil
	}
	a.autoTLS.mu.Lock()
	defer a.autoTLS.mu.Unlock()
	now := time.Now()
	if current := a.autoTLS.cert.Load(); current != nil && !managementAutoCertNeedsRenewal(current.Leaf, now) {
		return current, nil
	}
	cert, changed, e := a.loadOrCreateManagementAutoCert(ctx, now)
	if e != nil {
		return nil, e
	}
	a.autoTLS.cert.Store(cert)
	event := "using stored self-signed management TLS certificate"
	if changed {
		event = "generated self-signed management TLS certificate"
	}
	a.logManagementAutoCert(cert, event)
	return cert, nil
}

// managementAutoCertificate returns the cached certificate, loading or
// creating the stored one with a bounded context when the cache is empty or
// the certificate is due for renewal. A still-valid cached certificate keeps
// serving if the database is unavailable while renewal is attempted.
func (a *App) managementAutoCertificate() (*tls.Certificate, error) {
	now := time.Now()
	current := a.autoTLS.cert.Load()
	if current != nil && !managementAutoCertNeedsRenewal(current.Leaf, now) {
		return current, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cert, e := a.ensureManagementAutoCertificate(ctx)
	if e == nil && cert != nil {
		return cert, nil
	}
	if e == nil {
		e = errors.New("automatic management certificate is unavailable")
	}
	if current != nil && current.Leaf != nil && !now.Before(current.Leaf.NotBefore) && now.Before(current.Leaf.NotAfter) {
		slog.Warn("automatic management certificate renewal unavailable; serving the current certificate until expiry", "error", e)
		return current, nil
	}
	return nil, e
}

func (a *App) logManagementAutoCert(cert *tls.Certificate, event string) {
	fingerprint := managementCertFingerprintSHA256(cert.Leaf)
	if fingerprint == a.autoTLS.logged {
		return
	}
	a.autoTLS.logged = fingerprint
	slog.Info(event, "sha256_fingerprint", fingerprint, "not_after", cert.Leaf.NotAfter)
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

// loadOrCreateManagementAutoCert reads the stored certificate and falls back
// to a locked replacement transaction when it is missing or due for renewal.
func (a *App) loadOrCreateManagementAutoCert(ctx context.Context, now time.Time) (*tls.Certificate, bool, error) {
	cert, e := a.readManagementAutoCert(ctx, a.db)
	if e != nil {
		return nil, false, e
	}
	if cert != nil && !managementAutoCertNeedsRenewal(cert.Leaf, now) {
		return cert, false, nil
	}
	return a.replaceManagementAutoCert(ctx, now)
}

// replaceManagementAutoCert re-checks the row under an advisory transaction
// lock so two replicas starting together agree on one certificate, then
// generates and stores a fresh one only when the stored row is still missing
// or due.
func (a *App) replaceManagementAutoCert(ctx context.Context, now time.Time) (*tls.Certificate, bool, error) {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return nil, false, e
	}
	defer func() {
		if re := tx.Rollback(ctx); re != nil && !errors.Is(re, pgx.ErrTxClosed) {
			slog.Debug("rollback automatic management certificate transaction failed", "error", re)
		}
	}()
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", managementAutoCertLock); e != nil {
		return nil, false, e
	}
	existing, e := a.reuseManagementAutoCert(ctx, tx, now)
	if e != nil {
		return nil, false, e
	}
	if existing != nil {
		if e = tx.Commit(ctx); e != nil {
			return nil, false, e
		}
		return existing, false, nil
	}
	cert, e := a.writeManagementAutoCert(ctx, tx, now)
	if e != nil {
		return nil, false, e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, false, e
	}
	return cert, true, nil
}

// reuseManagementAutoCert returns the stored certificate when it is still
// outside the renewal window, or nil when a replacement must be written.
func (a *App) reuseManagementAutoCert(ctx context.Context, tx pgx.Tx, now time.Time) (*tls.Certificate, error) {
	existing, e := a.readManagementAutoCert(ctx, tx)
	if e != nil {
		return nil, e
	}
	if existing != nil && !managementAutoCertNeedsRenewal(existing.Leaf, now) {
		return existing, nil
	}
	return nil, nil
}

func (a *App) writeManagementAutoCert(ctx context.Context, tx pgx.Tx, now time.Time) (*tls.Certificate, error) {
	cert, chainPEM, keyPEM, e := generateManagementAutoCert(now, managementAutoCertLifetime)
	if e != nil {
		return nil, e
	}
	defer clear(keyPEM)
	enc, e := seal(a.cfg.Key, a.cfg.KeyID+managementAutoCertAAD, keyPEM)
	if e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO management_auto_certificate(id,chain_pem,key_cipher,key_id,not_before,not_after,updated_at)
VALUES(true,$1,$2,$3,$4,$5,now())
ON CONFLICT (id) DO UPDATE SET chain_pem=EXCLUDED.chain_pem,key_cipher=EXCLUDED.key_cipher,key_id=EXCLUDED.key_id,not_before=EXCLUDED.not_before,not_after=EXCLUDED.not_after,updated_at=now()`,
		string(chainPEM), enc, a.cfg.KeyID, cert.Leaf.NotBefore, cert.Leaf.NotAfter); e != nil {
		return nil, e
	}
	return cert, nil
}

// readManagementAutoCert returns the stored certificate, or nil when the row
// is missing or cannot be decoded and a fresh certificate should be generated.
func (a *App) readManagementAutoCert(ctx context.Context, q rowQuerier) (*tls.Certificate, error) {
	var chain, kid string
	var cipher []byte
	e := q.QueryRow(ctx, "SELECT chain_pem,key_cipher,key_id FROM management_auto_certificate WHERE id").Scan(&chain, &cipher, &kid)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	cert, e := a.decodeManagementAutoCert(chain, cipher, kid)
	if e != nil {
		slog.Warn("stored self-signed management TLS certificate is unreadable; generating a replacement", "error", e)
		return nil, nil
	}
	return cert, nil
}

func (a *App) decodeManagementAutoCert(chain string, cipher []byte, kid string) (*tls.Certificate, error) {
	sealingKey, e := a.cfg.keyFor(kid)
	if e != nil {
		return nil, e
	}
	plain, e := open(sealingKey, kid+managementAutoCertAAD, cipher)
	if e != nil {
		return nil, e
	}
	defer clear(plain)
	pair, e := tls.X509KeyPair([]byte(chain), plain)
	if e != nil {
		return nil, e
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return nil, e
	}
	pair.Leaf = leaf
	return &pair, nil
}

func generateManagementAutoCert(now time.Time, lifetime time.Duration) (*tls.Certificate, []byte, []byte, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, nil, nil, e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, nil, nil, e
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
		return nil, nil, nil, e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, nil, nil, e
	}
	defer clear(keyDER)
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, e := tls.X509KeyPair(chainPEM, keyPEM)
	if e != nil {
		clear(keyPEM)
		return nil, nil, nil, e
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		clear(keyPEM)
		return nil, nil, nil, e
	}
	pair.Leaf = leaf
	return &pair, chainPEM, keyPEM, nil
}
