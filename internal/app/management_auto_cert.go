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
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// managementAutoCertLifetime is the validity of a generated self-signed
	// management certificate.
	managementAutoCertLifetime = 365 * 24 * time.Hour
	// managementAutoCertMaxRenewEarly mirrors the stored-certificate renewal
	// default: at most 30 days before expiry, or one third of the lifetime
	// when that is shorter.
	managementAutoCertMaxRenewEarly = 30 * 24 * time.Hour
	// managementAutoCertAADSuffix binds the sealed private key to its purpose.
	managementAutoCertAADSuffix = ":management-auto-cert"
	// managementAutoCertLockKey is the transaction advisory lock that
	// serialises creation and renewal across replicas.
	managementAutoCertLockKey = 700043
)

// PrepareManagementAutoTLS creates or loads the shared self-signed management
// certificate before the management listener starts serving in auto mode. It
// runs schema initialization when this replica has not done so, so a first
// start serves HTTPS without waiting for the background loop.
func (a *App) PrepareManagementAutoTLS(ctx context.Context) error {
	if !a.cfg.ManagementTLSAuto {
		return nil
	}
	if !a.initialized.Load() {
		if e := retryDeadlocked(ctx, a.initialize); e != nil {
			return e
		}
	}
	return a.ensureManagementAutoCertificate(ctx)
}

// refreshManagementAutoCertificate keeps the self-signed management
// certificate current in the background loop: nothing is queried until the
// cached certificate is missing or due for renewal.
func (a *App) refreshManagementAutoCertificate(ctx context.Context) error {
	if !a.cfg.ManagementTLSAuto {
		return nil
	}
	if pair := a.autoManagementCert.Load(); pair != nil && !managementAutoCertRenewalDue(pair, time.Now()) {
		return nil
	}
	return a.ensureManagementAutoCertificate(ctx)
}

func (a *App) ensureManagementAutoCertificate(ctx context.Context) error {
	if pair := a.autoManagementCert.Load(); pair != nil && !managementAutoCertRenewalDue(pair, time.Now()) {
		return nil
	}
	pair, e := a.loadOrIssueManagementAutoCertificate(ctx, time.Now())
	if e != nil {
		return e
	}
	a.autoManagementCert.Store(pair)
	return nil
}

// loadOrIssueManagementAutoCertificate reads the shared row under an advisory
// lock and issues a replacement only when no usable certificate exists or the
// stored one is due for renewal. Two replicas starting together serialise on
// the lock, so the second reads what the first stored.
func (a *App) loadOrIssueManagementAutoCertificate(ctx context.Context, now time.Time) (*tls.Certificate, error) {
	var pair *tls.Certificate
	e := a.withManagementAutoCertTx(ctx, func(tx pgx.Tx) error {
		loaded, e := a.readManagementAutoCertificate(ctx, tx)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return e
		}
		if loaded != nil && !managementAutoCertRenewalDue(loaded, now) {
			pair = loaded
			return nil
		}
		issued, e := a.issueManagementAutoCertificate(ctx, tx, now)
		if e != nil {
			return e
		}
		pair = issued
		return nil
	})
	if e != nil {
		return nil, e
	}
	return pair, nil
}

// withManagementAutoCertTx runs fn in one transaction holding the shared
// certificate's advisory lock, so concurrent replicas serialise.
func (a *App) withManagementAutoCertTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer func() {
		if r := tx.Rollback(ctx); r != nil && !errors.Is(r, pgx.ErrTxClosed) {
			slog.Warn("rollback self-signed management certificate transaction", "error", r)
		}
	}()
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", managementAutoCertLockKey); e != nil {
		return e
	}
	if e = fn(tx); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// readManagementAutoCertificate returns nil, nil when the stored row exists
// but cannot be opened or parsed, so the caller issues a fresh certificate.
func (a *App) readManagementAutoCertificate(ctx context.Context, tx pgx.Tx) (*tls.Certificate, error) {
	var chain, kid string
	var enc []byte
	if e := tx.QueryRow(ctx, "SELECT chain_pem,key_cipher,key_id FROM management_auto_certificate WHERE id").Scan(&chain, &enc, &kid); e != nil {
		return nil, e
	}
	pair, e := a.openManagementAutoCertificate(chain, enc, kid)
	if e != nil {
		slog.Warn("stored self-signed management certificate is unusable; issuing a new one", "error", e)
		return nil, nil
	}
	return pair, nil
}

func (a *App) openManagementAutoCertificate(chain string, enc []byte, kid string) (*tls.Certificate, error) {
	sealingKey, e := a.cfg.keyFor(kid)
	if e != nil {
		return nil, e
	}
	keyPEM, e := open(sealingKey, kid+managementAutoCertAADSuffix, enc)
	if e != nil {
		return nil, e
	}
	defer clear(keyPEM)
	pair, e := tls.X509KeyPair([]byte(chain), keyPEM)
	if e != nil {
		return nil, e
	}
	pair.Leaf, e = x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return nil, e
	}
	return &pair, nil
}

func (a *App) issueManagementAutoCertificate(ctx context.Context, tx pgx.Tx, now time.Time) (*tls.Certificate, error) {
	chain, keyPEM, e := generateSelfSignedManagementCertificate(now)
	if e != nil {
		return nil, e
	}
	defer clear(keyPEM)
	enc, e := seal(a.cfg.Key, a.cfg.KeyID+managementAutoCertAADSuffix, keyPEM)
	if e != nil {
		return nil, e
	}
	pair, e := tls.X509KeyPair([]byte(chain), keyPEM)
	if e != nil {
		return nil, e
	}
	pair.Leaf, e = x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO management_auto_certificate(id,chain_pem,key_cipher,key_id,not_before,not_after,updated_at)
		VALUES(true,$1,$2,$3,$4,$5,now())
		ON CONFLICT (id) DO UPDATE SET chain_pem=EXCLUDED.chain_pem,key_cipher=EXCLUDED.key_cipher,key_id=EXCLUDED.key_id,not_before=EXCLUDED.not_before,not_after=EXCLUDED.not_after,updated_at=now()`,
		chain, enc, a.cfg.KeyID, pair.Leaf.NotBefore, pair.Leaf.NotAfter); e != nil {
		return nil, e
	}
	slog.Info("management TLS issued a self-signed certificate; compare its SHA-256 fingerprint with the browser warning before accepting",
		"fingerprint_sha256", certificateFingerprint(pair.Leaf.Raw), "not_after", pair.Leaf.NotAfter)
	return &pair, nil
}

// managementAutoCertRenewalDue reports whether the cached certificate is
// missing, expired or inside its renewal window (one third of its lifetime,
// at most 30 days before expiry).
func managementAutoCertRenewalDue(pair *tls.Certificate, now time.Time) bool {
	if pair == nil || pair.Leaf == nil {
		return true
	}
	early := pair.Leaf.NotAfter.Sub(pair.Leaf.NotBefore) / 3
	if early > managementAutoCertMaxRenewEarly {
		early = managementAutoCertMaxRenewEarly
	}
	return !now.Before(pair.Leaf.NotAfter.Add(-early))
}

func generateSelfSignedManagementCertificate(now time.Time) (string, []byte, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", nil, e
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, e := rand.Int(rand.Reader, serialLimit)
	if e != nil {
		return "", nil, e
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"Aegis WAF"}, CommonName: "Aegis WAF management (self-signed)"},
		DNSNames:              managementAutoCertDNSNames(),
		IPAddresses:           managementAutoCertIPAddresses(),
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(managementAutoCertLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		return "", nil, e
	}
	pkcs8, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return "", nil, e
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	clear(pkcs8)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), keyPEM, nil
}

func managementAutoCertDNSNames() []string {
	names := []string{"localhost"}
	host, e := os.Hostname()
	if e != nil {
		return names
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host != "" && host != "localhost" && len(host) <= 253 {
		names = append(names, host)
	}
	return names
}

// managementAutoCertIPAddresses lists loopback and this host's interface
// addresses so an IP-address visit is still covered when the client's address
// is one the container can see. A host-side address NATed to a container is
// not visible here; the browser warning covers that visit.
func managementAutoCertIPAddresses() []net.IP {
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	fields, e := net.Interfaces()
	if e != nil {
		return ips
	}
	seen := map[string]bool{}
	for _, ip := range ips {
		seen[ip.String()] = true
	}
	for _, iface := range fields {
		addrs, e := iface.Addrs()
		if e != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsUnspecified() || seen[ipNet.IP.String()] {
				continue
			}
			seen[ipNet.IP.String()] = true
			ips = append(ips, ipNet.IP)
		}
	}
	return ips
}

// certificateFingerprint formats the SHA-256 fingerprint of a DER certificate
// the way `openssl x509 -fingerprint -sha256` prints it, so an operator can
// compare the browser warning with that output.
func certificateFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
