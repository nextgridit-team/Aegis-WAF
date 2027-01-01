package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5"
)

func init() {
	registerSnapshotSection(10, "certificates", (*App).loadSnapshotCertificates)
}

// loadSnapshotCertificates loads the sealed certificate pairs into the
// candidate snapshot's certificate map.
func (a *App) loadSnapshotCertificates(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	warnSkippedCertificates(ctx, tx)
	rows, e := tx.Query(ctx, "SELECT id,chain_pem,key_cipher,key_id FROM certificates WHERE chain_pem<>'' AND key_cipher IS NOT NULL AND key_id IS NOT NULL")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		id, pair, e := a.scanSnapshotCertificate(rows)
		if e != nil {
			return e
		}
		next.certificates[id] = pair
	}
	return rows.Err()
}

// warnSkippedCertificates reports certificates that lost their sealed key
// material. Certificates restored from a configuration bundle carry the public
// chain only (private keys are never exported), so rows without sealed key
// material provide no TLS here. A site restored with such a dependency is
// saved disabled and recovery pending (#410), so it serves no traffic until
// the key is restored or the dependency is waived; the skip below still
// matters for sites enabled before a key was lost. A certificate that loses
// its sealed key material any other way (database corruption, a partial
// restore) is silently losing TLS here — say so, loudly, rather than letting
// the skip mask the damage. The count must run BEFORE the rows query: a query
// issued between tx.Query and the rows drain is refused with "conn busy", and
// the warning would never fire.
func warnSkippedCertificates(ctx context.Context, tx pgx.Tx) {
	var skippedCerts int64
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM certificates WHERE chain_pem<>'' AND (key_cipher IS NULL OR key_id IS NULL)").Scan(&skippedCerts); e == nil && skippedCerts > 0 {
		slog.Warn("config load: skipping certificate(s) without sealed key material; TLS cannot be served until they are re-keyed", "count", skippedCerts)
	}
}

// scanSnapshotCertificate decodes one certificate row into a usable TLS pair.
func (a *App) scanSnapshotCertificate(rows pgx.Rows) (int64, *tls.Certificate, error) {
	var id int64
	var chain, kid string
	var enc []byte
	if e := rows.Scan(&id, &chain, &enc, &kid); e != nil {
		return 0, nil, e
	}
	sealingKey, e := a.cfg.keyFor(kid)
	if e != nil {
		return 0, nil, errors.New("unknown encryption key identifier")
	}
	key, e := open(sealingKey, kid+":certificate", enc)
	if e != nil {
		return 0, nil, e
	}
	pair, e := tls.X509KeyPair([]byte(chain), key)
	if e != nil {
		return 0, nil, e
	}
	pair.Leaf, e = x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return 0, nil, e
	}
	return id, &pair, nil
}
