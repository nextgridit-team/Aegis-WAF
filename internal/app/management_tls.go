package app

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"
)

// Management TLS selects from cached certificates independently of public-site
// routing. This allows recovery/setup with an uploaded or ACME-issued wildcard
// before any upstream application exists. Private keys never leave the process in plaintext.
func (a *App) ManagementTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		snapshot := a.active.Load()
		if snapshot == nil {
			return nil, errors.New("management certificates are not loaded")
		}
		if selected := selectManagementCertificateAny(snapshot.certificates, requestHost(hello.ServerName), time.Now()); selected != nil {
			return selected, nil
		}
		return nil, errors.New("no currently valid management certificate for hostname")
	}}
}

// ManagementAutoTLSConfig is the MANAGEMENT_TLS=auto handshake: a stored
// certificate that covers the client's server name wins as soon as the
// configuration snapshot loads it, and the self-signed certificate stored in
// PostgreSQL answers every other handshake, including an IP-address visit that
// sends no server name.
func (a *App) ManagementAutoTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := requestHost(hello.ServerName)
		if name != "" {
			if snapshot := a.active.Load(); snapshot != nil {
				if selected := selectManagementCertificateNamed(snapshot.certificates, name, time.Now()); selected != nil {
					return selected, nil
				}
			}
		}
		if pair := a.autoManagementCert.Load(); pair != nil {
			return pair, nil
		}
		return nil, errors.New("no management certificate available yet")
	}}
}

// selectManagementCertificateNamed picks the currently valid certificate with
// the longest remaining life whose names cover name, preferring the lowest id
// on a tie. An empty name selects nothing.
func selectManagementCertificateNamed(certs map[int64]*tls.Certificate, name string, now time.Time) *tls.Certificate {
	if name == "" {
		return nil
	}
	return selectManagementCertificate(certs, now, func(leaf *x509.Certificate) bool {
		return leaf.VerifyHostname(name) == nil
	})
}

// selectManagementCertificateAny is the MANAGEMENT_TLS=true selection: a
// client that sent no server name may receive any valid certificate, matching
// the behaviour before MANAGEMENT_TLS=auto existed.
func selectManagementCertificateAny(certs map[int64]*tls.Certificate, name string, now time.Time) *tls.Certificate {
	return selectManagementCertificate(certs, now, func(leaf *x509.Certificate) bool {
		return name == "" || leaf.VerifyHostname(name) == nil
	})
}

func selectManagementCertificate(certs map[int64]*tls.Certificate, now time.Time, matches func(*x509.Certificate) bool) *tls.Certificate {
	var selected *tls.Certificate
	var selectedID int64
	for id, pair := range certs {
		if !usableManagementCertificate(pair, now) || !matches(pair.Leaf) {
			continue
		}
		if selected == nil || certificateOutranks(pair.Leaf, id, selected.Leaf, selectedID) {
			selected, selectedID = pair, id
		}
	}
	return selected
}

func usableManagementCertificate(pair *tls.Certificate, now time.Time) bool {
	return pair != nil && pair.Leaf != nil && !now.Before(pair.Leaf.NotBefore) && now.Before(pair.Leaf.NotAfter)
}

func certificateOutranks(candidate *x509.Certificate, candidateID int64, current *x509.Certificate, currentID int64) bool {
	if candidate.NotAfter.After(current.NotAfter) {
		return true
	}
	return candidate.NotAfter.Equal(current.NotAfter) && candidateID < currentID
}
