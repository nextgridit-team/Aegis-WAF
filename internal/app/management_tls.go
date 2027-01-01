package app

import (
	"crypto/tls"
	"errors"
	"net"
	"time"
)

// ManagementTLSConfig returns the management listener's TLS configuration from
// cached certificates independently of public-site routing. This allows
// recovery/setup with an uploaded or ACME-issued wildcard before any upstream
// application exists. Private keys never leave the process in plaintext. In
// MANAGEMENT_TLS=auto mode a stored matching certificate is preferred and the
// stored self-signed certificate is the fallback when none fits.
func (a *App) ManagementTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert, e := a.selectStoredManagementCertificate(hello, time.Now())
		if e == nil {
			return cert, nil
		}
		if a.cfg.ManagementTLS == ManagementTLSAuto {
			return a.managementAutoCertificate()
		}
		return nil, e
	}}
}

// selectStoredManagementCertificate returns the newest currently valid stored
// certificate that covers the requested server name. In auto mode a request
// without a server name (an IP-address visit) matches stored certificates by
// the local address the browser connected to; when none fits, the self-signed
// fallback answers it.
func (a *App) selectStoredManagementCertificate(hello *tls.ClientHelloInfo, now time.Time) (*tls.Certificate, error) {
	snapshot := a.active.Load()
	if snapshot == nil {
		return nil, errors.New("management certificates are not loaded")
	}
	name := requestHost(hello.ServerName)
	if name == "" && a.cfg.ManagementTLS == ManagementTLSAuto {
		name = localManagementAddress(hello)
		if name == "" {
			return nil, errors.New("no stored management certificate covers an address without a server name")
		}
	}
	var selected *tls.Certificate
	var selectedID int64
	for id, pair := range snapshot.certificates {
		if !managementCertificateFits(pair, name, now) {
			continue
		}
		if managementCertificateNewer(pair, id, selected, selectedID) {
			selected = pair
			selectedID = id
		}
	}
	if selected == nil {
		return nil, errors.New("no currently valid management certificate for hostname")
	}
	return selected, nil
}

func managementCertificateFits(pair *tls.Certificate, name string, now time.Time) bool {
	if pair == nil || pair.Leaf == nil {
		return false
	}
	if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return false
	}
	return name == "" || pair.Leaf.VerifyHostname(name) == nil
}

// localManagementAddress returns the non-unspecified local IP address a
// no-SNI connection reached, so a stored certificate carrying that IP SAN can
// still fit an IP-address visit.
func localManagementAddress(hello *tls.ClientHelloInfo) string {
	if hello == nil || hello.Conn == nil {
		return ""
	}
	addr, ok := hello.Conn.LocalAddr().(*net.TCPAddr)
	if !ok || addr.IP == nil || addr.IP.IsUnspecified() {
		return ""
	}
	return addr.IP.String()
}

func managementCertificateNewer(pair *tls.Certificate, id int64, selected *tls.Certificate, selectedID int64) bool {
	if selected == nil {
		return true
	}
	if pair.Leaf.NotAfter.After(selected.Leaf.NotAfter) {
		return true
	}
	return pair.Leaf.NotAfter.Equal(selected.Leaf.NotAfter) && id < selectedID
}
