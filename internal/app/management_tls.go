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
// certificate that covers the requested server name. A request without a
// server name (an IP-address visit) matches stored certificates by the local
// address the connection reached, then by a loopback name, so it keeps a
// certificate covering the address instead of selecting one for an unrelated
// site hostname. In auto mode the self-signed fallback answers when none fits.
func (a *App) selectStoredManagementCertificate(hello *tls.ClientHelloInfo, now time.Time) (*tls.Certificate, error) {
	snapshot := a.active.Load()
	if snapshot == nil {
		return nil, errors.New("management certificates are not loaded")
	}
	for _, name := range managementCertificateNames(hello) {
		if selected := newestStoredCertificateForName(snapshot.certificates, name, now); selected != nil {
			return selected, nil
		}
	}
	return nil, errors.New("no currently valid management certificate for hostname")
}

// managementCertificateNames returns the names a connection may be matched
// against in selection order. A server name selects only that name. Without
// one the local address of the connection comes first, then the loopback
// names a published loopback port or local tooling validates.
func managementCertificateNames(hello *tls.ClientHelloInfo) []string {
	if name := requestHost(hello.ServerName); name != "" {
		return []string{name}
	}
	names := make([]string, 0, 4)
	if name := localManagementAddress(hello); name != "" {
		names = append(names, name)
	}
	for _, name := range []string{"127.0.0.1", "::1", "localhost"} {
		if !managementNameInList(names, name) {
			names = append(names, name)
		}
	}
	return names
}

func managementNameInList(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

func newestStoredCertificateForName(certificates map[int64]*tls.Certificate, name string, now time.Time) *tls.Certificate {
	var selected *tls.Certificate
	var selectedID int64
	for id, pair := range certificates {
		if !managementCertificateFits(pair, name, now) {
			continue
		}
		if managementCertificateNewer(pair, id, selected, selectedID) {
			selected = pair
			selectedID = id
		}
	}
	return selected
}

func managementCertificateFits(pair *tls.Certificate, name string, now time.Time) bool {
	if pair == nil || pair.Leaf == nil || name == "" {
		return false
	}
	if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return false
	}
	return pair.Leaf.VerifyHostname(name) == nil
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
