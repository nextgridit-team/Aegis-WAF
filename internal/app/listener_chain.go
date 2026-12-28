package app

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// ListenerRole identifies which of the three listeners cmd/aegis-waf serves.
type ListenerRole uint8

const (
	// RolePublicHTTP serves proxied application traffic over plaintext HTTP.
	RolePublicHTTP ListenerRole = iota
	// RolePublicHTTPS serves proxied application traffic over TLS, capturing
	// the ClientHello below TLS for client fingerprinting.
	RolePublicHTTPS
	// RoleManagement serves the management API and dashboard.
	RoleManagement
)

// ServerListenerConfig selects the production listener layers for one
// listener. ProxyProtocol applies only to the public roles; the management
// listener never takes a PROXY protocol header. ManagementTLS enables TLS on
// the management role only; ManagementTLSAuto enables TLS with a stored
// matching certificate or a self-signed fallback and answers plaintext visits
// with an HTTPS redirect.
type ServerListenerConfig struct {
	Role              ListenerRole
	Addr              string
	ProxyProtocol     bool
	ManagementTLS     bool
	ManagementTLSAuto bool
	MaxHeaderBytes    int
}

const (
	serverReadHeaderTimeout = 10 * time.Second
	serverReadTimeout       = 60 * time.Second
	serverIdleTimeout       = 90 * time.Second
)

// NewServerListener wraps base in the production listener layers for role and
// returns the HTTP server that serves it. PROXY protocol sits below TLS and
// fingerprint capture on the public roles; TLS terminates above the request
// framing guard; the plaintext role uses the guard directly. cmd/aegis-waf
// builds every listener through this function so tests exercise the same
// chain production serves.
func NewServerListener(base net.Listener, a *App, cfg ServerListenerConfig) (net.Listener, *http.Server) {
	maxHeader := cfg.MaxHeaderBytes
	if maxHeader <= 0 {
		maxHeader = framingDefaultMaxHeaderBytes
	}
	if cfg.ProxyProtocol && cfg.Role != RoleManagement {
		base = NewProxyProtocolListener(base)
	}
	handler := http.HandlerFunc(a.Public)
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           withFramingRequestDone(WithTLSState(handler)),
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		IdleTimeout:       serverIdleTimeout,
		MaxHeaderBytes:    maxHeader,
		ConnContext:       a.ConnectionContext,
	}
	if cfg.Role == RoleManagement {
		srv.Handler = withFramingRequestDone(WithTLSState(a.Management()))
	} else {
		srv.ConnState = a.ConnectionState
	}
	options := []FramingOption{WithFramingMaxHeaderBytes(maxHeader)}
	if label := framingListenerLabel(cfg.Role); label != "" && a != nil {
		options = append(options, withFramingAccessLog(a, label))
	}
	var tlsConfig *tls.Config
	switch {
	case cfg.Role == RolePublicHTTPS:
		base = NewFingerprintListener(base)
		tlsConfig = a.TLSConfig()
	case cfg.Role == RoleManagement && cfg.ManagementTLSAuto:
		base = newManagementPlaintextRedirectListener(base)
		tlsConfig = a.ManagementAutoTLSConfig()
	case cfg.Role == RoleManagement && cfg.ManagementTLS:
		tlsConfig = a.ManagementTLSConfig()
	}
	if tlsConfig == nil {
		return NewRequestFramingListener(base, options...), srv
	}
	tlsConfig.NextProtos = []string{"h2", "http/1.1"}
	srv.TLSConfig = tlsConfig
	srv.Protocols = negotiatedProtocols()
	return NewTLSRequestFramingListener(base, tlsConfig, options...), srv
}

// framingListenerLabel names the public listener whose framing refusals are
// written to the access log. The management listener has no label and writes
// no access rows.
func framingListenerLabel(role ListenerRole) string {
	switch role {
	case RolePublicHTTP:
		return framingListenerHTTP
	case RolePublicHTTPS:
		return framingListenerHTTPS
	default:
		return ""
	}
}

// negotiatedProtocols enables HTTP/1.1 and HTTP/2 on a listener that
// terminates TLS above the request framing guard. Go 1.26 only enters its TLS
// and HTTP/2 paths for a *tls.Conn, so the decrypted stream arrives as
// unencrypted HTTP/2 prior knowledge after ALPN selects h2.
func negotiatedProtocols() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	return p
}
