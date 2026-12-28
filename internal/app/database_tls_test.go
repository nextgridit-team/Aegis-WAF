package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// These are the PostgreSQL v3 startup and SSL negotiation codes.
const (
	postgresStartupCode    = 196608
	postgresSSLRequestCode = 80877103
)

// databaseTLSPKI holds one server certificate signed by a test CA, plus a
// second CA that did not sign it, so tests can tell trust from mistrust.
type databaseTLSPKI struct {
	server tls.Certificate
	ca     string
	other  string
}

func newDatabaseTLSPKI(t *testing.T) databaseTLSPKI {
	t.Helper()
	caKey, caCert, caPEM := newTestCertificateAuthority(t, "Aegis test database CA")
	_, _, otherPEM := newTestCertificateAuthority(t, "Aegis other CA")
	serverKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, caCert, &serverKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(serverKey)
	if e != nil {
		t.Fatal(e)
	}
	server, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	other := filepath.Join(dir, "other-ca.pem")
	if e = os.WriteFile(ca, caPEM, 0o600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(other, otherPEM, 0o600); e != nil {
		t.Fatal(e)
	}
	return databaseTLSPKI{server: server, ca: ca, other: other}
}

func newTestCertificateAuthority(t *testing.T, name string) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return key, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// connectionTLSState is what the fake server observed on one connection.
type connectionTLSState struct {
	requestedTLS bool
	completedTLS bool
}

// fakePostgresTLS accepts a PostgreSQL SSLRequest and StartupMessage and
// answers the pool ping query, enough for pgxpool to open and check a
// connection. It records whether the client asked for TLS and completed it.
type fakePostgresTLS struct {
	listener   net.Listener
	listenPort int
	config     *tls.Config
	states     chan connectionTLSState
	errs       chan error
	wg         sync.WaitGroup
}

func startFakePostgresTLS(t *testing.T, server tls.Certificate) *fakePostgresTLS {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, e := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("fake PostgreSQL listener is not a TCP address")
	}
	serverFake := &fakePostgresTLS{listener: listener, listenPort: bind.Port, config: &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS12}, states: make(chan connectionTLSState, 8), errs: make(chan error, 8)}
	go serverFake.accept()
	t.Cleanup(func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close fake PostgreSQL listener: %v", err)
		}
		stopped := make(chan struct{})
		go func() {
			serverFake.wg.Wait()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			t.Error("fake PostgreSQL connections did not stop")
		}
		close(serverFake.errs)
		for err := range serverFake.errs {
			t.Errorf("fake PostgreSQL server: %v", err)
		}
	})
	return serverFake
}

func (s *fakePostgresTLS) accept() {
	for {
		conn, e := s.listener.Accept()
		if e != nil {
			if !errors.Is(e, net.ErrClosed) {
				s.recordErr(fmt.Errorf("accept connection: %w", e))
			}
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := s.handle(conn); err != nil {
				s.recordErr(err)
			}
		}()
	}
}

func (s *fakePostgresTLS) recordErr(err error) {
	select {
	case s.errs <- err:
	default:
	}
}

func (s *fakePostgresTLS) handle(conn net.Conn) error {
	defer func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.recordErr(fmt.Errorf("close connection: %w", err))
		}
	}()
	code, err := readStartupPacket(conn)
	if err != nil {
		return fmt.Errorf("read first startup packet: %w", err)
	}
	if code == postgresSSLRequestCode {
		return s.upgradeAndStart(conn)
	}
	if code != postgresStartupCode {
		return fmt.Errorf("unexpected startup code %d", code)
	}
	if err = s.writeStartupResponse(conn); err != nil {
		return err
	}
	s.states <- connectionTLSState{}
	return s.serveQueries(conn)
}

func (s *fakePostgresTLS) upgradeAndStart(conn net.Conn) error {
	if _, err := conn.Write([]byte{'S'}); err != nil {
		return fmt.Errorf("accept SSL request: %w", err)
	}
	secure := tls.Server(conn, s.config)
	if !handshakeTLS(secure) {
		// A client that rejects this certificate during the handshake is the
		// expected outcome for the verification tests.
		s.states <- connectionTLSState{requestedTLS: true}
		return nil
	}
	code, err := readStartupPacket(secure)
	if err != nil {
		s.states <- connectionTLSState{requestedTLS: true}
		if isClientAbort(err) {
			return nil
		}
		return fmt.Errorf("read startup packet after TLS: %w", err)
	}
	if code != postgresStartupCode {
		return fmt.Errorf("unexpected startup code %d after TLS", code)
	}
	if err = s.writeStartupResponse(secure); err != nil {
		return err
	}
	s.states <- connectionTLSState{requestedTLS: true, completedTLS: true}
	return s.serveQueries(secure)
}

func handshakeTLS(conn *tls.Conn) bool {
	return conn.HandshakeContext(context.Background()) == nil
}

func isClientAbort(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "tls:")
}

func readStartupPacket(conn net.Conn) (uint32, error) {
	var header [8]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint32(header[:4]))
	if length < len(header) || length > 1<<20 {
		return 0, fmt.Errorf("invalid startup packet length %d", length)
	}
	if _, err := io.CopyN(io.Discard, conn, int64(length-len(header))); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(header[4:]), nil
}

func (s *fakePostgresTLS) writeStartupResponse(conn net.Conn) error {
	messages := []struct {
		kind    byte
		payload []byte
	}{
		{'R', []byte{0, 0, 0, 0}},
		{'S', []byte("server_version\x0018.0\x00")},
		{'S', []byte("client_encoding\x00UTF8\x00")},
		{'S', []byte("standard_conforming_strings\x00on\x00")},
		{'K', []byte{0, 0, 0, 1, 0, 0, 0, 2}},
		{'Z', []byte{'I'}},
	}
	for _, message := range messages {
		if err := writeBackendMessage(conn, message.kind, message.payload); err != nil {
			return err
		}
	}
	return nil
}

func writeBackendMessage(conn net.Conn, kind byte, payload []byte) error {
	frame := make([]byte, len(payload)+5)
	frame[0] = kind
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)+4))
	copy(frame[5:], payload)
	if _, err := conn.Write(frame); err != nil {
		return fmt.Errorf("write backend message %c: %w", kind, err)
	}
	return nil
}

func (s *fakePostgresTLS) serveQueries(conn net.Conn) error {
	var header [5]byte
	for {
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			if isClientAbort(err) {
				return nil
			}
			return fmt.Errorf("read frontend message: %w", err)
		}
		length := int(binary.BigEndian.Uint32(header[1:5]))
		if length < 4 || length > 1<<20 {
			return fmt.Errorf("invalid frontend message length %d", length)
		}
		payload := make([]byte, length-4)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return fmt.Errorf("read frontend message body: %w", err)
		}
		switch header[0] {
		case 'X':
			return nil
		case 'Q':
			if err := writeBackendMessage(conn, 'C', []byte("SELECT 0\x00")); err != nil {
				return err
			}
			if err := writeBackendMessage(conn, 'Z', []byte{'I'}); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected frontend message %q", header[0])
		}
	}
}

func (s *fakePostgresTLS) awaitState(t *testing.T) connectionTLSState {
	t.Helper()
	select {
	case state := <-s.states:
		return state
	case <-time.After(10 * time.Second):
		t.Fatal("no PostgreSQL connection attempt observed")
		return connectionTLSState{}
	}
}

func databaseTLSURL(host string, port int, mode, rootCert string) string {
	query := url.Values{}
	query.Set("sslmode", mode)
	if rootCert != "" {
		query.Set("sslrootcert", rootCert)
	}
	return fmt.Sprintf("postgres://aegis@%s:%d/aegis?%s", host, port, query.Encode())
}

// TestDatabaseConnectionTLSModes pins the documented behaviour of the four
// sslmode settings against a TLS-capable PostgreSQL endpoint: disable sends no
// TLS, require encrypts without verifying the certificate, verify-ca checks the
// certificate chain (and ignores the host name when a root certificate is
// configured), and verify-full checks the chain and the host name. The
// production connection path (New with DATABASE_URL) is used so the test
// covers the settings parsing and pool configuration Aegis applies.
func TestDatabaseConnectionTLSModes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	pki := newDatabaseTLSPKI(t)
	cases := []struct {
		name    string
		host    string
		mode    string
		root    string
		wantErr string
		wantTLS bool
	}{
		{name: "disable sends no TLS", host: "127.0.0.1", mode: "disable"},
		{name: "require encrypts without a trusted certificate", host: "127.0.0.1", mode: "require", wantTLS: true},
		{name: "require verifies the chain when a root certificate is configured", host: "127.0.0.1", mode: "require", root: pki.other, wantErr: "certificate signed by unknown authority"},
		{name: "verify-ca verifies the chain against the configured root", host: "localhost", mode: "verify-ca", root: pki.ca, wantTLS: true},
		{name: "verify-ca does not check the host name with a configured root", host: "127.0.0.1", mode: "verify-ca", root: pki.ca, wantTLS: true},
		{name: "verify-ca rejects an untrusted authority", host: "localhost", mode: "verify-ca", root: pki.other, wantErr: "certificate signed by unknown authority"},
		{name: "verify-full verifies the chain and host name", host: "localhost", mode: "verify-full", root: pki.ca, wantTLS: true},
		{name: "verify-full rejects a host name mismatch", host: "127.0.0.1", mode: "verify-full", root: pki.ca, wantErr: "cannot validate certificate for 127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverFake := startFakePostgresTLS(t, pki.server)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			a, e := New(ctx, testConfig(databaseTLSURL(tc.host, serverFake.listenPort, tc.mode, tc.root)))
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			err := a.db.Ping(ctx)
			state := serverFake.awaitState(t)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Ping error = %v, want one containing %q", err, tc.wantErr)
				}
				if !state.requestedTLS || state.completedTLS {
					t.Fatalf("connection state = %+v, want a refused TLS connection", state)
				}
				return
			}
			if err != nil {
				t.Fatalf("Ping: %v", err)
			}
			if state.requestedTLS != tc.wantTLS || state.completedTLS != tc.wantTLS {
				t.Fatalf("connection state = %+v, want TLS %v", state, tc.wantTLS)
			}
		})
	}
}

// TestDatabaseConnectionVerifyCAWithoutRoot pins the security change in pgx
// v5.14.0: sslmode=verify-ca with no configured root certificate verifies the
// server certificate against the system roots and also checks the host name.
// The system root pool is fixed for the life of a process, so the connection
// runs in a child test process whose SSL_CERT_FILE adds the test CA.
func TestDatabaseConnectionVerifyCAWithoutRoot(t *testing.T) {
	if raw := os.Getenv("AEGIS_DATABASE_TLS_TEST_URL"); raw != "" {
		verifyCAWithoutRootChild(t, raw)
		return
	}
	pki := newDatabaseTLSPKI(t)
	serverFake := startFakePostgresTLS(t, pki.server)
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestDatabaseConnectionVerifyCAWithoutRoot$", "-test.timeout=60s")
	cmd.Env = databaseTLSChildEnv(pki.ca, databaseTLSURL("127.0.0.1", serverFake.listenPort, "verify-ca", ""))
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("verify-ca helper failed: %v\n%s", e, out)
	}
	state := serverFake.awaitState(t)
	if !state.requestedTLS || state.completedTLS {
		t.Fatalf("connection state = %+v, want a refused TLS connection", state)
	}
}

func verifyCAWithoutRootChild(t *testing.T, raw string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, e := New(ctx, testConfig(raw))
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	e = a.db.Ping(ctx)
	if e == nil {
		t.Fatal("verify-ca without a root certificate accepted a host name mismatch")
	}
	if !strings.Contains(e.Error(), "sslmode=verify-ca without a root certificate uses the system roots and verifies the host name") {
		t.Fatalf("ping error = %v, want the host name verification refusal", e)
	}
}

// databaseTLSChildEnv builds a clean PostgreSQL environment for the child
// process: the test CA is the only added system root and no inherited PG*
// variable can override the connection URL.
func databaseTLSChildEnv(caPath, databaseURL string) []string {
	env := make([]string, 0, len(os.Environ())+4)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "PG") || strings.HasPrefix(name, "SSL_") || name == "HOME" || name == "AEGIS_DATABASE_TLS_TEST_URL" {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "HOME="+filepath.Dir(caPath), "SSL_CERT_FILE="+caPath, "AEGIS_DATABASE_TLS_TEST_URL="+databaseURL)
}
