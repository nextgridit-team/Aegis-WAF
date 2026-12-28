package app

import (
	"crypto/tls"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

// TestConnectionAdmissionIdleMemory measures the live-heap cost of idle
// accepted connections so the connection admission default budget is backed by
// a reproducible figure. It is opt-in because it opens a thousand sockets.
//
// AEGIS_CONNECTION_MEMORY_CHECK=1 go test ./internal/app -run '^TestConnectionAdmissionIdleMemory$' -count=1 -v
func TestConnectionAdmissionIdleMemory(t *testing.T) {
	if os.Getenv("AEGIS_CONNECTION_MEMORY_CHECK") == "" {
		t.Skip("set AEGIS_CONNECTION_MEMORY_CHECK=1 to run the connection memory measurement")
	}
	plain := measureIdleConnections(t, RolePublicHTTP, 1000)
	tlsConn := measureIdleConnections(t, RolePublicHTTPS, 1000)
	t.Logf("idle accepted connection heap: plaintext %d bytes, TLS %d bytes (budget %d)", plain, tlsConn, connectionAdmissionBytesPer)
	if plain <= 0 || tlsConn <= 0 {
		t.Fatal("measurement did not find a positive per-connection cost")
	}
}

func measureIdleConnections(t *testing.T, role ListenerRole, count int) int64 {
	t.Helper()
	f := newChainFixture(t, nil)
	f.app.cfg.MaxOpenConnections = count + 100
	f.app.cfg.MaxConnectionsPerAddress = count + 100
	addr := startChainServer(t, f, ServerListenerConfig{Role: role, Addr: "127.0.0.1:0"})
	base := measuredHeap()
	connections := make([]net.Conn, 0, count)
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	for len(connections) < count {
		raw, err := dialer.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn := raw
		if role == RolePublicHTTPS {
			secured := tls.Client(raw, chainTLSConfig([]string{"http/1.1"}))
			if err = secured.HandshakeContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			conn = secured
		}
		connections = append(connections, conn)
	}
	time.Sleep(200 * time.Millisecond)
	after := measuredHeap()
	for _, conn := range connections {
		if err := conn.Close(); err != nil {
			t.Errorf("close measured connection: %v", err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	return (int64(after) - int64(base)) / int64(count)
}

func measuredHeap() uint64 {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}
