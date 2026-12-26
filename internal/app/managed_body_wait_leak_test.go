package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestManagedBodyWaitSharesNeverLeak ends requests every way a client can:
// resetting a stream, ending a stream below its declared length, closing the
// connection underneath blocked reads and disconnecting mid-body over
// HTTP/1.1. The reservation pool and the body-wait tables are empty afterwards.
func TestManagedBodyWaitSharesNeverLeak(t *testing.T) {
	up := managedWaitTestUpstream(t)
	defer up.Close()
	const pool = 8
	a := managedWaitTestFixture(t, up.URL, pool)
	addr := startManagedH2TestServer(t, a)
	conn := dialManagedH2Conn(t, addr, "127.0.0.1")
	reset := conn.openStream(managedH2SlowFields("0"))
	truncated := conn.openStream(managedH2SlowFields("10"))
	if !awaitManagedWaitHeld(t, a, 2) {
		t.Fatalf("open streams did not take their shares: %d held", managedWaitHeld(a))
	}
	conn.resetStream(reset)
	conn.sendDataEnded(truncated, []byte("abc"))
	if !awaitManagedWaitHeld(t, a, 0) {
		t.Fatalf("shares held after a stream reset and an early end: %d", managedWaitHeld(a))
	}
	conn.openStream(managedH2SlowFields(""))
	conn.openStream(managedH2SlowFields("0"))
	if !awaitManagedWaitHeld(t, a, 2) {
		t.Fatalf("open streams did not take their shares: %d held", managedWaitHeld(a))
	}
	conn.close()
	if !awaitManagedWaitHeld(t, a, 0) {
		t.Fatalf("shares held after the connection closed: %d", managedWaitHeld(a))
	}
	// An HTTP/1.1 client that disconnects before finishing its declared body.
	public := httptest.NewServer(http.HandlerFunc(a.Public))
	t.Cleanup(public.Close)
	early := dialManagedHTTP1Conn(t, public.Listener.Addr().String(), "127.0.0.1")
	early.write(t, "POST /webhook HTTP/1.1\r\nHost: managed.test\r\nUser-Agent: browser\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\n\r\nabc")
	if !awaitManagedWaitHeld(t, a, 1) {
		t.Fatalf("truncated HTTP/1.1 body did not take a share: %d held", managedWaitHeld(a))
	}
	early.close()
	awaitManagedWaitIdle(t, a)
	assertManagedWaitQuotaEmpty(t, a)
}
