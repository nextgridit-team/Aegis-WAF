package app

import (
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// TestManagedBodyWaitTrustedProxyCountsByClientAddress pins that one connection
// from a trusted proxy with a reliable client address is bounded by client
// address only: the per-connection share is not applied to the connection many
// clients share, so four slow bodies from one client behind the proxy fit
// (the per-connection bound would admit two), and another client behind the
// same proxy is still served while the first holds its share.
func TestManagedBodyWaitTrustedProxyCountsByClientAddress(t *testing.T) {
	up := managedWaitTestUpstream(t)
	defer up.Close()
	const pool, requests, clientLimit = 8, 6, 4
	settings := defaultProtection()
	settings.TrustedProxies = []string{"127.0.0.1/32"}
	a := managedWaitFixture(t, up.URL, pool, settings)
	addr := startManagedH2TestServer(t, a)
	proxy := dialManagedH2Conn(t, addr, "127.0.0.1")
	forward := func(value string, fields []hpack.HeaderField) []hpack.HeaderField {
		return append(fields, hpack.HeaderField{Name: "x-forwarded-for", Value: value})
	}
	streams := make([]uint32, 0, requests)
	for i := 0; i < requests; i++ {
		streams = append(streams, proxy.openStream(forward("203.0.113.7", managedH2SlowFields("0"))))
	}
	if !proxy.waitStatusCount(requests-clientLimit, 5*time.Second) {
		t.Fatalf("slow bodies through the trusted proxy answered %d; want %d", proxy.statusCount(), requests-clientLimit)
	}
	time.Sleep(100 * time.Millisecond)
	refused := 0
	for _, stream := range streams {
		code, ok := proxy.status(stream)
		if !ok {
			continue
		}
		refused++
		if code != http.StatusServiceUnavailable {
			t.Fatalf("over-bound slow body answered %d, want 503", code)
		}
	}
	if refused != requests-clientLimit {
		t.Fatalf("client behind the trusted proxy held %d slow bodies (%d answered); bound is %d of %d", requests-refused, refused, clientLimit, pool)
	}
	if held := managedWaitHeld(a); held != clientLimit {
		t.Fatalf("trusted proxy connection held %d body-wait shares; want the client bound %d", held, clientLimit)
	}
	legit := proxy.openEndedStream(forward("203.0.113.8", managedH2Fields("GET", "/resource-exhaustion/legit?status=ok")))
	if code, ok := proxy.waitStatus(legit, 5*time.Second); !ok || code != http.StatusOK {
		t.Fatalf("another client behind the trusted proxy answered %d (received %v) while the first held its bound", code, ok)
	}
	proxy.close()
	awaitManagedWaitIdle(t, a)
	assertManagedWaitQuotaEmpty(t, a)
}

// TestManagedBodyWaitUnreliableProxyIdentityKeepsConnectionBound pins that the
// per-connection bound still applies where the client address is not a
// reliable proxy-resolved identity: a trusted proxy connection that supplies
// no address falls back to the peer, and a forwarded header from an untrusted
// peer is ignored.
func TestManagedBodyWaitUnreliableProxyIdentityKeepsConnectionBound(t *testing.T) {
	cases := []struct{ name, localIP, forwarded string }{
		{"trusted proxy without client address", "127.0.0.1", ""},
		{"untrusted peer with forwarded address", "127.0.0.2", "203.0.113.7"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			up := managedWaitTestUpstream(t)
			defer up.Close()
			const pool, requests, connLimit = 8, 6, 2
			settings := defaultProtection()
			settings.TrustedProxies = []string{"127.0.0.1/32"}
			a := managedWaitFixture(t, up.URL, pool, settings)
			addr := startManagedH2TestServer(t, a)
			client := dialManagedH2Conn(t, addr, test.localIP)
			streams := make([]uint32, 0, requests)
			for i := 0; i < requests; i++ {
				fields := managedH2SlowFields("0")
				if test.forwarded != "" {
					fields = append(fields, hpack.HeaderField{Name: "x-forwarded-for", Value: test.forwarded})
				}
				streams = append(streams, client.openStream(fields))
			}
			if !client.waitStatusCount(requests-connLimit, 5*time.Second) {
				t.Fatalf("slow bodies answered %d; want %d", client.statusCount(), requests-connLimit)
			}
			time.Sleep(100 * time.Millisecond)
			refused := 0
			for _, stream := range streams {
				code, ok := client.status(stream)
				if !ok {
					continue
				}
				refused++
				if code != http.StatusServiceUnavailable {
					t.Fatalf("over-bound slow body answered %d, want 503", code)
				}
			}
			if refused != requests-connLimit {
				t.Fatalf("connection held %d slow bodies (%d answered); bound is %d of %d", requests-refused, refused, connLimit, pool)
			}
			client.close()
			awaitManagedWaitIdle(t, a)
			assertManagedWaitQuotaEmpty(t, a)
		})
	}
}
