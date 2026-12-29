package app

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// authenticatedRateBackend stands in for the local Redis/Dragonfly fixture
// started with --requirepass: every command before a successful AUTH is
// refused with NOAUTH. An empty password stands in for a fixture started
// without a password, which admits commands immediately.
type authenticatedRateBackend struct {
	password string
	addr     string
	auths    atomic.Int32
}

func newAuthenticatedRateBackend(t *testing.T, password string) *authenticatedRateBackend {
	t.Helper()
	backend := &authenticatedRateBackend{password: password}
	listenConfig := net.ListenConfig{}
	ln, e := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			go backend.serve(conn)
		}
	}()
	backend.addr = ln.Addr().String()
	return backend
}

// serve answers one connection's commands for the life of the connection.
func (b *authenticatedRateBackend) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	authenticated := b.password == ""
	for {
		elements, ok := readCommand(reader)
		if !ok {
			return
		}
		switch {
		case elements[0] == "hello":
			if !writeReply(conn, "-ERR unknown command\r\n") {
				return
			}
		case elements[0] == "auth":
			if len(elements) != 2 || elements[1] != b.password {
				writeReply(conn, "-WRONGPASS invalid username-password pair\r\n")
				return
			}
			authenticated = true
			b.auths.Add(1)
			if !writeReply(conn, "+OK\r\n") {
				return
			}
		case !authenticated:
			if !writeReply(conn, "-NOAUTH Authentication required.\r\n") {
				return
			}
		case len(elements) > 1 && elements[1] == sharedBucketScript.Hash():
			keys, e := strconv.Atoi(elements[2])
			if e != nil || keys < 2 {
				return
			}
			if !writeReply(conn, fmt.Sprintf("*%d\r\n", keys-1)) {
				return
			}
			for i := 1; i < keys; i++ {
				if !writeReply(conn, ":1\r\n") {
					return
				}
			}
		default:
			return
		}
	}
}

// TestSharedFixtureStoredRecordAuthenticates pins the stored record the
// shared-backend tests compile for the local Redis/Dragonfly fixture: the
// documented fixture starts with --requirepass, so the record carries
// TEST_REDIS_PASSWORD sealed as the management API seals it. Without that
// sealed password every command is refused with NOAUTH, which is how the
// shared rate-state tests failed.
func TestSharedFixtureStoredRecordAuthenticates(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
	}{
		{name: "authenticated fixture", password: "fixture-only-password"},
		{name: "unauthenticated fixture", password: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := newAuthenticatedRateBackend(t, tc.password)
			t.Setenv("TEST_REDIS_ADDRESS", backend.addr)
			t.Setenv("TEST_REDIS_PASSWORD", tc.password)
			settings := sharedTestSettings(t)
			cfg := Config{Key: bytes.Repeat([]byte{1}, 32), KeyID: "test"}
			a := &App{cfg: cfg}
			shared, e := a.compileRateState(sharedTestStored(t, cfg, settings, "fixture-auth-"+token()))
			if e != nil {
				t.Fatal(e)
			}
			defer shared.retire()
			limits := []rateLimit{{Key: rateKey{1, "203.0.113.7"}, Rate: 1000, Burst: 1000, Group: rateGroupClient}}
			decisions, _, e := shared.Take(context.Background(), "fixture-client", limits, time.Now())
			if e != nil || len(decisions) != 1 || !decisions[0] {
				t.Fatalf("shared fixture record did not authenticate: decisions=%v err=%v", decisions, e)
			}
			if authenticated := backend.auths.Load() > 0; authenticated != (tc.password != "") {
				t.Fatalf("AUTH sent %d times with password set=%v", backend.auths.Load(), tc.password != "")
			}
		})
	}
}
