package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// scriptedRateBackend stands in for the shared backend in process: it
// completes the client's handshake, holds every command until its gate
// opens, then answers after the delay. Bucket decisions come back allowed,
// risk updates come back with a zero score per write, so both kinds of
// operation succeed against it.
type scriptedRateBackend struct {
	gate  chan struct{}
	ready chan struct{}
	addr  string
}

func newScriptedRateBackend(t *testing.T) *scriptedRateBackend {
	t.Helper()
	backend := &scriptedRateBackend{gate: make(chan struct{}), ready: make(chan struct{})}
	listenConfig := net.ListenConfig{}
	ln, e := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		close(backend.ready)
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			go backend.serve(conn)
		}
	}()
	backend.addr = ln.Addr().String()
	<-backend.ready
	return backend
}

// serve answers one connection's commands for the life of the connection.
func (b *scriptedRateBackend) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		elements, ok := readCommand(reader)
		if !ok {
			return
		}
		switch {
		case elements[0] == "hello":
			writeReply(conn, "-ERR unknown command\r\n")
		case len(elements) > 1 && elements[1] == sharedBucketScript.Hash():
			keys, e := strconv.Atoi(elements[2])
			if e != nil || keys < 2 {
				return
			}
			<-b.gate
			time.Sleep(50 * time.Millisecond)
			if !writeReply(conn, fmt.Sprintf("*%d\r\n", keys-1)) {
				return
			}
			for i := 1; i < keys; i++ {
				if !writeReply(conn, ":1\r\n") {
					return
				}
			}
		case len(elements) > 1 && elements[1] == riskUpdateScript.Hash():
			<-b.gate
			time.Sleep(50 * time.Millisecond)
			writeReply(conn, "*3\r\n:0\r\n$1\r\n0\r\n$1\r\n0\r\n")
		default:
			return
		}
	}
}

// writeReply writes one reply fragment, reporting whether the connection
// is still usable.
func writeReply(conn net.Conn, reply string) bool {
	if _, e := io.WriteString(conn, reply); e != nil {
		return false
	}
	return true
}

// readCommand reads one RESP array of bulk strings.
func readCommand(reader *bufio.Reader) ([]string, bool) {
	head, e := reader.ReadString('\n')
	if e != nil || len(head) < 4 || head[0] != '*' {
		return nil, false
	}
	count, e := strconv.Atoi(head[1 : len(head)-2])
	if e != nil || count < 1 {
		return nil, false
	}
	elements := make([]string, 0, count)
	for i := 0; i < count; i++ {
		sizeLine, e := reader.ReadString('\n')
		if e != nil || len(sizeLine) < 4 || sizeLine[0] != '$' {
			return nil, false
		}
		size, e := strconv.Atoi(sizeLine[1 : len(sizeLine)-2])
		if e != nil || size < 0 {
			return nil, false
		}
		body := make([]byte, size+2)
		if _, e := io.ReadFull(reader, body); e != nil {
			return nil, false
		}
		elements = append(elements, string(body[:size]))
	}
	return elements, true
}

// compileScriptedRateState builds a shared rate state against the scripted
// backend.
func compileScriptedRateState(t *testing.T, backend *scriptedRateBackend) *sharedRateState {
	t.Helper()
	app := &App{}
	shared, e := app.compileRateState(storedRateState{Settings: rateStateSettings{Backend: "redis", Address: backend.addr, TimeoutMS: 250}, Namespace: "slots-" + token(), Revision: 1})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(shared.retire)
	return shared
}

// waitForWork waits until the shared state holds want work slots, so the
// test observes the steady occupancy rather than a startup transient.
func waitForWork(t *testing.T, shared *sharedRateState, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(shared.work) != want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(shared.work) != want {
		t.Fatalf("work slots held: %d, want %d", len(shared.work), want)
	}
}

// TestSharedRateStateWorkSlotBound pins the per-client bound of the shared
// backend's work slots: however many operations one client identity runs
// at once, it holds at most sharedWorkPerClient of them, and another
// client's operation is still served while every one of them is in flight.
func TestSharedRateStateWorkSlotBound(t *testing.T) {
	backend := newScriptedRateBackend(t)
	shared := compileScriptedRateState(t, backend)
	loud := []rateLimit{{Key: rateKey{1, "203.0.113.10"}, Rate: 1000, Burst: 100000, Group: rateGroupClient}}
	var wg sync.WaitGroup
	var mu sync.Mutex
	busy := 0
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, e := shared.Take(context.Background(), clientWorkKey(1, "203.0.113.10"), loud, time.Now())
			if e != nil {
				mu.Lock()
				busy++
				mu.Unlock()
			}
		}()
	}
	waitForWork(t, shared, sharedWorkPerClient)
	visitor := []rateLimit{{Key: rateKey{1, "198.51.100.20"}, Rate: 1000, Burst: 100000, Group: rateGroupClient}}
	visitorDone := make(chan struct{})
	var decisions []bool
	var visitorErr error
	go func() {
		defer close(visitorDone)
		decisions, _, visitorErr = shared.Take(context.Background(), clientWorkKey(1, "198.51.100.20"), visitor, time.Now())
	}()
	time.Sleep(20 * time.Millisecond)
	close(backend.gate)
	<-visitorDone
	wg.Wait()
	if visitorErr != nil {
		t.Fatal("another client's operation was refused while one client's operations were in flight:", visitorErr)
	}
	if !decisions[0] {
		t.Fatal("another client's decision was refused:", decisions)
	}
	mu.Lock()
	defer mu.Unlock()
	if busy != 100-sharedWorkPerClient {
		t.Fatalf("busy refusals for the bound client: %d, want %d", busy, 100-sharedWorkPerClient)
	}
}

// TestSharedRateStateRiskWorkSlotBound pins the same bound on the risk path:
// one client identity's concurrent risk updates hold at most
// sharedWorkPerClient work slots, and another client's rate decision is
// still served while they are in flight.
func TestSharedRateStateRiskWorkSlotBound(t *testing.T) {
	backend := newScriptedRateBackend(t)
	shared := compileScriptedRateState(t, backend)
	ctx := context.WithValue(context.Background(), rateStateKey{}, shared)
	op := riskOperation{site: 1, ip: "203.0.113.10", halfLife: time.Minute, weights: [riskSignalCount]int{}, thresholds: [4]int{10, 25, 50, 100}, writes: []riskWrite{{key: "k1", kind: "ip", counts: [riskSignalCount]int{}}, {key: "k2", kind: "ip", counts: [riskSignalCount]int{}}}}
	var wg sync.WaitGroup
	var mu sync.Mutex
	busy := 0
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := riskUpdate(ctx, &riskLimiter{}, op)
			if e != nil {
				mu.Lock()
				busy++
				mu.Unlock()
			}
		}()
	}
	waitForWork(t, shared, sharedWorkPerClient)
	visitor := []rateLimit{{Key: rateKey{1, "198.51.100.20"}, Rate: 1000, Burst: 100000, Group: rateGroupClient}}
	visitorDone := make(chan struct{})
	var visitorErr error
	go func() {
		defer close(visitorDone)
		_, _, visitorErr = shared.Take(context.Background(), clientWorkKey(1, "198.51.100.20"), visitor, time.Now())
	}()
	time.Sleep(20 * time.Millisecond)
	close(backend.gate)
	<-visitorDone
	wg.Wait()
	if visitorErr != nil {
		t.Fatal("another client's operation was refused while one client's risk updates were in flight:", visitorErr)
	}
	mu.Lock()
	defer mu.Unlock()
	if busy != 100-sharedWorkPerClient {
		t.Fatalf("busy refusals for the bound client: %d, want %d", busy, 100-sharedWorkPerClient)
	}
}

// TestSharedRateStateAcquireWork pins the slot bookkeeping itself: the bound
// applies per client identity, a refused client never pins a slot, and
// releasing returns both the slot and the client's hold.
func TestSharedRateStateAcquireWork(t *testing.T) {
	shared := &sharedRateState{work: make(chan struct{}, 64)}
	releases := make([]func(), 0, sharedWorkPerClient)
	for i := 0; i < sharedWorkPerClient; i++ {
		release, ok := shared.acquireWork("client-a")
		if !ok {
			t.Fatalf("grant %d below the bound was refused", i)
		}
		releases = append(releases, release)
	}
	if _, ok := shared.acquireWork("client-a"); ok {
		t.Fatal("a client beyond its bound was granted a slot")
	}
	if len(shared.work) != sharedWorkPerClient {
		t.Fatalf("slots pinned by a refused client: %d", len(shared.work))
	}
	other, ok := shared.acquireWork("client-b")
	if !ok {
		t.Fatal("a second client was refused while the first held its bound")
	}
	shared.heldMu.Lock()
	heldA := shared.held["client-a"]
	shared.heldMu.Unlock()
	if heldA != sharedWorkPerClient {
		t.Fatalf("held slots: %d, want %d", heldA, sharedWorkPerClient)
	}
	for _, release := range releases {
		release()
	}
	other()
	shared.heldMu.Lock()
	entries := len(shared.held)
	shared.heldMu.Unlock()
	if entries != 0 || len(shared.work) != 0 {
		t.Fatalf("after release: held entries %d, slots %d", entries, len(shared.work))
	}
}
