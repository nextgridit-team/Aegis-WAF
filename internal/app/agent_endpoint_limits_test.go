package app

import (
	"context"
	"testing"
	"time"
)

// holdAgentShare fills key 1's share and fails the test when the limiter
// refuses one request before the share is exhausted.
func holdAgentShare(t *testing.T, l *agentEndpointLimiter) []func() {
	t.Helper()
	releases := make([]func(), 0, agentEndpointPerKey)
	for i := 0; i < agentEndpointPerKey; i++ {
		release, ok := l.acquire(context.Background(), 1)
		if !ok {
			t.Fatalf("request %d refused with free capacity", i+1)
		}
		releases = append(releases, release)
	}
	return releases
}

func releaseAgentSlots(releases []func()) {
	for _, release := range releases {
		release()
	}
}

func TestAgentEndpointPerKeyShareKeepsOtherKeysIn(t *testing.T) {
	var l agentEndpointLimiter
	l.setWait(20 * time.Millisecond)
	held := holdAgentShare(t, &l)
	defer releaseAgentSlots(held)
	if release, ok := l.acquire(context.Background(), 1); ok {
		release()
		t.Fatal("a key was admitted past its share")
	}
	other, ok := l.acquire(context.Background(), 2)
	if !ok {
		t.Fatal("one key's full share kept another key out")
	}
	other()
}

func TestAgentEndpointTotalStaysBounded(t *testing.T) {
	var l agentEndpointLimiter
	l.setWait(20 * time.Millisecond)
	var held []func()
	defer func() { releaseAgentSlots(held) }()
	key := int64(1)
	for len(held) < agentEndpointTotal {
		release, ok := l.acquire(context.Background(), key)
		if !ok {
			t.Fatalf("key %d refused at %d of %d total requests", key, len(held), agentEndpointTotal)
		}
		held = append(held, release)
		key++
	}
	if release, ok := l.acquire(context.Background(), key); ok {
		release()
		t.Fatal("admitted past the replica total")
	}
	held[0]()
	held = held[1:]
	reused, ok := l.acquire(context.Background(), key)
	if !ok {
		t.Fatal("a freed request slot was not reused")
	}
	reused()
}

func TestAgentEndpointRefusalWaitsThenRefuses(t *testing.T) {
	var l agentEndpointLimiter
	wait := 60 * time.Millisecond
	l.setWait(wait)
	held := holdAgentShare(t, &l)
	defer releaseAgentSlots(held)
	start := time.Now()
	if release, ok := l.acquire(context.Background(), 1); ok {
		release()
		t.Fatal("a full key share admitted another request")
	}
	elapsed := time.Since(start)
	if elapsed < wait {
		t.Fatalf("refused after %v, before the %v wait bound", elapsed, wait)
	}
	if elapsed > time.Second {
		t.Fatalf("refusal waited %v, past the short bound", elapsed)
	}
}

func TestAgentEndpointWaiterTakesAFreedSlot(t *testing.T) {
	var l agentEndpointLimiter
	l.setWait(2 * time.Second)
	held := holdAgentShare(t, &l)
	admitted := make(chan bool, 1)
	go func() {
		release, ok := l.acquire(context.Background(), 1)
		if ok {
			release()
		}
		admitted <- ok
	}()
	time.Sleep(20 * time.Millisecond)
	held[0]()
	select {
	case ok := <-admitted:
		if !ok {
			t.Fatal("a freed slot did not wake the waiter")
		}
	case <-time.After(time.Second):
		t.Fatal("waiter did not take a freed slot")
	}
	releaseAgentSlots(held[1:])
}

func TestAgentEndpointWaitEndsWithContext(t *testing.T) {
	var l agentEndpointLimiter
	l.setWait(2 * time.Second)
	held := holdAgentShare(t, &l)
	defer releaseAgentSlots(held)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if release, ok := l.acquire(ctx, 1); ok {
		release()
		t.Fatal("a cancelled request was admitted")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("refusal waited %v after cancellation", elapsed)
	}
}

func TestAgentEndpointAuthorizationChecksAreBounded(t *testing.T) {
	var l agentEndpointLimiter
	l.setWait(20 * time.Millisecond)
	held := make([]func(), 0, agentEndpointAuth)
	for i := 0; i < agentEndpointAuth; i++ {
		release, ok := l.acquireAuth(context.Background())
		if !ok {
			t.Fatalf("authorization check %d refused with free capacity", i+1)
		}
		held = append(held, release)
	}
	if release, ok := l.acquireAuth(context.Background()); ok {
		release()
		t.Fatal("authorization checks admitted past their bound")
	}
	held[0]()
	reused, ok := l.acquireAuth(context.Background())
	if !ok {
		t.Fatal("a freed authorization slot was not reused")
	}
	reused()
	releaseAgentSlots(held[1:])
}

func TestAgentEndpointReleaseRestoresCapacity(t *testing.T) {
	var l agentEndpointLimiter
	l.setWait(20 * time.Millisecond)
	held := holdAgentShare(t, &l)
	for _, release := range held {
		release()
		release() // A second release on an error path must not free a slot twice.
	}
	again := holdAgentShare(t, &l)
	releaseAgentSlots(again)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active != 0 || l.auth != 0 || len(l.perKey) != 0 {
		t.Fatalf("capacity leaked: active=%d auth=%d perKey=%v", l.active, l.auth, l.perKey)
	}
}

// setWait overrides the bounded wait; tests shorten it.
func (l *agentEndpointLimiter) setWait(wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.wait = wait
}
