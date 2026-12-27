package app

import (
	"context"
	"sync"
	"time"
)

// Agent endpoint concurrency limits (#611). Authorized tool calls are short,
// so each key gets a share of a replica's requests instead of the whole
// endpoint: a busy agent cannot keep the others out.
const (
	// agentEndpointTotal is the number of admitted MCP requests one replica
	// runs at once.
	agentEndpointTotal = 64
	// agentEndpointPerKey is one key's share of agentEndpointTotal.
	agentEndpointPerKey = 24
	// agentEndpointAuth bounds authorization checks in flight per replica, so
	// unauthenticated callers cannot occupy the endpoint or the database pool.
	agentEndpointAuth = 16
	// agentEndpointWait is how long an MCP request waits for a slot before it
	// is refused with HTTP 429.
	agentEndpointWait = 2 * time.Second
	// agentEndpointRetryAfterSeconds is the Retry-After value of a refusal.
	agentEndpointRetryAfterSeconds = 1
)

// agentEndpointLimiter bounds concurrent MCP requests per replica and per
// agent key. Its zero value is ready to use.
type agentEndpointLimiter struct {
	mu     sync.Mutex
	active int
	auth   int
	perKey map[int64]int
	// changed is closed on the next release so waiting requests wake up.
	// notifyLocked replaces it with nil, so every release wakes each waiter
	// at most once.
	changed chan struct{}
	// wait overrides agentEndpointWait; tests set it before serving.
	wait time.Duration
}

// waitDuration is the bounded wait for a slot.
func (l *agentEndpointLimiter) waitDuration() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.wait > 0 {
		return l.wait
	}
	return agentEndpointWait
}

// setWait overrides the bounded wait; tests shorten it.
func (l *agentEndpointLimiter) setWait(wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.wait = wait
}

// acquire waits up to the configured wait for one admitted request for keyID.
// The returned release must be called on every path; false means the key's
// share or the replica total stayed full for the whole wait.
func (l *agentEndpointLimiter) acquire(ctx context.Context, keyID int64) (func(), bool) {
	return l.withWait(ctx, func() (func(), <-chan struct{}) { return l.tryKey(keyID) })
}

// acquireAuth waits up to the configured wait for one authorization check.
func (l *agentEndpointLimiter) acquireAuth(ctx context.Context) (func(), bool) {
	return l.withWait(ctx, l.tryAuth)
}

// withWait retries try until it admits the request, the bounded wait ends or
// ctx is done.
func (l *agentEndpointLimiter) withWait(ctx context.Context, try func() (func(), <-chan struct{})) (func(), bool) {
	timer := time.NewTimer(l.waitDuration())
	defer timer.Stop()
	for {
		release, full := try()
		if release != nil {
			return release, true
		}
		select {
		case <-full:
		case <-timer.C:
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
	}
}

// tryKey reserves one admitted request for keyID, or returns the channel that
// closes on the next release.
func (l *agentEndpointLimiter) tryKey(keyID int64) (func(), <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active >= agentEndpointTotal || l.perKey[keyID] >= agentEndpointPerKey {
		return nil, l.changedLocked()
	}
	if l.perKey == nil {
		l.perKey = map[int64]int{}
	}
	l.active++
	l.perKey[keyID]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.active--
			l.perKey[keyID]--
			if l.perKey[keyID] == 0 {
				delete(l.perKey, keyID)
			}
			l.notifyLocked()
		})
	}, nil
}

// tryAuth reserves one authorization check, or returns the channel that
// closes on the next release.
func (l *agentEndpointLimiter) tryAuth() (func(), <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.auth >= agentEndpointAuth {
		return nil, l.changedLocked()
	}
	l.auth++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.auth--
			l.notifyLocked()
		})
	}, nil
}

// changedLocked returns the channel waiters block on until the next release.
func (l *agentEndpointLimiter) changedLocked() <-chan struct{} {
	if l.changed == nil {
		l.changed = make(chan struct{})
	}
	return l.changed
}

// notifyLocked wakes every waiting request after a slot was released.
func (l *agentEndpointLimiter) notifyLocked() {
	if l.changed != nil {
		close(l.changed)
		l.changed = nil
	}
}
