package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// managedWaitTestFixture mirrors managedPublicFixture with a configurable
// inspection pool so the per-connection and per-client body-wait bounds can be
// exercised with a small pool.
func managedWaitTestFixture(t *testing.T, upstreamURL string, pool int, overrides ...managedSignatureOptions) *App {
	t.Helper()
	return managedWaitFixture(t, upstreamURL, pool, defaultProtection(), overrides...)
}

// managedWaitFixture builds the wait-quota fixture with the given protection
// settings, so proxy trust and client-address resolution can be configured.
func managedWaitFixture(t *testing.T, upstreamURL string, pool int, settings ProtectionSettings, overrides ...managedSignatureOptions) *App {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block"}
	if len(overrides) > 0 {
		options = overrides[0]
		options.SetID = set.ID
	}
	options, e = normalizeManagedSignatures(options)
	if e != nil {
		t.Fatal(e)
	}
	runtime, options, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	target, e := url.Parse(upstreamURL)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(settings)
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	a := &App{managedSlots: make(chan struct{}, pool), access: make(chan accessEvent, 128)}
	engines := newEngineCache(defaultManagedEngineMemory)
	engines.install(runtime.Key, runtime, engineEstimate(&set))
	a.engines = engines
	a.active.Store(&snapshot{protection: map[int64]*protectionPolicy{1: policy}, routes: map[string]*route{"managed.test": {site: Site{ID: 1}, proxy: newProxy(target, true)}}, policyBindings: map[int64][]compiledPolicyBinding{1: {{ID: 1, Name: "Managed", Priority: 10000, Protection: policy, ManagedOptions: options, ManagedKey: runtime.Key, ManagedSet: &set}}}})
	return a
}

// blockingRequestBody blocks the first Read until release closes, signalling
// started when the handler reaches the read. It models a slow request body
// that has not arrived yet.
type blockingRequestBody struct {
	started chan<- struct{}
	release <-chan struct{}
	once    sync.Once
}

func (b *blockingRequestBody) Read([]byte) (int, error) {
	b.once.Do(func() { b.started <- struct{}{} })
	<-b.release
	return 0, io.EOF
}
func (b *blockingRequestBody) Close() error { return nil }

// slowManagedRequests starts count concurrent POST requests whose bodies block
// before delivering bytes. address picks the remote address for each request.
func slowManagedRequests(a *App, count int, address func(int) string) (release func(), started chan struct{}, responses chan *httptest.ResponseRecorder) {
	unblock := make(chan struct{})
	started = make(chan struct{}, count)
	responses = make(chan *httptest.ResponseRecorder, count)
	for i := 0; i < count; i++ {
		request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://managed.test/webhook", nil)
		request.Body = &blockingRequestBody{started: started, release: unblock}
		request.ContentLength = -1
		request.RemoteAddr = address(i)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("User-Agent", "browser")
		response := httptest.NewRecorder()
		go func() {
			a.Public(response, request)
			responses <- response
		}()
	}
	var releaseOnce sync.Once
	release = func() { releaseOnce.Do(func() { close(unblock) }) }
	return release, started, responses
}

// awaitManagedSlowSettle waits until every slow request either reached its
// body read or returned a response.
func awaitManagedSlowSettle(t *testing.T, count int, started chan struct{}, responses chan *httptest.ResponseRecorder) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(started)+len(responses) < count {
		if time.Now().After(deadline) {
			t.Fatalf("slow requests did not settle: %d reading, %d answered", len(started), len(responses))
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Let the reading requests block in Read before the assertions.
	time.Sleep(20 * time.Millisecond)
}

// managedAccessEvent reads access events until the one for requestID arrives.
func managedAccessEvent(t *testing.T, a *App, requestID string) accessEvent {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case event := <-a.access:
			if event.requestID == requestID {
				return event
			}
		case <-deadline:
			t.Fatalf("no access event for request %s", requestID)
		}
	}
}

func managedLegitGet(t *testing.T, a *App, remoteAddr string) (*httptest.ResponseRecorder, accessEvent) {
	t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://managed.test/resource-exhaustion/legit?status=ok", nil)
	request.RemoteAddr = remoteAddr
	request.Header.Set("User-Agent", "browser")
	response := httptest.NewRecorder()
	a.Public(response, request)
	return response, managedAccessEvent(t, a, response.Header().Get("X-Request-ID"))
}

func managedWaitTestUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, e := io.Copy(io.Discard, r.Body); e != nil {
			http.Error(w, "body read failed", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		if _, e := io.WriteString(w, "ok"); e != nil {
			return
		}
	}))
}

// drainManagedResponses collects the remaining slow-request responses after
// release so no handler goroutine outlives the test.
func drainManagedResponses(t *testing.T, total int, responses chan *httptest.ResponseRecorder) {
	t.Helper()
	for remaining := total; remaining > 0; remaining-- {
		select {
		case <-responses:
		case <-time.After(5 * time.Second):
			t.Fatalf("%d slow requests did not finish", remaining)
		}
	}
}

// assertManagedWaitQuotaEmpty checks the body-wait tables forget every key
// once the requests end.
func assertManagedWaitQuotaEmpty(t *testing.T, a *App) {
	t.Helper()
	a.managedWaits.mu.Lock()
	defer a.managedWaits.mu.Unlock()
	if len(a.managedWaits.conns) != 0 || len(a.managedWaits.clients) != 0 {
		t.Fatalf("body-wait quota leaked %d connections and %d clients", len(a.managedWaits.conns), len(a.managedWaits.clients))
	}
}

// One HTTP/2 connection multiplexing many slow request bodies may not hold
// more than its share of the inspection pool, so a concurrent request on
// another connection is still inspected and served.
func TestManagedSlowBodiesBoundedPerConnection(t *testing.T) {
	up := managedWaitTestUpstream(t)
	defer up.Close()
	const pool, requests, connLimit = 8, 8, 2
	a := managedWaitTestFixture(t, up.URL, pool)
	release, started, responses := slowManagedRequests(a, requests, func(int) string { return "198.51.100.10:40000" })
	defer release()
	awaitManagedSlowSettle(t, requests, started, responses)
	if len(started) != connLimit || len(responses) != requests-connLimit {
		t.Fatalf("one connection held %d slow bodies (%d answered); bound is %d of %d", len(started), len(responses), connLimit, pool)
	}
	for i := 0; i < requests-connLimit; i++ {
		if code := (<-responses).Code; code != http.StatusServiceUnavailable {
			t.Fatalf("over-bound slow body answered %d, want 503", code)
		}
	}
	legit, event := managedLegitGet(t, a, "198.51.100.20:41000")
	if legit.Code != http.StatusOK || event.managed.Inspection != "complete" {
		t.Fatalf("legitimate request answered %d with inspection %q while one connection held its bound", legit.Code, event.managed.Inspection)
	}
	release()
	drainManagedResponses(t, connLimit, responses)
	if len(a.managedSlots) != 0 {
		t.Fatalf("%d inspection reservations leaked", len(a.managedSlots))
	}
	assertManagedWaitQuotaEmpty(t, a)
}

// One client address opening many connections may not hold more than its
// share of the inspection pool; another client's request is still served.
func TestManagedSlowBodiesBoundedPerClient(t *testing.T) {
	up := managedWaitTestUpstream(t)
	defer up.Close()
	const pool, requests, clientLimit = 8, 8, 4
	a := managedWaitTestFixture(t, up.URL, pool)
	release, started, responses := slowManagedRequests(a, requests, func(i int) string {
		return fmt.Sprintf("198.51.100.11:%d", 40000+i)
	})
	defer release()
	awaitManagedSlowSettle(t, requests, started, responses)
	if len(started) != clientLimit || len(responses) != requests-clientLimit {
		t.Fatalf("one client held %d slow bodies (%d answered); bound is %d of %d", len(started), len(responses), clientLimit, pool)
	}
	for i := 0; i < requests-clientLimit; i++ {
		if code := (<-responses).Code; code != http.StatusServiceUnavailable {
			t.Fatalf("over-bound slow body answered %d, want 503", code)
		}
	}
	legit, event := managedLegitGet(t, a, "198.51.100.30:42000")
	if legit.Code != http.StatusOK || event.managed.Inspection != "complete" {
		t.Fatalf("legitimate request answered %d with inspection %q while one client held its bound", legit.Code, event.managed.Inspection)
	}
	release()
	drainManagedResponses(t, clientLimit, responses)
	if len(a.managedSlots) != 0 {
		t.Fatalf("%d inspection reservations leaked", len(a.managedSlots))
	}
	assertManagedWaitQuotaEmpty(t, a)
}

// The body-wait share is returned once the inspected body prefix is read, even
// while the inspection reservation stays held by response inspection. A second
// request on the same connection must therefore still be admitted.
func TestManagedBodyWaitShareReleasedAfterBodyRead(t *testing.T) {
	received := make(chan struct{}, 1)
	unblockUpstream := make(chan struct{})
	var once sync.Once
	finishUpstream := func() { once.Do(func() { close(unblockUpstream) }) }
	defer finishUpstream()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, e := io.Copy(io.Discard, r.Body); e != nil {
			http.Error(w, "body read failed", http.StatusBadRequest)
			return
		}
		select {
		case received <- struct{}{}:
		default:
		}
		<-unblockUpstream
		w.Header().Set("Content-Type", "text/plain")
		if _, e := io.WriteString(w, "ok"); e != nil {
			return
		}
	}))
	defer up.Close()
	// Pool 4: one slow body per connection, two per client.
	a := managedWaitTestFixture(t, up.URL, 4, managedSignatureOptions{Mode: "block", ResponseMode: "block"})
	const remoteAddr = "198.51.100.40:40000"
	first := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://managed.test/webhook", strings.NewReader("message=hello"))
	first.RemoteAddr = remoteAddr
	first.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	first.Header.Set("User-Agent", "browser")
	firstResponse := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		a.Public(firstResponse, first)
		close(firstDone)
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("first request never reached the upstream")
	}
	// The first reservation is still held by response inspection; the second
	// request on the same connection needs only the released body-wait share.
	unblockSecond := make(chan struct{})
	started := make(chan struct{}, 1)
	second := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://managed.test/webhook", nil)
	second.Body = &blockingRequestBody{started: started, release: unblockSecond}
	second.ContentLength = -1
	second.RemoteAddr = remoteAddr
	second.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	second.Header.Set("User-Agent", "browser")
	secondResponse := httptest.NewRecorder()
	secondDone := make(chan struct{})
	go func() {
		a.Public(secondResponse, second)
		close(secondDone)
	}()
	select {
	case <-started:
	case <-secondDone:
		t.Fatalf("second request was refused with %d while the first still held its reservation", secondResponse.Code)
	case <-time.After(5 * time.Second):
		t.Fatal("second request never reached its body read")
	}
	close(unblockSecond)
	finishUpstream()
	for name, done := range map[string]chan struct{}{"first": firstDone, "second": secondDone} {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s request did not finish", name)
		}
	}
	if firstResponse.Code != http.StatusOK || secondResponse.Code != http.StatusOK {
		t.Fatalf("requests answered %d and %d, want 200 after the body-wait share was released", firstResponse.Code, secondResponse.Code)
	}
	if len(a.managedSlots) != 0 {
		t.Fatalf("%d inspection reservations leaked", len(a.managedSlots))
	}
	assertManagedWaitQuotaEmpty(t, a)
}

// The body-wait bounds are shares of the inspection pool, so the default
// 64-slot replica admits 16 body-waiting reservations per connection and 32
// per client address, never the whole pool.
func TestManagedWaitLimitsScaleWithPool(t *testing.T) {
	cases := []struct{ pool, conn, client int }{
		{1, 1, 1},
		{4, 1, 2},
		{8, 2, 4},
		{64, 16, 32},
	}
	for _, test := range cases {
		conn, client := managedWaitLimits(test.pool)
		if conn != test.conn || client != test.client {
			t.Fatalf("pool %d limits = %d conn / %d client, want %d / %d", test.pool, conn, client, test.conn, test.client)
		}
	}
}
