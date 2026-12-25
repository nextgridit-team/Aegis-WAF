package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type engineLoadRequest struct {
	method string
	path   string
	body   string
}

type engineLoadUpstream struct {
	mu       sync.Mutex
	requests []engineLoadRequest
	server   *httptest.Server
}

func newEngineLoadUpstream(t *testing.T) *engineLoadUpstream {
	t.Helper()
	up := &engineLoadUpstream{}
	up.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, e := io.ReadAll(r.Body)
		if e != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		up.mu.Lock()
		up.requests = append(up.requests, engineLoadRequest{method: r.Method, path: r.URL.Path, body: string(body)})
		up.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "echo:%s:%s:%s", r.Method, r.URL.Path, body)
	}))
	t.Cleanup(up.server.Close)
	return up
}

func (u *engineLoadUpstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

func (u *engineLoadUpstream) last() (engineLoadRequest, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.requests) == 0 {
		return engineLoadRequest{}, false
	}
	return u.requests[len(u.requests)-1], true
}

func (u *engineLoadUpstream) reset() {
	u.mu.Lock()
	u.requests = nil
	u.mu.Unlock()
}

type engineLoadFixture struct {
	app      *App
	set      signatureSet
	options  managedSignatureOptions
	key      string
	upstream *engineLoadUpstream
}

func newEngineLoadFixture(t *testing.T, mode string, state managedEngineState) *engineLoadFixture {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: mode, AllowedMethods: []string{"GET", "POST"}, Exclusions: []int{911100}}
	options, e = normalizeManagedSignatures(options)
	if e != nil {
		t.Fatal(e)
	}
	key := managedEngineKey(options)
	if state == managedEngineFailed {
		options.Exclusions = []int{999999}
	}
	upstream := newEngineLoadUpstream(t)
	target, e := url.Parse(upstream.server.URL)
	if e != nil {
		t.Fatal(e)
	}
	policy, e := compileProtection(defaultProtection())
	if e != nil {
		t.Fatal(e)
	}
	policy.connectionMode = "block"
	a := &App{managedSlots: make(chan struct{}, 64), access: make(chan accessEvent, 16), engines: newEngineCache(defaultManagedEngineMemory)}
	a.prom = newGatewayTelemetry(a)
	a.active.Store(&snapshot{
		version: 1,
		routes:  map[string]*route{"managed.test": {site: Site{ID: 1, Name: "Managed", TrafficProfile: "api"}, proxy: newProxy(target, true)}},
		policyBindings: map[int64][]compiledPolicyBinding{1: {{
			ID: 1, Name: "Managed", Priority: 10000, Protection: policy,
			ManagedOptions: options, ManagedKey: key, ManagedSet: &set,
		}}},
		rules: map[int64][]compiledRule{},
	})
	return &engineLoadFixture{app: a, set: set, options: options, key: key, upstream: upstream}
}

func (f *engineLoadFixture) markCompiling() {
	f.app.engines.mu.Lock()
	f.app.engines.compiling[f.key] = make(chan struct{})
	f.app.engines.mu.Unlock()
}

func (f *engineLoadFixture) installLoaded(t *testing.T) {
	t.Helper()
	options := f.options
	options.Exclusions = []int{911100}
	runtime, _, e := compileManagedSignatures(f.set, options)
	if e != nil {
		t.Fatal(e)
	}
	f.app.engines.mu.Lock()
	delete(f.app.engines.compiling, f.key)
	f.app.engines.mu.Unlock()
	f.app.engines.install(f.key, runtime, engineEstimate(&f.set))
}

type engineLoadResult struct {
	status int
	body   string
	event  accessEvent
}

func (f *engineLoadFixture) do(t *testing.T, request engineLoadRequest) engineLoadResult {
	t.Helper()
	var body io.Reader
	if request.body != "" {
		body = strings.NewReader(request.body)
	}
	r := httptest.NewRequestWithContext(context.Background(), request.method, "http://managed.test"+request.path, body)
	r.Host = "managed.test"
	r.Header.Set("User-Agent", "ExampleClient/1.0")
	if request.body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	beforeAllowed := prometheusCounter(t, f.app.prom, "aegis_decisions_total", map[string]string{"action": "allowed"})
	beforeBlocked := prometheusCounter(t, f.app.prom, "aegis_decisions_total", map[string]string{"action": "blocked"})
	f.app.Public(w, r)
	if inflight := f.app.metrics.counts()[0].Inflight; inflight != 0 {
		t.Fatalf("inflight metric not released: %d", inflight)
	}
	var event accessEvent
	select {
	case event = <-f.app.access:
	default:
		t.Fatal("request wrote no access event")
	}
	select {
	case extra := <-f.app.access:
		t.Fatalf("request wrote a second access event: %+v", extra)
	default:
	}
	afterAllowed := prometheusCounter(t, f.app.prom, "aegis_decisions_total", map[string]string{"action": "allowed"})
	afterBlocked := prometheusCounter(t, f.app.prom, "aegis_decisions_total", map[string]string{"action": "blocked"})
	changedAllowed, changedBlocked := afterAllowed-beforeAllowed, afterBlocked-beforeBlocked
	if changedAllowed+changedBlocked != 1 || (changedAllowed != 0 && changedBlocked != 0) {
		t.Fatalf("decision metric changed by allowed=%v blocked=%v", changedAllowed, changedBlocked)
	}
	if event.blocked && changedBlocked != 1 {
		t.Fatalf("blocked request counted as allowed: %+v", event)
	}
	if !event.blocked && changedAllowed != 1 {
		t.Fatalf("allowed request counted as blocked: %+v", event)
	}
	return engineLoadResult{status: w.Code, body: w.Body.String(), event: event}
}

func errorBody(t *testing.T, body string) string {
	t.Helper()
	var parsed map[string]string
	if e := json.Unmarshal([]byte(body), &parsed); e != nil {
		t.Fatalf("error body is not JSON: %q", body)
	}
	return parsed["error"]
}

func TestPublicWhileEngineLoads(t *testing.T) {
	requests := []engineLoadRequest{
		{method: "GET", path: "/items"},
		{method: "POST", path: "/items", body: "name=value"},
		{method: "PUT", path: "/items", body: "name=value"},
	}
	for _, mode := range []string{"block", "observe"} {
		for _, failed := range []bool{false, true} {
			name := mode + "/loading"
			if failed {
				name = mode + "/failed"
			}
			t.Run(name, func(t *testing.T) {
				state := managedEngineCompiling
				if failed {
					state = managedEngineFailed
				}
				fixture := newEngineLoadFixture(t, mode, state)
				if !failed {
					fixture.markCompiling()
				}
				wantInspection := "compiling"
				if failed {
					wantInspection = "error"
				}
				for _, request := range requests {
					fixture.upstream.reset()
					got := fixture.do(t, request)
					refused := request.method == "PUT"
					if mode == "block" {
						if got.status != http.StatusServiceUnavailable {
							t.Fatalf("%s during load: status %d", request.method, got.status)
						}
						code := "managed_signature_engine_compiling"
						if failed {
							code = "managed_signature_engine_error"
						}
						if e := errorBody(t, got.body); e != code {
							t.Fatalf("%s during load: error %q", request.method, e)
						}
						if fixture.upstream.count() != 0 {
							t.Fatalf("%s during load: upstream contacted %d times", request.method, fixture.upstream.count())
						}
						if !got.event.blocked || got.event.status != http.StatusServiceUnavailable || got.event.responseSource != "waf" {
							t.Fatalf("%s during load: access event %+v", request.method, got.event)
						}
					} else if refused {
						if got.status != http.StatusForbidden {
							t.Fatalf("refused %s during load: status %d", request.method, got.status)
						}
						if e := errorBody(t, got.body); e != "method_not_allowed" {
							t.Fatalf("refused %s during load: error %q", request.method, e)
						}
						if fixture.upstream.count() != 0 {
							t.Fatalf("refused %s during load: upstream contacted %d times", request.method, fixture.upstream.count())
						}
						if !got.event.blocked || got.event.status != http.StatusForbidden || got.event.responseSource != "waf" {
							t.Fatalf("refused %s during load: access event %+v", request.method, got.event)
						}
					} else {
						wantBody := fmt.Sprintf("echo:%s:%s:%s", request.method, request.path, request.body)
						if got.status != http.StatusOK || got.body != wantBody {
							t.Fatalf("%s during load: status %d body %q", request.method, got.status, got.body)
						}
						if fixture.upstream.count() != 1 {
							t.Fatalf("%s during load: upstream contacted %d times", request.method, fixture.upstream.count())
						}
						seen, _ := fixture.upstream.last()
						if seen.method != request.method || seen.path != request.path || seen.body != request.body {
							t.Fatalf("%s during load: upstream saw %+v", request.method, seen)
						}
						if got.event.blocked || got.event.status != http.StatusOK || got.event.responseSource != "upstream" {
							t.Fatalf("%s during load: access event %+v", request.method, got.event)
						}
					}
					if got.event.managed.Inspection != wantInspection || got.event.managed.Mode != mode || got.event.managed.SetID != fixture.set.ID {
						t.Fatalf("%s during load: managed result %+v", request.method, got.event.managed)
					}
				}
			})
		}
	}
}

func TestPublicAfterEngineLoaded(t *testing.T) {
	requests := []engineLoadRequest{
		{method: "GET", path: "/items"},
		{method: "POST", path: "/items", body: "name=value"},
		{method: "PUT", path: "/items", body: "name=value"},
	}
	for _, mode := range []string{"block", "observe"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newEngineLoadFixture(t, mode, managedEngineCompiling)
			fixture.installLoaded(t)
			for _, request := range requests {
				fixture.upstream.reset()
				got := fixture.do(t, request)
				if request.method == "PUT" {
					if got.status != http.StatusForbidden {
						t.Fatalf("refused %s: status %d", request.method, got.status)
					}
					if e := errorBody(t, got.body); e != "method_not_allowed" {
						t.Fatalf("refused %s: error %q", request.method, e)
					}
					if fixture.upstream.count() != 0 || !got.event.blocked || got.event.responseSource != "waf" {
						t.Fatalf("refused %s: upstream %d event %+v", request.method, fixture.upstream.count(), got.event)
					}
				} else {
					wantBody := fmt.Sprintf("echo:%s:%s:%s", request.method, request.path, request.body)
					if got.status != http.StatusOK || got.body != wantBody {
						t.Fatalf("%s: status %d body %q", request.method, got.status, got.body)
					}
					if fixture.upstream.count() != 1 || got.event.blocked || got.event.responseSource != "upstream" {
						t.Fatalf("%s: upstream %d event %+v", request.method, fixture.upstream.count(), got.event)
					}
				}
				if got.event.status != got.status {
					t.Fatalf("%s: event status %d response %d", request.method, got.event.status, got.status)
				}
				if got.event.managed.Inspection != "complete" || got.event.managed.Mode != mode || got.event.managed.SetID != fixture.set.ID {
					t.Fatalf("%s: managed result %+v", request.method, got.event.managed)
				}
			}
		})
	}
}
