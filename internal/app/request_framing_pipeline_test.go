package app

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const pipelineRefusedMarker = "framing-refused-must-not-forward"

type recordedUpstreamRequest struct {
	method string
	path   string
	body   string
	marker string
}

type upstreamRecorder struct {
	mu       sync.Mutex
	requests []recordedUpstreamRequest
}

func (r *upstreamRecorder) record(req *http.Request, body []byte) {
	r.mu.Lock()
	r.requests = append(r.requests, recordedUpstreamRequest{
		method: req.Method,
		path:   req.URL.Path,
		body:   string(body),
		marker: req.Header.Get("X-Pipeline-Marker"),
	})
	r.mu.Unlock()
}

func (r *upstreamRecorder) snapshot() []recordedUpstreamRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recordedUpstreamRequest, len(r.requests))
	copy(out, r.requests)
	return out
}

func assertUpstreamAccepted(t *testing.T, rec *upstreamRecorder, want []recordedUpstreamRequest) {
	t.Helper()
	got := rec.snapshot()
	if len(got) != len(want) {
		t.Fatalf("upstream received %d requests %+v, want %d %+v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("upstream request %d is %+v, want %+v", i, got[i], want[i])
		}
	}
}

func assertNoRefusedRequestForwarded(t *testing.T, rec *upstreamRecorder) {
	t.Helper()
	for _, got := range rec.snapshot() {
		if got.path == "/refused" || got.marker == pipelineRefusedMarker {
			t.Fatalf("refused request reached upstream: %+v", got)
		}
	}
}

type countingListener struct {
	net.Listener
	open *atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	l.open.Add(1)
	return &countingConn{Conn: conn, open: l.open}, nil
}

type countingConn struct {
	net.Conn
	open *atomic.Int32
	once sync.Once
}

func (c *countingConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

type pipelineServer struct {
	addr string
	open atomic.Int32
}

func startPipelineServer(t *testing.T, f *chainFixture, role ListenerRole) *pipelineServer {
	t.Helper()
	base := listenChain(t)
	ps := &pipelineServer{addr: base.Addr().String()}
	listener, srv := NewServerListener(&countingListener{Listener: base, open: &ps.open}, f.app, ServerListenerConfig{Role: role, MaxHeaderBytes: 1 << 20})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	t.Cleanup(func() {
		if cerr := srv.Close(); cerr != nil && !errors.Is(cerr, http.ErrServerClosed) {
			t.Errorf("close test server: %v", cerr)
		}
		select {
		case serveErr := <-done:
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				t.Errorf("serve: %v", serveErr)
			}
		case <-time.After(2 * time.Second):
			t.Error("test server did not stop")
		}
	})
	return ps
}

func forEachPipelineRole(t *testing.T, run func(t *testing.T, role ListenerRole)) {
	t.Helper()
	for _, tc := range []struct {
		name string
		role ListenerRole
	}{
		{name: "http", role: RolePublicHTTP},
		{name: "https", role: RolePublicHTTPS},
	} {
		t.Run(tc.name, func(t *testing.T) { run(t, tc.role) })
	}
}

func dialPipelineClient(t *testing.T, ps *pipelineServer, role ListenerRole) net.Conn {
	t.Helper()
	if role == RolePublicHTTPS {
		return dialChainTLS(t, ps.addr, "", chainTLSConfig([]string{"http/1.1"}))
	}
	return dialChain(t, ps.addr, "")
}

func pipelineGET(path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: " + chainHost + "\r\n\r\n"
}

func pipelinePOST(path, body string) string {
	return "POST " + path + " HTTP/1.1\r\nHost: " + chainHost + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
}

func pipelineRefusedRequest() string {
	return "POST /refused HTTP/1.1\r\nHost: " + chainHost + "\r\nX-Pipeline-Marker: " + pipelineRefusedMarker +
		"\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
}

func pipelinePayload(accepted ...string) string {
	return strings.Join(accepted, "") + pipelineRefusedRequest()
}

func pipelineGate() (chan struct{}, func()) {
	release := make(chan struct{})
	var once sync.Once
	return release, func() { once.Do(func() { close(release) }) }
}

func pipelineAwait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func pipelineSignalOnce(ch chan struct{}) func() {
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

func readPipelineResponse(t *testing.T, reader *bufio.Reader) (int, string) {
	t.Helper()
	res, e := http.ReadResponse(reader, nil)
	if e != nil {
		t.Fatalf("read response: %v", e)
	}
	body, e := io.ReadAll(res.Body)
	if e != nil {
		t.Fatalf("read response body: %v", e)
	}
	if e = res.Body.Close(); e != nil {
		t.Errorf("close response body: %v", e)
	}
	return res.StatusCode, string(body)
}

func readPipelineRefusal(t *testing.T, conn net.Conn, reader *bufio.Reader) {
	t.Helper()
	started := time.Now()
	if e := conn.SetReadDeadline(started.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	status, body := readPipelineResponse(t, reader)
	if status != http.StatusBadRequest || !strings.Contains(body, "ambiguous request framing") {
		t.Fatalf("refusal: status %d body %q, want 400 ambiguous framing", status, body)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("refusal arrived after %v, want within one second", elapsed)
	}
	if e := conn.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e := reader.Read(make([]byte, 1)); e == nil {
		t.Fatal("connection stayed open after refusal")
	} else {
		var netErr net.Error
		if errors.As(e, &netErr) && netErr.Timeout() {
			t.Fatal("connection did not close after refusal")
		}
	}
}

func pipelineFramingGoroutine() bool {
	buf := make([]byte, 4<<20)
	n := runtime.Stack(buf, true)
	return bytes.Contains(buf[:n], []byte("(*framingPump).")) || bytes.Contains(buf[:n], []byte("(*framingConn).startPump"))
}

func assertPipelineReleased(t *testing.T, ps *pipelineServer) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if ps.open.Load() == 0 && !pipelineFramingGoroutine() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("after refusal: open connections=%d, framing goroutine=%v", ps.open.Load(), pipelineFramingGoroutine())
}

func TestRequestFramingPipelineSlowProxiedUpstream(t *testing.T) {
	forEachPipelineRole(t, func(t *testing.T, role ListenerRole) {
		rec := &upstreamRecorder{}
		started := make(chan struct{})
		signal := pipelineSignalOnce(started)
		release, releaseOnce := pipelineGate()
		t.Cleanup(releaseOnce)
		f := newChainFixtureWithUpstream(t, []string{"127.0.0.1/32"}, func(w http.ResponseWriter, r *http.Request) {
			body, e := io.ReadAll(r.Body)
			if e != nil {
				http.Error(w, "body", http.StatusInternalServerError)
				return
			}
			rec.record(r, body)
			signal()
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			if _, e := io.WriteString(w, "slow-complete"); e != nil {
				t.Errorf("write upstream response: %v", e)
			}
		})
		ps := startPipelineServer(t, f, role)
		conn := dialPipelineClient(t, ps, role)
		reader := bufio.NewReader(conn)
		if _, e := io.WriteString(conn, pipelinePayload(pipelineGET("/slow"))); e != nil {
			t.Fatal(e)
		}
		pipelineAwait(t, started, "the upstream to receive the accepted request")
		releaseOnce()
		if status, body := readPipelineResponse(t, reader); status != http.StatusOK || body != "slow-complete" {
			t.Fatalf("accepted response: status %d body %q, want 200 %q", status, body, "slow-complete")
		}
		readPipelineRefusal(t, conn, reader)
		assertPipelineReleased(t, ps)
		assertUpstreamAccepted(t, rec, []recordedUpstreamRequest{{method: http.MethodGet, path: "/slow"}})
		assertNoRefusedRequestForwarded(t, rec)
	})
}

func TestRequestFramingPipelineStreamedResponse(t *testing.T) {
	forEachPipelineRole(t, func(t *testing.T, role ListenerRole) {
		rec := &upstreamRecorder{}
		firstChunk := make(chan struct{})
		signal := pipelineSignalOnce(firstChunk)
		release, releaseOnce := pipelineGate()
		t.Cleanup(releaseOnce)
		f := newChainFixtureWithUpstream(t, []string{"127.0.0.1/32"}, func(w http.ResponseWriter, r *http.Request) {
			body, e := io.ReadAll(r.Body)
			if e != nil {
				http.Error(w, "body", http.StatusInternalServerError)
				return
			}
			rec.record(r, body)
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flush", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			if _, e := io.WriteString(w, "first-"); e != nil {
				return
			}
			flusher.Flush()
			signal()
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			if _, e := io.WriteString(w, "second"); e != nil {
				t.Errorf("write second chunk: %v", e)
				return
			}
			flusher.Flush()
		})
		ps := startPipelineServer(t, f, role)
		conn := dialPipelineClient(t, ps, role)
		reader := bufio.NewReader(conn)
		if _, e := io.WriteString(conn, pipelinePayload(pipelineGET("/stream"))); e != nil {
			t.Fatal(e)
		}
		pipelineAwait(t, firstChunk, "the upstream to start the streamed response")
		releaseOnce()
		if status, body := readPipelineResponse(t, reader); status != http.StatusOK || body != "first-second" {
			t.Fatalf("streamed response: status %d body %q, want 200 %q", status, body, "first-second")
		}
		readPipelineRefusal(t, conn, reader)
		assertPipelineReleased(t, ps)
		assertUpstreamAccepted(t, rec, []recordedUpstreamRequest{{method: http.MethodGet, path: "/stream"}})
		assertNoRefusedRequestForwarded(t, rec)
	})
}

func TestRequestFramingPipelineSeveralAcceptedBeforeRefusal(t *testing.T) {
	forEachPipelineRole(t, func(t *testing.T, role ListenerRole) {
		rec := &upstreamRecorder{}
		thirdStarted := make(chan struct{})
		signal := pipelineSignalOnce(thirdStarted)
		release, releaseOnce := pipelineGate()
		t.Cleanup(releaseOnce)
		f := newChainFixtureWithUpstream(t, []string{"127.0.0.1/32"}, func(w http.ResponseWriter, r *http.Request) {
			body, e := io.ReadAll(r.Body)
			if e != nil {
				http.Error(w, "body", http.StatusInternalServerError)
				return
			}
			rec.record(r, body)
			path := r.URL.Path
			if path == "/third" {
				signal()
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			if _, e := io.WriteString(w, "reply"+path); e != nil {
				t.Errorf("write upstream response: %v", e)
			}
		})
		ps := startPipelineServer(t, f, role)
		conn := dialPipelineClient(t, ps, role)
		reader := bufio.NewReader(conn)
		payload := pipelinePayload(pipelineGET("/first"), pipelineGET("/second"), pipelineGET("/third"))
		if _, e := io.WriteString(conn, payload); e != nil {
			t.Fatal(e)
		}
		pipelineAwait(t, thirdStarted, "the upstream to receive the third accepted request")
		releaseOnce()
		for _, path := range []string{"/first", "/second", "/third"} {
			status, body := readPipelineResponse(t, reader)
			if status != http.StatusOK || body != "reply"+path {
				t.Fatalf("response for %s: status %d body %q, want 200 %q", path, status, body, "reply"+path)
			}
		}
		readPipelineRefusal(t, conn, reader)
		assertPipelineReleased(t, ps)
		assertUpstreamAccepted(t, rec, []recordedUpstreamRequest{
			{method: http.MethodGet, path: "/first"},
			{method: http.MethodGet, path: "/second"},
			{method: http.MethodGet, path: "/third"},
		})
		assertNoRefusedRequestForwarded(t, rec)
	})
}

func TestRequestFramingPipelineUploadStillRead(t *testing.T) {
	forEachPipelineRole(t, func(t *testing.T, role ListenerRole) {
		rec := &upstreamRecorder{}
		started := make(chan struct{})
		signal := pipelineSignalOnce(started)
		release, releaseOnce := pipelineGate()
		t.Cleanup(releaseOnce)
		f := newChainFixtureWithUpstream(t, []string{"127.0.0.1/32"}, func(w http.ResponseWriter, r *http.Request) {
			body, e := io.ReadAll(r.Body)
			if e != nil {
				http.Error(w, "body", http.StatusInternalServerError)
				return
			}
			rec.record(r, body)
			signal()
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			if _, e := io.WriteString(w, "upload-ok"); e != nil {
				t.Errorf("write upstream response: %v", e)
			}
		})
		ps := startPipelineServer(t, f, role)
		conn := dialPipelineClient(t, ps, role)
		reader := bufio.NewReader(conn)
		body := strings.Repeat("upload-body-", 2048)
		if _, e := io.WriteString(conn, pipelinePayload(pipelinePOST("/upload", body))); e != nil {
			t.Fatal(e)
		}
		pipelineAwait(t, started, "the upstream to receive the upload")
		time.Sleep(50 * time.Millisecond)
		if ps.open.Load() == 0 {
			t.Fatal("accepted upload connection closed before its handler returned")
		}
		releaseOnce()
		if status, respBody := readPipelineResponse(t, reader); status != http.StatusOK || respBody != "upload-ok" {
			t.Fatalf("upload response: status %d body %q, want 200 %q", status, respBody, "upload-ok")
		}
		readPipelineRefusal(t, conn, reader)
		assertPipelineReleased(t, ps)
		assertUpstreamAccepted(t, rec, []recordedUpstreamRequest{{method: http.MethodPost, path: "/upload", body: body}})
		assertNoRefusedRequestForwarded(t, rec)
	})
}

func TestRequestFramingPipelineClientLeavesEarly(t *testing.T) {
	forEachPipelineRole(t, func(t *testing.T, role ListenerRole) {
		rec := &upstreamRecorder{}
		started := make(chan struct{})
		signal := pipelineSignalOnce(started)
		release, releaseOnce := pipelineGate()
		t.Cleanup(releaseOnce)
		var canceled atomic.Bool
		f := newChainFixtureWithUpstream(t, []string{"127.0.0.1/32"}, func(w http.ResponseWriter, r *http.Request) {
			body, e := io.ReadAll(r.Body)
			if e != nil {
				canceled.Store(true)
				return
			}
			rec.record(r, body)
			signal()
			select {
			case <-release:
				if r.Context().Err() != nil {
					canceled.Store(true)
					return
				}
				if _, e := io.WriteString(w, "after-leave"); e != nil {
					t.Errorf("write upstream response: %v", e)
				}
			case <-r.Context().Done():
				canceled.Store(true)
			}
		})
		ps := startPipelineServer(t, f, role)
		conn := dialPipelineClient(t, ps, role)
		if _, e := io.WriteString(conn, pipelinePayload(pipelineGET("/early"))); e != nil {
			t.Fatal(e)
		}
		if e := conn.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			t.Error(e)
		}
		pipelineAwait(t, started, "the upstream to receive the accepted request")
		time.Sleep(50 * time.Millisecond)
		if ps.open.Load() == 0 {
			t.Fatal("accepted connection closed before its handler returned")
		}
		releaseOnce()
		assertPipelineReleased(t, ps)
		if canceled.Load() {
			t.Fatal("accepted request context was cancelled before its handler returned")
		}
		assertUpstreamAccepted(t, rec, []recordedUpstreamRequest{{method: http.MethodGet, path: "/early"}})
		assertNoRefusedRequestForwarded(t, rec)
	})
}
