package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer collects the recorder's JSON lines written by concurrent
// requests.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write appends one record line.
func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// records returns every complete record line decoded so far.
func (b *syncBuffer) records(t *testing.T) []record {
	t.Helper()
	b.mu.Lock()
	text := b.buf.String()
	b.mu.Unlock()
	entries := []record{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if line == "" {
			continue
		}
		var entry record
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("record line %q is not JSON: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

// waitRecords waits for want record lines, because the recorder writes a line
// after the response body has been copied to the client.
func (b *syncBuffer) waitRecords(t *testing.T, want int) []record {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		entries := b.records(t)
		if len(entries) >= want {
			return entries
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorder wrote %d records, want %d", len(entries), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// startRecorder serves a recorder forwarding to upstream and returns the
// front server and its log buffer.
func startRecorder(t *testing.T, upstream string) (*httptest.Server, *syncBuffer) {
	t.Helper()
	target, err := url.Parse(upstream)
	if err != nil {
		t.Fatalf("parse upstream %q: %v", upstream, err)
	}
	out := &syncBuffer{}
	front := httptest.NewServer(newRecorder(target, out))
	t.Cleanup(front.Close)
	return front, out
}

// seenRequest is what the upstream received for one forwarded request.
type seenRequest struct {
	method     string
	requestURI string
	host       string
	debug      string
	body       string
}

// TestRecorderForwardsCustomMethod checks that a request with a custom HTTP
// method reaches the gateway unchanged: GoTestWAF's non-CRUD cases send one,
// and a proxy whose parser rejects it returns 400 without forwarding.
func TestRecorderForwardsCustomMethod(t *testing.T) {
	var mu sync.Mutex
	seen := []seenRequest{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("upstream reading body: %v", readErr)
		}
		mu.Lock()
		seen = append(seen, seenRequest{method: r.Method, requestURI: r.RequestURI, host: r.Host,
			debug: r.Header.Get(debugHeader), body: string(body)})
		mu.Unlock()
		w.Header().Set(requestIDHeader, "req-1234")
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusForbidden)
		if _, writeErr := w.Write([]byte("blocked")); writeErr != nil {
			t.Errorf("upstream writing body: %v", writeErr)
		}
	}))
	defer upstream.Close()
	front, out := startRecorder(t, upstream.URL)

	request, err := http.NewRequestWithContext(t.Context(), "CUST", front.URL+"/api/items?x=1",
		strings.NewReader(`{"a":1}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Host = "example.com"
	request.Header.Set(debugHeader, "hash-1")
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("send request: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if response.StatusCode != http.StatusForbidden || string(body) != "blocked" {
		t.Fatalf("response = %d %q, want 403 \"blocked\"", response.StatusCode, body)
	}
	if got := response.Header.Get(requestIDHeader); got != "req-1234" {
		t.Fatalf("response %s = %q, want req-1234", requestIDHeader, got)
	}
	if got := response.Header.Get("X-Upstream"); got != "yes" {
		t.Fatalf("response X-Upstream = %q, want yes", got)
	}
	mu.Lock()
	forwarded := append([]seenRequest(nil), seen...)
	mu.Unlock()
	if len(forwarded) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(forwarded))
	}
	want := seenRequest{method: "CUST", requestURI: "/api/items?x=1", host: "example.com",
		debug: "hash-1", body: `{"a":1}`}
	if forwarded[0] != want {
		t.Fatalf("upstream received %+v, want %+v", forwarded[0], want)
	}
	entries := out.waitRecords(t, 1)
	wantRecord := record{GoTestWAFTest: "hash-1", RequestID: "req-1234", Status: http.StatusForbidden}
	if entries[0] != wantRecord {
		t.Fatalf("record = %+v, want %+v", entries[0], wantRecord)
	}
}

// TestRecorderLogsProxyError checks that a request the proxy could not forward
// answers 502 and still writes a record line with its error.
func TestRecorderLogsProxyError(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	front, out := startRecorder(t, closedURL)

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, front.URL+"/", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set(debugHeader, "hash-dead")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("send request: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("response status = %d, want 502", response.StatusCode)
	}
	entries := out.waitRecords(t, 1)
	if entries[0].GoTestWAFTest != "hash-dead" || entries[0].Status != 0 ||
		entries[0].RequestID != "" || entries[0].Error == "" {
		t.Fatalf("error record = %+v, want hash-dead with status 0 and an error", entries[0])
	}
}

// TestRecorderLogsEachRequestInOrder checks that one connection carrying
// several requests writes one record per request, in order, and forwards a
// large body byte for byte.
func TestRecorderLogsEachRequestInOrder(t *testing.T) {
	largeBody := bytes.Repeat([]byte("a1b2c3d4"), 1<<17)
	var mu sync.Mutex
	bodies := [][]byte{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("upstream reading body: %v", readErr)
		}
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.Header().Set(requestIDHeader, "rid"+r.URL.Path)
		w.WriteHeader(http.StatusOK)
		if _, writeErr := w.Write([]byte("ok")); writeErr != nil {
			t.Errorf("upstream writing body: %v", writeErr)
		}
	}))
	defer upstream.Close()
	front, out := startRecorder(t, upstream.URL)
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1}}

	names := []string{"one", "two", "three"}
	for _, name := range names {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, front.URL+"/"+name,
			bytes.NewReader(largeBody))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		request.Header.Set(debugHeader, "hash-"+name)
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("send request %s: %v", name, err)
		}
		_, copyErr := io.Copy(io.Discard, response.Body)
		if closeErr := response.Body.Close(); copyErr != nil || closeErr != nil {
			t.Fatalf("read response body of %s: %v, close: %v", name, copyErr, closeErr)
		}
	}
	entries := out.waitRecords(t, len(names))
	if len(entries) != len(names) {
		t.Fatalf("recorder wrote %d records, want %d", len(entries), len(names))
	}
	for i, name := range names {
		wantRecord := record{GoTestWAFTest: "hash-" + name, RequestID: "rid/" + name, Status: http.StatusOK}
		if entries[i] != wantRecord {
			t.Fatalf("record %d = %+v, want %+v", i, entries[i], wantRecord)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != len(names) {
		t.Fatalf("upstream received %d requests, want %d", len(bodies), len(names))
	}
	for i, body := range bodies {
		if !bytes.Equal(body, largeBody) {
			t.Fatalf("upstream body %d has %d bytes, want the %d bytes sent", i, len(body), len(largeBody))
		}
	}
}
