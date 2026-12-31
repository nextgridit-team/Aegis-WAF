// Command gotestwaf-recorder is a recording reverse proxy for the efficacy
// harness. It forwards GoTestWAF's HTTP requests to the gateway unchanged,
// keeping the requested Host header, and writes one JSON line per request with
// the stable GoTestWAF test hash and the gateway's X-Request-ID response
// header, so tests/efficacy.py can join every GoTestWAF request with Aegis's
// own log records.
//
// It is a Go program rather than a Node proxy because GoTestWAF's non-CRUD
// cases send a custom HTTP method, which Node's HTTP parser rejects with 400
// before any proxy logic runs; the request then never reaches the gateway and
// GoTestWAF counts the proxy's 400 as a block. The gateway is a Go server, so
// this proxy accepts and forwards every request the gateway itself accepts.
// tests/efficacy.py adds it in front of the gateway only when
// --request-records is set.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

const (
	debugHeader     = "X-GoTestWAF-Test"
	requestIDHeader = "X-Request-ID"
	defaultUpstream = "http://app:8080"
	defaultListen   = "8080"
	upstreamTimeout = 2 * time.Minute
	readHeaderLimit = 30 * time.Second
)

// record is one JSON log line: the GoTestWAF test hash, the gateway's request
// ID and response status, or the proxy error when no response arrived.
type record struct {
	GoTestWAFTest string `json:"gotestwaf_test"`
	RequestID     string `json:"request_id"`
	Status        int    `json:"status"`
	Error         string `json:"error,omitempty"`
}

// recorder forwards each request to the gateway and logs one record for it.
type recorder struct {
	upstream *url.URL
	client   *http.Client
	out      io.Writer
	mu       sync.Mutex
}

// newRecorder returns a recorder that forwards to upstream and writes its
// records to out.
func newRecorder(upstream *url.URL, out io.Writer) *recorder {
	transport := &http.Transport{
		Proxy:               nil,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 1,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   upstreamTimeout,
		// A redirect is the gateway's answer to the request and is forwarded
		// as received, never followed.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &recorder{upstream: upstream, client: client, out: out}
}

// logRecord writes one record as a single JSON line. A write failure is
// logged and the line is lost; the harness then fails its capture count
// check rather than comparing an incomplete snapshot.
func (rec *recorder) logRecord(entry record) {
	data, err := json.Marshal(entry)
	if err != nil {
		log.Printf("encoding request record: %v", err)
		return
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if _, err := rec.out.Write(append(data, '\n')); err != nil {
		log.Printf("writing request record: %v", err)
	}
}

// forward sends one incoming request to the gateway with its method, target,
// headers (Host included), body and framing unchanged.
func (rec *recorder) forward(req *http.Request) (*http.Response, error) {
	target := rec.upstream.Scheme + "://" + rec.upstream.Host + req.URL.RequestURI()
	//nolint:gosec // G704: the destination is the configured gateway, never a client-chosen host.
	out, err := http.NewRequestWithContext(req.Context(), req.Method, target, req.Body)
	if err != nil {
		return nil, fmt.Errorf("build upstream request: %w", err)
	}
	out.Header = req.Header.Clone()
	out.Host = req.Host
	out.ContentLength = req.ContentLength
	out.TransferEncoding = req.TransferEncoding
	//nolint:gosec // G704: out targets the configured gateway, never a client-chosen host.
	resp, err := rec.client.Do(out)
	if err != nil {
		return nil, fmt.Errorf("forward to %s: %w", rec.upstream, err)
	}
	return resp, nil
}

// copyResponseHeaders copies the gateway's response headers as received.
func copyResponseHeaders(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

// ServeHTTP forwards one request and logs its record. A failed forward is
// recorded with status 0 and its error, so a request lost before the gateway
// stays visible in the log.
func (rec *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	entry := record{GoTestWAFTest: req.Header.Get(debugHeader)}
	resp, err := rec.forward(req)
	if err != nil {
		entry.Error = err.Error()
		rec.logRecord(entry)
		w.WriteHeader(http.StatusBadGateway)
		if _, writeErr := io.WriteString(w, `{"error":"upstream request failed"}`); writeErr != nil {
			log.Printf("writing error response: %v", writeErr)
		}
		return
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("closing upstream response body: %v", closeErr)
		}
	}()
	entry.Status = resp.StatusCode
	entry.RequestID = resp.Header.Get(requestIDHeader)
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if _, copyErr := io.Copy(w, resp.Body); copyErr != nil {
		log.Printf("forwarding response body: %v", copyErr)
	}
	rec.logRecord(entry)
}

// envOr returns the named environment variable, or fallback when it is unset
// or empty.
func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// run serves the recorder until the process is stopped.
func run() error {
	upstream, err := url.Parse(envOr("AEGIS_UPSTREAM", defaultUpstream))
	if err != nil {
		return fmt.Errorf("parse upstream URL: %w", err)
	}
	server := &http.Server{
		Addr:              net.JoinHostPort("", envOr("RECORDER_PORT", defaultListen)),
		Handler:           newRecorder(upstream, os.Stdout),
		ReadHeaderTimeout: readHeaderLimit,
	}
	log.Printf("gotestwaf recorder listening on %s, forwarding to %s", server.Addr, upstream)
	if err := server.ListenAndServe(); err != nil {
		return fmt.Errorf("recorder server: %w", err)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Printf("%v", err)
		os.Exit(1)
	}
}
