package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testAPI struct {
	t          *testing.T
	client     *http.Client
	base, csrf string
}

// swapDefaultTransport replaces http.DefaultTransport for the rest of the test
// and returns the previous one. The ACME client has no transport of its own, so
// a test CA can only be reached this way. Every HTTP client in the process
// reads the variable, so the test must not be parallel: t.Setenv panics if it
// or a parent is.
func swapDefaultTransport(t *testing.T, transport http.RoundTripper) http.RoundTripper {
	t.Helper()
	t.Setenv("AEGIS_TEST_NOT_PARALLEL", "1")
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })
	return previous
}

func (c *testAPI) call(method, path string, body any, want int) []byte {
	return c.callContext(context.Background(), method, path, body, want)
}

// callContext issues a management API request on the caller's context.
func (c *testAPI) callContext(ctx context.Context, method, path string, body any, want int) []byte {
	c.t.Helper()
	b := mustJSON(c.t, body)
	r, e := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(b))
	if e != nil {
		c.t.Fatal(e)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Requested-With", "aegis-waf")
	r.Header.Set("X-CSRF-Token", c.csrf)
	res, e := c.client.Do(r)
	if e != nil {
		c.t.Fatal(e)
	}
	defer res.Body.Close()
	data, e := io.ReadAll(res.Body)
	if e != nil {
		c.t.Fatal(e)
	}
	if res.StatusCode != want {
		c.t.Fatalf("%s %s: got %d want %d: %s", method, path, res.StatusCode, want, data)
	}
	return data
}

// dbTestSlots bounds how many database-backed tests run concurrently; suite
// parallelizes across the host's cores, but every replica keeps its own
// connection pool and the postgres behind TEST_DATABASE_URL caps concurrent
// connections. Serial tests acquire and release immediately.
func mustID(t *testing.T, data []byte) int64 {
	t.Helper()
	var v struct {
		ID int64 `json:"id"`
	}
	if e := json.Unmarshal(data, &v); e != nil || v.ID == 0 {
		t.Fatalf("missing id: %s", data)
	}
	return v.ID
}
func eventually(t *testing.T, fn func() bool) {
	t.Helper()
	// The ceiling is a safety bound for a stuck condition, not a speed
	// expectation: on a busy machine under the race detector a background
	// managed-signature engine compile or a database round trip can take far
	// more than a few seconds. The test binary's own deadline caps the wait.
	until := time.Now().Add(time.Minute)
	if limit, ok := t.Deadline(); ok && limit.Before(until) {
		until = limit
	}
	for time.Now().Before(until) {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition did not converge")
}
func TestIntegration(t *testing.T) {
	// Not parallel: the ACME subtest swaps the process-global
	// http.DefaultTransport, which every parallel test's http.Client reads
	// per call. Running exclusively keeps that write from racing them.
	cfg := testDB(t)
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	ctx := context.Background()
	s1, s2 := httptest.NewServer(a.Management()), httptest.NewServer(b.Management())
	defer s1.Close()
	defer s2.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	c := testAPI{t, client, s1.URL, ""}
	other := testAPI{t, client, s2.URL, ""}
	password := "correct horse battery gateway"
	t.Run("bootstrap sessions and CSRF", func(t *testing.T) {
		c.t = t
		other.t = t
		c.callContext(ctx, "GET", "/api/me", nil, 401)
		c.callContext(ctx, "POST", "/api/setup", map[string]string{"username": "admin", "password": password, "secret": "incorrect"}, 403)
		c.callContext(ctx, "POST", "/api/setup", map[string]string{"username": "", "password": "", "secret": " \t" + cfg.BootstrapSecret + "\r\n "}, 400)
		c.callContext(ctx, "POST", "/api/setup", map[string]string{"username": "admin", "password": password, "secret": cfg.BootstrapSecret}, 201)
		c.callContext(ctx, "POST", "/api/setup", map[string]string{"username": "other", "password": password, "secret": cfg.BootstrapSecret}, 409)
		data := c.callContext(ctx, "POST", "/api/login", map[string]string{"username": "admin", "password": password}, 200)
		var login map[string]string
		if e := json.Unmarshal(data, &login); e != nil {
			t.Fatal(e)
		}
		c.csrf = login["csrf"]
		other.csrf = c.csrf
		other.callContext(ctx, "GET", "/api/me", nil, 200)
		saved := c.csrf
		c.csrf = "bad"
		c.callContext(ctx, "POST", "/api/sites", map[string]any{"initial_policy_id": 0}, 403)
		c.csrf = saved
		r, e := http.NewRequestWithContext(ctx, "POST", s1.URL+"/api/logout", strings.NewReader("{}"))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Requested-With", "aegis-waf")
		r.Header.Set("X-CSRF-Token", saved)
		r.Header.Set("Origin", "https://evil.example")
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatal("accepted cross-origin mutation")
		}
	})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(202)
		if _, e := io.WriteString(w, "application response"); e != nil {
			t.Errorf("write upstream response: %v", e)
		}
	}))
	defer upstream.Close()
	now := time.Now()
	chain, key := testCertificate(t, []string{"app.example.com"}, 100, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	var certID, siteID int64
	t.Run("upload attach encryption and shared snapshots", func(t *testing.T) {
		c.t = t
		other.t = t
		certID = mustID(t, c.callContext(ctx, "POST", "/api/certificates", map[string]string{"name": "Application TLS", "chain_pem": chain, "private_key_pem": key}, 200))
		var encrypted []byte
		if e := a.db.QueryRow(ctx, "SELECT key_cipher FROM certificates WHERE id=$1", certID).Scan(&encrypted); e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(encrypted, []byte("PRIVATE KEY")) || bytes.Equal(encrypted, []byte(key)) {
			t.Fatal("private key stored as plaintext")
		}
		body := map[string]any{"initial_policy_id": 0, "name": "Application", "hostnames": []string{"app.example.com"}, "upstream": upstream.URL, "certificate_id": certID, "redirect_https": true, "preserve_host": true, "enabled": true}
		siteID = mustID(t, c.callContext(ctx, "POST", "/api/sites", body, 200))
		body["name"] = "Duplicate"
		c.callContext(ctx, "POST", "/api/sites", body, 409)
		body["hostnames"] = []string{"other.example.com"}
		c.callContext(ctx, "POST", "/api/sites", body, 400)
		for _, replica := range []*App{a, b} {
			if e := replica.refresh(ctx); e != nil {
				t.Fatal(e)
			}
			pair, e := replica.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "app.example.com"})
			if e != nil || pair.Leaf.SerialNumber.Int64() != 100 {
				t.Fatal(e)
			}
			r := httptest.NewRequestWithContext(ctx, "GET", "http://app.example.com/safe", nil)
			w := httptest.NewRecorder()
			replica.Public(w, r)
			if w.Code != 308 || w.Header().Get("Location") != "https://app.example.com/safe" {
				t.Fatalf("redirect: %d %v", w.Code, w.Header())
			}
		}
		read := other.callContext(ctx, "GET", "/api/certificates", nil, 200)
		if bytes.Contains(read, []byte("PRIVATE KEY")) || bytes.Contains(read, []byte("key_cipher")) {
			t.Fatal("key exposed")
		}
		if !bytes.Contains(read, []byte("Application TLS")) || !bytes.Contains(read, []byte("assigned_sites")) {
			t.Fatal(string(read))
		}
	})
	tlsServer := httptest.NewUnstartedServer(http.HandlerFunc(b.Public))
	tlsServer.TLS = b.TLSConfig()
	tlsServer.StartTLS()
	defer tlsServer.Close()
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "app.example.com"}}
	defer transport.CloseIdleConnections()
	httpsClient := &http.Client{Transport: transport}
	getTLS := func(t *testing.T, want int64) {
		t.Helper()
		transport.CloseIdleConnections()
		r, e := http.NewRequestWithContext(context.Background(), "GET", tlsServer.URL+"/", nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Host = "app.example.com"
		res, e := httpsClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(res.Body)
		if e != nil {
			t.Fatal(e)
		}
		if e := res.Body.Close(); e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != 202 || string(data) != "application response" || res.TLS.PeerCertificates[0].SerialNumber.Int64() != want {
			t.Fatalf("unexpected proxied TLS response: %d %s", res.StatusCode, data)
		}
	}
	t.Run("live TLS replacement rollback and propagation", func(t *testing.T) {
		c.t = t
		getTLS(t, 100)
		wrong, wkey := testCertificate(t, []string{"wrong.example.com"}, 101, now.Add(-time.Hour), now.Add(time.Hour))
		c.callContext(ctx, "PUT", fmt.Sprintf("/api/certificates/%d", certID), map[string]string{"name": "wrong", "chain_pem": wrong, "private_key_pem": wkey}, 400)
		getTLS(t, 100)
		replacement, rkey := testCertificate(t, []string{"app.example.com"}, 102, now.Add(-time.Hour), now.Add(90*24*time.Hour))
		_, e := a.db.Exec(ctx, "ALTER TABLE audit_events ADD CONSTRAINT test_failure CHECK(action<>'certificate.replaced')")
		if e != nil {
			t.Fatal(e)
		}
		c.callContext(ctx, "PUT", fmt.Sprintf("/api/certificates/%d", certID), map[string]string{"name": "replace", "chain_pem": replacement, "private_key_pem": rkey}, 503)
		if _, e = a.db.Exec(ctx, "ALTER TABLE audit_events DROP CONSTRAINT test_failure"); e != nil {
			t.Fatal(e)
		}
		if e = b.refresh(ctx); e != nil {
			t.Fatal(e)
		}
		getTLS(t, 100)
		c.callContext(ctx, "PUT", fmt.Sprintf("/api/certificates/%d", certID), map[string]string{"name": "replace", "chain_pem": replacement, "private_key_pem": rkey}, 200)
		pollCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); b.Background(pollCtx) }()
		eventually(t, func() bool {
			s := b.active.Load()
			return s.routes["app.example.com"].cert.Leaf.SerialNumber.Int64() == 102
		})
		cancel()
		<-done
		getTLS(t, 102)
		c.callContext(ctx, "DELETE", fmt.Sprintf("/api/certificates/%d", certID), nil, 409)
	})
	t.Run("ACME shared challenges coordinated issuance retry and renewal", func(t *testing.T) {
		c.t = t
		ca := newTestCA(t, a, b)
		defer ca.server.Close()
		swapDefaultTransport(t, ca.server.Client().Transport)
		c.callContext(ctx, "GET", "/api/acme/directory?url="+url.QueryEscape(ca.server.URL+"/directory"), nil, 200)
		c.callContext(ctx, "POST", "/api/acme/accounts", map[string]any{"directory": ca.server.URL + "/directory", "email": "admin@example.com", "accept_terms": false}, 400)
		account := mustID(t, c.callContext(ctx, "POST", "/api/acme/accounts", map[string]any{"directory": ca.server.URL + "/directory", "email": "admin@example.com", "accept_terms": true}, 201))
		acmeCert := mustID(t, c.callContext(ctx, "POST", "/api/acme/certificates", map[string]any{"name": "ACME application", "domains": []string{"acme.example.com"}, "account_id": account}, 202))
		var job int64
		if e := a.db.QueryRow(ctx, "SELECT id FROM jobs WHERE certificate_id=$1", acmeCert).Scan(&job); e != nil {
			t.Fatal(e)
		}
		var wg sync.WaitGroup
		for _, replica := range []*App{a, b} {
			wg.Add(1)
			go func(replica *App) { defer wg.Done(); replica.runJob(ctx, job, acmeCert) }(replica)
		}
		wg.Wait()
		var jobStatus, msg string
		if e := a.db.QueryRow(ctx, "SELECT status,error FROM jobs WHERE id=$1", job).Scan(&jobStatus, &msg); e != nil {
			t.Fatal(e)
		}
		if jobStatus != "succeeded" {
			t.Fatalf("issuance status=%s error=%s", jobStatus, msg)
		}
		if ca.orders.Load() != 1 || ca.challenges.Load() != 2 {
			t.Fatalf("orders %d, replica challenges %d", ca.orders.Load(), ca.challenges.Load())
		}
		var oldChain string
		if e := a.db.QueryRow(ctx, "SELECT chain_pem FROM certificates WHERE id=$1", acmeCert).Scan(&oldChain); e != nil {
			t.Fatal(e)
		}
		c.callContext(ctx, "PUT", fmt.Sprintf("/api/certificates/%d/renewal", acmeCert), map[string]any{"renew_before_days": 45}, 200)

		c.callContext(ctx, "POST", fmt.Sprintf("/api/certificates/%d/renew", certID), map[string]any{}, 409)
		c.callContext(ctx, "POST", "/api/certificates/999999/renew", map[string]any{}, 404)
		savedCSRF := c.csrf
		c.csrf = ""
		c.callContext(ctx, "POST", fmt.Sprintf("/api/certificates/%d/renew", acmeCert), map[string]any{}, 403)
		c.csrf = savedCSRF
		forced := mustID(t, c.callContext(ctx, "POST", fmt.Sprintf("/api/certificates/%d/renew", acmeCert), map[string]any{}, 202))
		c.callContext(ctx, "POST", fmt.Sprintf("/api/certificates/%d/renew", acmeCert), map[string]any{}, 409)
		var stillActive string
		if e := a.db.QueryRow(ctx, "SELECT chain_pem FROM certificates WHERE id=$1", acmeCert).Scan(&stillActive); e != nil {
			t.Fatal(e)
		}
		if stillActive != oldChain {
			t.Fatal("queueing renewal replaced the certificate before issuance")
		}
		b.runJob(ctx, forced, acmeCert)
		if e := a.db.QueryRow(ctx, "SELECT chain_pem FROM certificates WHERE id=$1", acmeCert).Scan(&stillActive); e != nil {
			t.Fatal(e)
		}
		if stillActive == oldChain {
			t.Fatal("forced early renewal did not replace the certificate")
		}
		var renewalDays int
		if err := b.db.QueryRow(ctx, "SELECT renew_before_days FROM certificates WHERE id=$1", acmeCert).Scan(&renewalDays); err != nil || renewalDays != 45 {
			t.Fatal("renewal did not retain the configured window", renewalDays, err)
		}
		oldChain = stillActive
		ca.fail.Store(true)
		// Force renewal eligibility without changing the cached or stored certificate material.
		if _, e := a.db.Exec(ctx, "UPDATE certificates SET not_before=now()-interval '60 days',not_after=now()+interval '1 day' WHERE id=$1", acmeCert); e != nil {
			t.Fatal(e)
		}
		a.schedule(ctx)
		a.schedule(ctx)
		var renewal int64
		if e := a.db.QueryRow(ctx, "SELECT id FROM jobs WHERE certificate_id=$1 AND status='queued'", acmeCert).Scan(&renewal); e != nil {
			t.Fatal(e)
		}
		a.runJob(ctx, renewal, acmeCert)
		var kept string
		if e := a.db.QueryRow(ctx, "SELECT chain_pem FROM certificates WHERE id=$1", acmeCert).Scan(&kept); e != nil {
			t.Fatal(e)
		}
		if e := a.db.QueryRow(ctx, "SELECT status,error FROM jobs WHERE id=$1", renewal).Scan(&jobStatus, &msg); e != nil {
			t.Fatal(e)
		}
		if kept != oldChain || jobStatus != "retry" || msg == "" {
			t.Fatalf("failed renewal did not preserve certificate: %s %s", jobStatus, msg)
		}
		var next time.Time
		if e := a.db.QueryRow(ctx, "SELECT next_attempt FROM jobs WHERE id=$1", renewal).Scan(&next); e != nil {
			t.Fatal(e)
		}
		if !next.After(time.Now()) {
			t.Fatal("missing retry backoff")
		}
		ca.fail.Store(false)
		c.callContext(ctx, "POST", fmt.Sprintf("/api/acme/jobs/%d/retry", renewal), map[string]any{}, 202)
		b.runJob(ctx, renewal, acmeCert)
		if e := a.db.QueryRow(ctx, "SELECT status,error FROM jobs WHERE id=$1", renewal).Scan(&jobStatus, &msg); e != nil {
			t.Fatal(e)
		}
		if jobStatus != "succeeded" {
			t.Fatalf("retry did not succeed: %s", msg)
		}
		// A stale 'running' job whose connection died must be recovered by another replica.
		if _, e := a.db.Exec(ctx, "UPDATE certificates SET not_before=now()-interval '60 days',not_after=now()+interval '1 day' WHERE id=$1", acmeCert); e != nil {
			t.Fatal(e)
		}
		a.schedule(ctx)
		var orphan int64
		if e := a.db.QueryRow(ctx, "SELECT id FROM jobs WHERE certificate_id=$1 AND status='queued'", acmeCert).Scan(&orphan); e != nil {
			t.Fatal(e)
		}
		if _, e := a.db.Exec(ctx, "UPDATE jobs SET status='running',owner='dead-replica' WHERE id=$1", orphan); e != nil {
			t.Fatal(e)
		}
		b.runJob(ctx, orphan, acmeCert)
		if e := a.db.QueryRow(ctx, "SELECT status FROM jobs WHERE id=$1", orphan).Scan(&jobStatus); e != nil {
			t.Fatal(e)
		}
		if jobStatus != "succeeded" {
			t.Fatal("orphaned job not recovered")
		}
	})
	t.Run("audit access log persistence and session revocation", func(t *testing.T) {
		c.t = t
		other.t = t
		data := c.callContext(ctx, "GET", "/api/audit", nil, 200)
		for _, action := range []string{"certificate.uploaded", "certificate.replaced", "site.saved", "acme.certificate.issued"} {
			if !bytes.Contains(data, []byte(action)) {
				t.Fatal("missing audit: " + action)
			}
		}
		if bytes.Contains(data, []byte(password)) || bytes.Contains(data, []byte(key)) {
			t.Fatal("secret in audit")
		}
		logCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); b.logWorker(logCtx) }()
		eventually(t, func() bool {
			var n int
			if e := a.db.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE site_id=$1", siteID).Scan(&n); e != nil {
				t.Fatal(e)
			}
			return n > 0
		})
		cancel()
		<-done
		c.callContext(ctx, "POST", "/api/logout", map[string]any{}, 200)
		other.callContext(ctx, "GET", "/api/me", nil, 401)
		data = c.callContext(ctx, "POST", "/api/login", map[string]string{"username": "admin", "password": password}, 200)
		var login map[string]string
		if e := json.Unmarshal(data, &login); e != nil {
			t.Fatal(e)
		}
		c.csrf = login["csrf"]
	})
	t.Run("database failure retains last working proxy and refuses administration", func(t *testing.T) {
		c.t = t
		a.db.Close()
		b.db.Close()
		if e := b.refresh(ctx); e == nil {
			t.Fatal("database failure not reported")
		}
		getTLS(t, 102)
		c.callContext(ctx, "POST", "/api/sites", map[string]any{"initial_policy_id": 0}, 503)
		c.callContext(ctx, "GET", "/readyz", nil, 200)
	})
}

// testCA implements a local RFC 8555 interaction fixture. It exercises the real
// x/crypto/acme client; it is not used by the application or shipped as a service.
type testCA struct {
	dns                   bool
	dnsValidate           func() bool
	server                *httptest.Server
	orders, challenges    atomic.Int64
	fail                  atomic.Bool
	mu                    sync.Mutex
	authorized, finalized bool
	hosts                 []string
	chain                 string
	replicas              []*App
	t                     *testing.T
	// ACME Renewal Information (RFC 9773) fixture controls.
	ariEnabled  atomic.Bool
	ariStatus   atomic.Int64
	ariStart    atomic.Int64
	ariEnd      atomic.Int64
	ariRequests atomic.Int64
	ariReplaced atomic.Bool
	ariRetry    atomic.Value
	ariRaw      atomic.Value
	ariIDs      []string
	replaces    []string
}

func newTestCA(t *testing.T, replicas ...*App) *testCA {
	ca := &testCA{t: t, replicas: replicas}
	ca.ariRetry.Store("21600")
	ca.ariRaw.Store("")
	ca.server = httptest.NewTLSServer(http.HandlerFunc(ca.serve))
	return ca
}

// ariWindow returns the suggested renewal window the fixture serves: the
// configured range, or two hours from now through four hours from now.
func (ca *testCA) ariWindow() (time.Time, time.Time) {
	if start := ca.ariStart.Load(); start != 0 {
		return time.Unix(start, 0).UTC(), time.Unix(ca.ariEnd.Load(), 0).UTC()
	}
	now := time.Now()
	return now.Add(2 * time.Hour), now.Add(4 * time.Hour)
}

// serveARI answers renewal-info requests. The caller (serve) already holds
// ca.mu.
func (ca *testCA) serveARI(w http.ResponseWriter, r *http.Request) {
	ca.ariRequests.Add(1)
	ca.ariIDs = append(ca.ariIDs, strings.TrimPrefix(r.URL.Path, "/renewal-info/"))
	retry, ok := ca.ariRetry.Load().(string)
	if !ok {
		retry = "21600"
	}
	w.Header().Set("Retry-After", retry)
	if status := int(ca.ariStatus.Load()); status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	raw, ok := ca.ariRaw.Load().(string)
	if ok && raw != "" {
		if _, err := io.WriteString(w, raw); err != nil {
			return
		}
		return
	}
	start, end := ca.ariWindow()
	respond(w, 200, map[string]any{"suggestedWindow": map[string]string{"start": start.Format(time.RFC3339), "end": end.Format(time.RFC3339)}})
}

func (ca *testCA) recordedReplaces() []string {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return append([]string(nil), ca.replaces...)
}
func (ca *testCA) serve(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	w.Header().Set("Replay-Nonce", token())
	w.Header().Set("Content-Type", "application/json")
	base := ca.server.URL
	decodePayload := func(v any) {
		var envelope struct {
			Payload string `json:"payload"`
		}
		if e := json.NewDecoder(r.Body).Decode(&envelope); e != nil {
			ca.t.Errorf("ACME envelope: %v", e)
		}
		body, e := base64.RawURLEncoding.DecodeString(envelope.Payload)
		if e != nil {
			ca.t.Errorf("ACME payload encoding: %v", e)
		}
		if e := json.Unmarshal(body, v); e != nil {
			ca.t.Errorf("ACME payload: %v", e)
		}
	}
	order := func() map[string]any {
		state := "pending"
		if ca.authorized {
			state = "ready"
		}
		if ca.finalized {
			state = "valid"
		}
		return map[string]any{"status": state, "identifiers": []map[string]string{{"type": "dns", "value": "acme.example.com"}}, "authorizations": []string{base + "/authz/1"}, "finalize": base + "/finalize/1", "certificate": base + "/certificate/1"}
	}
	switch r.URL.Path {
	case "/directory":
		directory := map[string]any{"newNonce": base + "/nonce", "newAccount": base + "/account", "newOrder": base + "/new-order", "meta": map[string]string{"termsOfService": base + "/terms"}}
		if ca.ariEnabled.Load() {
			directory["renewalInfo"] = base + "/renewal-info"
		}
		respond(w, 200, directory)
	case "/nonce":
		w.WriteHeader(200)
	case "/account":
		w.Header().Set("Location", base+"/account/1")
		respond(w, 201, map[string]any{"status": "valid", "contact": []string{"mailto:admin@example.com"}, "orders": base + "/orders"})
	case "/new-order":
		if ca.fail.Load() {
			respond(w, 400, map[string]any{"type": "urn:ietf:params:acme:error:rejectedIdentifier", "detail": "temporary test failure", "status": 400})
			return
		}
		var body struct {
			Identifiers []struct {
				Value string `json:"value"`
			} `json:"identifiers"`
			Replaces string `json:"replaces"`
		}
		decodePayload(&body)
		ca.replaces = append(ca.replaces, body.Replaces)
		if body.Replaces != "" && ca.ariReplaced.Load() {
			respond(w, 409, map[string]any{"type": "urn:ietf:params:acme:error:alreadyReplaced", "detail": "already replaced", "status": 409})
			return
		}
		ca.hosts = nil
		for _, id := range body.Identifiers {
			ca.hosts = append(ca.hosts, id.Value)
		}
		ca.authorized = false
		ca.finalized = false
		ca.orders.Add(1)
		w.Header().Set("Location", base+"/order/1")
		respond(w, 201, order())
	case "/order/1":
		respond(w, 200, order())
	case "/authz/1":
		state := "pending"
		if ca.authorized {
			state = "valid"
		}
		challengeType := "http-01"
		if ca.dns {
			challengeType = "dns-01"
		}
		respond(w, 200, map[string]any{"status": state, "wildcard": ca.dns, "identifier": map[string]string{"type": "dns", "value": "acme.example.com"}, "challenges": []map[string]string{{"type": challengeType, "url": base + "/challenge/1", "status": state, "token": "shared-challenge-token"}}})
	case "/challenge/1":
		if ca.dns && (ca.dnsValidate == nil || !ca.dnsValidate()) {
			ca.t.Error("DNS TXT challenge missing at validation")
			w.WriteHeader(400)
			return
		}
		for _, a := range ca.replicas {
			r := httptest.NewRequestWithContext(r.Context(), "GET", "http://acme.example.com/.well-known/acme-challenge/shared-challenge-token", nil)
			rec := httptest.NewRecorder()
			a.Public(rec, r)
			if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "shared-challenge-token.") {
				ca.t.Errorf("challenge unavailable on replica: %d %s", rec.Code, rec.Body.String())
			}
			ca.challenges.Add(1)
		}
		ca.authorized = true
		respond(w, 200, map[string]string{"type": "http-01", "url": base + "/challenge/1", "status": "valid", "token": "shared-challenge-token"})
	case "/finalize/1":
		var body struct {
			CSR string `json:"csr"`
		}
		decodePayload(&body)
		der, e := base64.RawURLEncoding.DecodeString(body.CSR)
		if e != nil {
			ca.t.Errorf("ACME CSR encoding: %v", e)
			w.WriteHeader(400)
			return
		}
		csr, e := x509.ParseCertificateRequest(der)
		if e != nil {
			ca.t.Error(e)
			w.WriteHeader(400)
			return
		}
		if e = csr.CheckSignature(); e != nil {
			ca.t.Error(e)
		}
		issuerKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			ca.t.Errorf("generate test CA key: %v", e)
			w.WriteHeader(500)
			return
		}
		now := time.Now()
		issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}}
		rootDER, e := x509.CreateCertificate(rand.Reader, issuer, issuer, &issuerKey.PublicKey, issuerKey)
		if e != nil {
			ca.t.Errorf("create test CA certificate: %v", e)
			w.WriteHeader(500)
			return
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(ca.orders.Load() + 200), DNSNames: csr.DNSNames, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		leafDER, e := x509.CreateCertificate(rand.Reader, leaf, issuer, csr.PublicKey, issuerKey)
		if e != nil {
			ca.t.Error(e)
		}
		ca.chain = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
		ca.finalized = true
		// Real CAs may finalize asynchronously and omit Location on this response.
		// The client must poll the original order URI, then fetch the certificate.
		pending := order()
		pending["status"] = "processing"
		delete(pending, "certificate")
		respond(w, 200, pending)
	case "/certificate/1":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		if _, e := io.WriteString(w, ca.chain); e != nil {
			ca.t.Errorf("write certificate chain: %v", e)
		}
	default:
		if ca.ariEnabled.Load() && strings.HasPrefix(r.URL.Path, "/renewal-info/") {
			ca.serveARI(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

func TestConcurrentBootstrap(t *testing.T) {
	cfg := emptyTestDB(t)
	ctx := context.Background()
	a, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := New(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	errs := make(chan error, 2)
	for _, replica := range []*App{a, b} {
		go func(replica *App) { errs <- replica.initialize(ctx) }(replica)
	}
	for range 2 {
		if e := <-errs; e != nil {
			t.Fatal(e)
		}
	}
	left, right := httptest.NewServer(a.Management()), httptest.NewServer(b.Management())
	defer left.Close()
	defer right.Close()
	codes := make(chan int, 2)
	for index, base := range []string{left.URL, right.URL} {
		go func(index int, base string) {
			body, e := json.Marshal(map[string]string{"username": fmt.Sprintf("admin-%d", index), "password": "a unique bootstrap test password", "secret": cfg.BootstrapSecret})
			if e != nil {
				codes <- 0
				return
			}
			req, e := http.NewRequestWithContext(context.Background(), "POST", base+"/api/setup", bytes.NewReader(body))
			if e != nil {
				codes <- 0
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Requested-With", "aegis-waf")
			res, e := http.DefaultClient.Do(req)
			if e != nil {
				codes <- 0
				return
			}
			defer res.Body.Close()
			codes <- res.StatusCode
		}(index, base)
	}
	one, two := <-codes, <-codes
	if (one != 201 || two != 409) && (one != 409 || two != 201) {
		t.Fatalf("bootstrap race returned %d and %d", one, two)
	}
	var count int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM administrators").Scan(&count); e != nil || count != 1 {
		t.Fatalf("admin count=%d: %v", count, e)
	}
}
